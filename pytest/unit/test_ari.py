import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from truenas_acme_utils import ari


WINDOW = {'suggestedWindow': {'start': '2026-01-01T00:00:00Z', 'end': '2026-01-02T00:00:00Z'}}
ROUTES = {
    'ok': (200, {'Retry-After': '120'}, json.dumps(WINDOW)),
    'no-retry-after': (200, {}, json.dumps(WINDOW)),
    'conflict': (409, {}, ''),
    'server-error': (503, {}, ''),
    'not-found': (404, {}, 'missing'),
    'bad-json': (200, {}, '{not json'),
}


class Handler(BaseHTTPRequestHandler):
    hits: dict[str, int] = {}

    def do_GET(self):
        name = self.path.split('/')[1]
        self.hits[name] = self.hits.get(name, 0) + 1
        code, headers, body = ROUTES[name]
        self.send_response(code)
        for key, value in headers.items():
            self.send_header(key, value)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body.encode())

    def log_message(self, *args):
        pass


@pytest.fixture(scope='module')
def base_url():
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield f'http://127.0.0.1:{server.server_port}'
    server.shutdown()


@pytest.fixture(autouse=True)
def no_sleep(monkeypatch):
    monkeypatch.setattr(ari.time, 'sleep', lambda seconds: None)
    Handler.hits.clear()


def test_success_with_retry_after(base_url):
    result = ari.fetch_renewal_info(f'{base_url}/ok', 'CERT')
    assert result['error'] is None
    assert result['suggested_window']['start'].isoformat() == '2026-01-01T00:00:00+00:00'
    assert result['retry_after'] == 120


def test_success_without_retry_after(base_url):
    assert ari.fetch_renewal_info(f'{base_url}/no-retry-after', 'CERT')['retry_after'] == ari.DEFAULT_RETRY_AFTER


def test_conflict(base_url):
    assert ari.fetch_renewal_info(f'{base_url}/conflict', 'CERT') == {
        'error': 'Certificate has already been marked as replaced'
    }


def test_server_error_is_retried(base_url):
    result = ari.fetch_renewal_info(f'{base_url}/server-error', 'CERT', retries=2)
    assert result == {'error': 'ARI server error after 3 attempts: HTTP 503'}
    assert Handler.hits['server-error'] == 3


def test_client_error_includes_body(base_url):
    result = ari.fetch_renewal_info(f'{base_url}/not-found', 'CERT')
    assert result == {'error': 'ARI request failed: HTTP 404: missing', 'status_code': 404}


def test_invalid_json_is_not_retried(base_url):
    assert ari.fetch_renewal_info(f'{base_url}/bad-json', 'CERT')['error'].startswith('Invalid JSON response')
    assert Handler.hits['bad-json'] == 1


def test_connection_failure_is_retried():
    result = ari.fetch_renewal_info('http://127.0.0.1:1', 'CERT', retries=1)
    assert result['error'].startswith('ARI request failed after 2 attempts')


def test_non_http_scheme_is_rejected():
    assert ari.fetch_renewal_info('file:///etc', 'passwd') == {'error': 'Unsupported ARI endpoint URL: file:///etc'}
