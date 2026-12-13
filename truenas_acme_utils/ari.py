import http.client
import json
import time
import urllib.error
import urllib.request
from datetime import datetime


# ARI retry configuration per RFC 9773 Section 4.3.3
DEFAULT_RETRY_AFTER = 21600  # 6 hours default
MIN_RETRY_AFTER = 60  # 1 minute minimum
MAX_RETRY_AFTER = 86400  # 1 day maximum
MAX_RETRIES = 3  # Max temporary error retries


def fetch_renewal_info(ari_endpoint: str, cert_id: str, retries: int = MAX_RETRIES, timeout: int = 30) -> dict:
    """
    Fetch renewal information from ACME server per RFC 9773 Section 4

    Implements exponential backoff for temporary errors per RFC 9773 Section 4.3.3

    :param ari_endpoint: RenewalInfo endpoint URL
    :param cert_id: Unique certificate identifier from get_cert_id()
    :param retries: Number of retries remaining for temporary errors
    :param timeout: Request timeout in seconds
    :return: Dict with error field (None if success), suggestedWindow (start/end datetimes),
             optional explanationURL, retry_after
    """
    url = f'{ari_endpoint.rstrip("/")}/{cert_id}'
    if not url.startswith(('https://', 'http://')):
        return {'error': f'Unsupported ARI endpoint URL: {ari_endpoint}'}

    backoff_delay = 1

    for attempt in range(retries + 1):
        try:
            try:
                with urllib.request.urlopen(url, timeout=timeout) as response:
                    status, headers, body = response.status, response.headers, response.read()
            except urllib.error.HTTPError as e:
                with e:
                    status, headers, body = e.code, e.headers, e.read()

            # Check for HTTP 409 alreadyReplaced error (RFC 9773 Section 7.4)
            if status == 409:
                return {'error': 'Certificate has already been marked as replaced'}

            # Handle 5xx server errors as temporary (RFC 9773 Section 4.3.3)
            if 500 <= status < 600:
                if attempt < retries:
                    time.sleep(backoff_delay)
                    backoff_delay *= 2
                    continue
                return {'error': f'ARI server error after {retries + 1} attempts: HTTP {status}'}

            if status not in (200, 201, 204):
                return {
                    'error': f'ARI request failed: HTTP {status}: {body.decode(errors="replace")[:500]}',
                    'status_code': status,
                }

            data = json.loads(body)
            break

        except (OSError, http.client.HTTPException) as e:
            if attempt < retries:
                time.sleep(backoff_delay)
                backoff_delay *= 2
                continue

            return {'error': f'ARI request failed after {retries + 1} attempts: {e}'}
        except json.JSONDecodeError as e:
            return {'error': f'Invalid JSON response: {e}'}
        except Exception as e:
            return {'error': f'ARI request failed: {e}'}

    if 'suggestedWindow' not in data:
        return {'error': 'Invalid ARI response: missing suggestedWindow'}

    window = data['suggestedWindow']
    if 'start' not in window or 'end' not in window:
        return {'error': 'Invalid suggestedWindow: missing start or end'}

    try:
        start = datetime.fromisoformat(window['start'].replace('Z', '+00:00'))
        end = datetime.fromisoformat(window['end'].replace('Z', '+00:00'))
    except (ValueError, TypeError) as e:
        return {'error': f'Invalid date format in suggestedWindow: {e}'}

    result = {
        'error': None,
        'suggested_window': {'start': start, 'end': end},
        'retry_after': None,
        'explanation_url': data.get('explanationURL'),
    }

    # Parse Retry-After header per RFC 9773 Section 4.3
    if 'Retry-After' in headers:
        try:
            retry_after = int(headers['Retry-After'])
            # Clamp to reasonable limits per RFC 9773 Section 4.3.2
            retry_after = max(MIN_RETRY_AFTER, min(retry_after, MAX_RETRY_AFTER))
            result['retry_after'] = retry_after
        except ValueError:
            result['retry_after'] = DEFAULT_RETRY_AFTER
    else:
        # Use default if not provided per RFC 9773 Section 4.3.3
        result['retry_after'] = DEFAULT_RETRY_AFTER

    return result
