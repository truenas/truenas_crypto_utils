import datetime
import itertools

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ec, ed448
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .read import load_private_key
from .utils import RE_CERTIFICATE


def is_ca(cert: x509.Certificate) -> bool:
    # Same rules as check_ca() in OpenSSL.
    try:
        if not cert.extensions.get_extension_for_class(x509.KeyUsage).value.key_cert_sign:
            return False
        has_key_usage = True
    except x509.ExtensionNotFound:
        has_key_usage = False
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        # OpenSSL also accepts a key usage that allows certificate signing, or a self-signed v1 root.
        return has_key_usage or (cert.version == x509.Version.v1 and cert.issuer == cert.subject)


def signed_by(cert: x509.Certificate, issuer: x509.Certificate) -> bool:
    try:
        cert.verify_directly_issued_by(issuer)
    except (ValueError, TypeError, InvalidSignature):
        return False
    return True


def path_length(cert: x509.Certificate) -> int | None:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.path_length
    except x509.ExtensionNotFound:
        return None


def validate_cert_with_chain(cert: str, chain: list[str]) -> bool:
    # Follows the checks OpenSSL makes when verifying against a store of trusted certificates.
    trusted = [
        x509.load_pem_x509_certificate(c.encode())
        for c in itertools.chain.from_iterable(map(RE_CERTIFICATE.findall, chain))
    ]
    now = datetime.datetime.now(datetime.timezone.utc)
    current = x509.load_pem_x509_certificate(cert.encode())
    intermediates = 0
    for depth in range(len(trusted) + 1):
        if not current.not_valid_before_utc <= now <= current.not_valid_after_utc:
            return False
        if any(e.critical and isinstance(e.value, x509.UnrecognizedExtension) for e in current.extensions):
            return False
        # The chain has to end at a self-signed certificate from the trusted list.
        if current.issuer == current.subject and current in trusted:
            return True
        issuer = next((c for c in trusted if is_ca(c) and signed_by(current, c)), None)
        if issuer is None:
            return False
        if depth > 0 and current.issuer != current.subject:
            intermediates += 1
        limit = path_length(issuer)
        if limit is not None and intermediates > limit:
            return False
        current = issuer
    return False


def validate_certificate_with_key(certificate: str, private_key: str, passphrase: str | None = None) -> str | None:
    if not certificate or not private_key:
        return None

    cert = x509.load_pem_x509_certificate(certificate.encode())
    key = load_private_key(private_key, passphrase)
    if key is None:
        return "A valid private key is required, with a passphrase if one has been set."
    if cert.public_key() != key.public_key():
        return "key values mismatch"
    return None


def validate_private_key(private_key: str, passphrase: str | None = None) -> str | None:
    private_key_obj = load_private_key(private_key, passphrase)
    if not private_key_obj:
        return "A valid private key is required, with a passphrase if one has been set."
    elif (
        not isinstance(
            private_key_obj,
            (ec.EllipticCurvePrivateKey, Ed25519PrivateKey, ed448.Ed448PrivateKey),
        )
        and private_key_obj.key_size < 1024
    ):
        # When a cert/ca is being created, disallow keys with size less then 1024
        # We do not do this check for any EC based key
        return "Key size must be greater than or equal to 1024 bits."
    return None
