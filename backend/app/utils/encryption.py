import os
import base64
import logging
import functools
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.exceptions import InvalidTag

logger = logging.getLogger(__name__)

# Fixed salt for key derivation — in production, store per-deployment
_HKDF_SALT = b"multi-cloud-mds-credential-encryption"
_HKDF_INFO = b"aes-256-gcm-key"


@functools.lru_cache(maxsize=1)
def _get_key() -> bytes:
    """Derive a 32-byte AES-256 key using HKDF (cached after first call)."""
    from app.config import settings
    raw = settings.credentials_encryption_key.encode()
    hkdf = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=_HKDF_SALT,
        info=_HKDF_INFO,
    )
    return hkdf.derive(raw)


def encrypt_credentials(data: dict) -> dict:
    aesgcm = AESGCM(_get_key())
    encrypted = {}
    for key, value in data.items():
        if value:
            nonce = os.urandom(12)
            # Use the field name as AAD to bind ciphertext to its context
            aad = key.encode()
            ct = aesgcm.encrypt(nonce, str(value).encode(), aad)
            encrypted[key] = base64.b64encode(nonce + ct).decode()
    return encrypted


def decrypt_credentials(encrypted: dict) -> dict:
    aesgcm = AESGCM(_get_key())
    decrypted = {}
    for key, value in encrypted.items():
        if value:
            try:
                raw = base64.b64decode(value.encode())
                nonce, ct = raw[:12], raw[12:]
                aad = key.encode()
                decrypted[key] = aesgcm.decrypt(nonce, ct, aad).decode()
            except (InvalidTag, ValueError) as e:
                logger.error("Failed to decrypt credential field '%s': %s", key, e)
                raise ValueError(f"Credential decryption failed for field '{key}'") from e
    return decrypted
