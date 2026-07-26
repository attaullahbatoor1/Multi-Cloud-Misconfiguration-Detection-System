"""Tests for AES-256-GCM credential encryption/decryption."""

from app.utils.encryption import encrypt_credentials, decrypt_credentials, _get_key


class TestGetKey:
    def test_returns_32_bytes(self):
        key = _get_key()
        assert len(key) == 32

    def test_deterministic(self):
        assert _get_key() == _get_key()


class TestEncryptDecryptRoundtrip:
    def test_single_field(self):
        original = {"access_key": "AKIAIOSFODNN7EXAMPLE"}
        encrypted = encrypt_credentials(original)
        assert "access_key" in encrypted
        assert encrypted["access_key"] != original["access_key"]
        decrypted = decrypt_credentials(encrypted)
        assert decrypted == original

    def test_multiple_fields(self):
        original = {
            "access_key": "AKIAIOSFODNN7EXAMPLE",
            "secret_key": "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "region": "us-east-1",
        }
        encrypted = encrypt_credentials(original)
        decrypted = decrypt_credentials(encrypted)
        assert decrypted == original

    def test_empty_dict(self):
        assert encrypt_credentials({}) == {}
        assert decrypt_credentials({}) == {}

    def test_none_values_skipped(self):
        original = {"key": "value", "empty": None}
        encrypted = encrypt_credentials(original)
        assert "empty" not in encrypted
        decrypted = decrypt_credentials(encrypted)
        assert decrypted == {"key": "value"}


class TestEncryptionProperties:
    def test_nonce_uniqueness(self):
        """Different encryptions of the same value should produce different ciphertext."""
        data = {"key": "same_value"}
        enc1 = encrypt_credentials(data)
        enc2 = encrypt_credentials(data)
        assert enc1["key"] != enc2["key"]

    def test_aad_binding(self):
        """Swapping field names should cause decryption failure (AAD mismatch)."""
        import pytest
        encrypted = encrypt_credentials({"field_a": "secret"})
        # Swap the field name — the ciphertext is bound to "field_a" via AAD
        tampered = {"field_b": encrypted["field_a"]}
        with pytest.raises(ValueError, match="Credential decryption failed"):
            decrypt_credentials(tampered)

    def test_corrupt_ciphertext_fails(self):
        import pytest
        encrypted = encrypt_credentials({"key": "value"})
        # Corrupt the base64 payload
        encrypted["key"] = encrypted["key"][:-4] + "XXXX"
        with pytest.raises((ValueError, Exception)):
            decrypt_credentials(encrypted)
