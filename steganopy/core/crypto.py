"""
Multi-Algorithm Encryption Module for SteganoPy.

Supported ciphers:
  1. AES-256-GCM     (default, authenticated encryption)
  2. AES-256-CBC     (classic block cipher)
  3. ChaCha20-Poly1305 (modern stream cipher)
  4. Triple DES (3DES-CBC) (legacy compatibility)
  5. Blowfish-CBC    (fast block cipher)
  6. XOR             (basic obfuscation, NOT secure)

Each cipher stores its ID in the encrypted payload for auto-detection.
"""

import os
import struct
import hashlib
from Crypto.Cipher import AES, ChaCha20_Poly1305, DES3, Blowfish
from Crypto.Protocol.KDF import PBKDF2
from Crypto.Random import get_random_bytes
from Crypto.Util.Padding import pad, unpad


# ── Cipher Registry ─────────────────────────────────────────

CIPHER_AES_GCM = 1
CIPHER_AES_CBC = 2
CIPHER_CHACHA20 = 3
CIPHER_3DES = 4
CIPHER_BLOWFISH = 5
CIPHER_XOR = 6

CIPHER_NAMES = {
    CIPHER_AES_GCM: "AES-256-GCM",
    CIPHER_AES_CBC: "AES-256-CBC",
    CIPHER_CHACHA20: "ChaCha20-Poly1305",
    CIPHER_3DES: "3DES-CBC",
    CIPHER_BLOWFISH: "Blowfish-CBC",
    CIPHER_XOR: "XOR (Basic)",
}

CIPHER_KEY_SIZES = {
    CIPHER_AES_GCM: 32,     # 256 bit
    CIPHER_AES_CBC: 32,     # 256 bit
    CIPHER_CHACHA20: 32,    # 256 bit
    CIPHER_3DES: 24,        # 192 bit (3 × 64)
    CIPHER_BLOWFISH: 32,    # 256 bit
    CIPHER_XOR: 32,         # 256 bit
}

CIPHER_DESCRIPTIONS = {
    CIPHER_AES_GCM: "AES-256 with Galois/Counter Mode. Authenticated encryption — "
                    "provides both confidentiality and integrity. Industry standard.",
    CIPHER_AES_CBC: "AES-256 with Cipher Block Chaining. Classic symmetric encryption. "
                    "Widely supported but no built-in authentication.",
    CIPHER_CHACHA20: "ChaCha20 stream cipher with Poly1305 MAC. Modern, fast on "
                     "devices without AES hardware acceleration. Used by Google/Cloudflare.",
    CIPHER_3DES: "Triple DES with CBC mode. Legacy cipher, slower but "
                 "compatible with older systems. 192-bit effective key.",
    CIPHER_BLOWFISH: "Blowfish with CBC mode. Fast block cipher by Bruce Schneier. "
                     "Variable key length, good performance.",
    CIPHER_XOR: "Simple XOR obfuscation. NOT cryptographically secure — "
                "use only for basic data masking. Easily breakable.",
}

DEFAULT_CIPHER = CIPHER_AES_GCM
PBKDF2_ITERATIONS = 200_000
SALT_SIZE = 16


class CryptoManager:
    """Multi-algorithm encryption manager for steganographic data.

    Encrypted payload format:
        1 byte   - Cipher ID
        16 bytes - Salt (for key derivation)
        N bytes  - Cipher-specific data (nonce/IV + tag + ciphertext)

    Usage:
        # Encrypt with default (AES-256-GCM):
        encrypted = CryptoManager.encrypt(data, "password")

        # Encrypt with specific cipher:
        encrypted = CryptoManager.encrypt(data, "password", cipher=CIPHER_CHACHA20)

        # Decrypt (auto-detects cipher):
        decrypted = CryptoManager.decrypt(encrypted, "password")

        # List available ciphers:
        ciphers = CryptoManager.list_ciphers()
    """

    @staticmethod
    def derive_key(password, salt, key_size=32):
        """Derive encryption key from password using PBKDF2."""
        if isinstance(password, str):
            password = password.encode('utf-8')
        return PBKDF2(password, salt, dkLen=key_size, count=PBKDF2_ITERATIONS)

    @staticmethod
    def encrypt(data, password, cipher=DEFAULT_CIPHER):
        """Encrypt data with the specified cipher.

        Args:
            data: bytes to encrypt
            password: password string or bytes
            cipher: cipher ID (default: AES-256-GCM)

        Returns:
            bytes: cipher_id + salt + cipher-specific encrypted data
        """
        if isinstance(password, str):
            password = password.encode('utf-8')

        if cipher not in CIPHER_NAMES:
            raise ValueError(f"Unknown cipher: {cipher}. "
                             f"Available: {list(CIPHER_NAMES.values())}")

        salt = get_random_bytes(SALT_SIZE)
        key_size = CIPHER_KEY_SIZES[cipher]
        key = CryptoManager.derive_key(password, salt, key_size)

        # Dispatch to cipher-specific encryption
        if cipher == CIPHER_AES_GCM:
            cipher_data = _encrypt_aes_gcm(data, key)
        elif cipher == CIPHER_AES_CBC:
            cipher_data = _encrypt_aes_cbc(data, key)
        elif cipher == CIPHER_CHACHA20:
            cipher_data = _encrypt_chacha20(data, key)
        elif cipher == CIPHER_3DES:
            cipher_data = _encrypt_3des(data, key)
        elif cipher == CIPHER_BLOWFISH:
            cipher_data = _encrypt_blowfish(data, key)
        elif cipher == CIPHER_XOR:
            cipher_data = _encrypt_xor(data, key)
        else:
            raise ValueError(f"Cipher {cipher} not implemented")

        # Pack: cipher_id(1) + salt(16) + cipher_data
        return struct.pack('B', cipher) + salt + cipher_data

    @staticmethod
    def decrypt(encrypted_data, password):
        """Decrypt data with auto-detected cipher.

        Args:
            encrypted_data: bytes (cipher_id + salt + cipher_data)
            password: password string or bytes

        Returns:
            bytes: decrypted data

        Raises:
            ValueError: If password is wrong or data is corrupted
        """
        if isinstance(password, str):
            password = password.encode('utf-8')

        if len(encrypted_data) < SALT_SIZE + 1:
            raise ValueError("Encrypted data too short")

        # Extract cipher ID
        cipher_id = encrypted_data[0]
        if cipher_id not in CIPHER_NAMES:
            raise ValueError(f"Unknown cipher ID: {cipher_id}")

        salt = encrypted_data[1:1 + SALT_SIZE]
        cipher_data = encrypted_data[1 + SALT_SIZE:]

        key_size = CIPHER_KEY_SIZES[cipher_id]
        key = CryptoManager.derive_key(password, salt, key_size)

        try:
            if cipher_id == CIPHER_AES_GCM:
                return _decrypt_aes_gcm(cipher_data, key)
            elif cipher_id == CIPHER_AES_CBC:
                return _decrypt_aes_cbc(cipher_data, key)
            elif cipher_id == CIPHER_CHACHA20:
                return _decrypt_chacha20(cipher_data, key)
            elif cipher_id == CIPHER_3DES:
                return _decrypt_3des(cipher_data, key)
            elif cipher_id == CIPHER_BLOWFISH:
                return _decrypt_blowfish(cipher_data, key)
            elif cipher_id == CIPHER_XOR:
                return _decrypt_xor(cipher_data, key)
            else:
                raise ValueError(f"Cipher {cipher_id} not implemented")
        except (ValueError, KeyError) as e:
            raise ValueError(
                f"Decryption failed ({CIPHER_NAMES.get(cipher_id, '?')}). "
                f"Wrong password or corrupted data."
            ) from e

    @staticmethod
    def estimate_encrypted_size(data_size, cipher=DEFAULT_CIPHER):
        """Estimate encrypted output size given plaintext size."""
        overhead = 1 + SALT_SIZE  # cipher_id + salt
        if cipher == CIPHER_AES_GCM:
            overhead += 16 + 16  # nonce + tag
        elif cipher == CIPHER_AES_CBC:
            overhead += 16 + 16  # IV + padding (up to block size)
        elif cipher == CIPHER_CHACHA20:
            overhead += 12 + 16  # nonce + tag
        elif cipher == CIPHER_3DES:
            overhead += 8 + 8   # IV + padding
        elif cipher == CIPHER_BLOWFISH:
            overhead += 8 + 8   # IV + padding
        elif cipher == CIPHER_XOR:
            overhead += 0
        return data_size + overhead

    @staticmethod
    def list_ciphers():
        """List all available cipher algorithms."""
        return {
            cid: {
                'name': CIPHER_NAMES[cid],
                'key_size': CIPHER_KEY_SIZES[cid] * 8,
                'description': CIPHER_DESCRIPTIONS[cid],
            }
            for cid in CIPHER_NAMES
        }

    @staticmethod
    def get_cipher_id(name):
        """Get cipher ID from name string.

        Accepts: 'aes-gcm', 'aes-cbc', 'chacha20', '3des', 'blowfish', 'xor'
        """
        name_map = {
            'aes-gcm': CIPHER_AES_GCM,
            'aes-256-gcm': CIPHER_AES_GCM,
            'aes-cbc': CIPHER_AES_CBC,
            'aes-256-cbc': CIPHER_AES_CBC,
            'chacha20': CIPHER_CHACHA20,
            'chacha20-poly1305': CIPHER_CHACHA20,
            '3des': CIPHER_3DES,
            'triple-des': CIPHER_3DES,
            'blowfish': CIPHER_BLOWFISH,
            'xor': CIPHER_XOR,
        }
        key = name.lower().strip()
        if key not in name_map:
            valid = ', '.join(sorted(name_map.keys()))
            raise ValueError(f"Unknown cipher: '{name}'. Valid options: {valid}")
        return name_map[key]

    @staticmethod
    def get_cipher_name(cipher_id):
        """Get human-readable cipher name from ID."""
        return CIPHER_NAMES.get(cipher_id, f"Unknown ({cipher_id})")


# ═══════════════════════════════════════════════════════════════
# Cipher Implementations
# ═══════════════════════════════════════════════════════════════

def _encrypt_aes_gcm(data, key):
    """AES-256-GCM: Authenticated encryption with 16B nonce + 16B tag."""
    nonce = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return nonce + tag + ciphertext


def _decrypt_aes_gcm(cipher_data, key):
    nonce = cipher_data[:16]
    tag = cipher_data[16:32]
    ciphertext = cipher_data[32:]
    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _encrypt_aes_cbc(data, key):
    """AES-256-CBC: Classic block cipher with PKCS7 padding."""
    iv = get_random_bytes(16)
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    padded = pad(data, AES.block_size)
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext


def _decrypt_aes_cbc(cipher_data, key):
    iv = cipher_data[:16]
    ciphertext = cipher_data[16:]
    cipher = AES.new(key, AES.MODE_CBC, iv=iv)
    padded = cipher.decrypt(ciphertext)
    return unpad(padded, AES.block_size)


def _encrypt_chacha20(data, key):
    """ChaCha20-Poly1305: Modern stream cipher with 12B nonce + 16B tag."""
    cipher = ChaCha20_Poly1305.new(key=key)
    ciphertext, tag = cipher.encrypt_and_digest(data)
    return cipher.nonce + tag + ciphertext


def _decrypt_chacha20(cipher_data, key):
    nonce = cipher_data[:12]
    tag = cipher_data[12:28]
    ciphertext = cipher_data[28:]
    cipher = ChaCha20_Poly1305.new(key=key, nonce=nonce)
    return cipher.decrypt_and_verify(ciphertext, tag)


def _encrypt_3des(data, key):
    """Triple DES CBC: Legacy cipher with 8B IV."""
    # 3DES uses 24-byte keys (3 × 8 bytes)
    des_key = DES3.adjust_key_parity(key[:24])
    iv = get_random_bytes(8)
    cipher = DES3.new(des_key, DES3.MODE_CBC, iv=iv)
    padded = pad(data, DES3.block_size)
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext


def _decrypt_3des(cipher_data, key):
    des_key = DES3.adjust_key_parity(key[:24])
    iv = cipher_data[:8]
    ciphertext = cipher_data[8:]
    cipher = DES3.new(des_key, DES3.MODE_CBC, iv=iv)
    padded = cipher.decrypt(ciphertext)
    return unpad(padded, DES3.block_size)


def _encrypt_blowfish(data, key):
    """Blowfish CBC: Fast block cipher with 8B IV."""
    # Blowfish supports 4-56 byte keys
    bf_key = key[:56]  # Use up to 56 bytes
    iv = get_random_bytes(8)
    cipher = Blowfish.new(bf_key, Blowfish.MODE_CBC, iv=iv)
    padded = pad(data, Blowfish.block_size)
    ciphertext = cipher.encrypt(padded)
    return iv + ciphertext


def _decrypt_blowfish(cipher_data, key):
    bf_key = key[:56]
    iv = cipher_data[:8]
    ciphertext = cipher_data[8:]
    cipher = Blowfish.new(bf_key, Blowfish.MODE_CBC, iv=iv)
    padded = cipher.decrypt(ciphertext)
    return unpad(padded, Blowfish.block_size)


def _encrypt_xor(data, key):
    """Simple XOR cipher. NOT SECURE — basic obfuscation only."""
    result = bytearray(len(data))
    for i in range(len(data)):
        result[i] = data[i] ^ key[i % len(key)]
    return bytes(result)


def _decrypt_xor(cipher_data, key):
    return _encrypt_xor(cipher_data, key)  # XOR is symmetric
