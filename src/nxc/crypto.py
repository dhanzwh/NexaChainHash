"""NXC cryptographic adapters. Uses libsodium for XChaCha20-Poly1305."""
from __future__ import annotations
import ctypes
import ctypes.util
import hashlib
import hmac
from argon2.low_level import Type, hash_secret_raw

class CryptoError(Exception):
    pass

def _load_sodium():
    name = ctypes.util.find_library("sodium") or ctypes.util.find_library("libsodium")
    try:
        lib = ctypes.CDLL(name or "libsodium.dll")
    except OSError as exc:
        raise CryptoError("libsodium was not found; install libsodium and expose its shared library") from exc
    if lib.sodium_init() < 0:
        raise CryptoError("libsodium initialization failed")
    fn = lib.crypto_aead_xchacha20poly1305_ietf_encrypt
    fn.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p,
                   ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_ulonglong,
                   ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
    fn.restype = ctypes.c_int
    dec = lib.crypto_aead_xchacha20poly1305_ietf_decrypt
    dec.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p,
                    ctypes.c_void_p, ctypes.c_ulonglong, ctypes.c_void_p,
                    ctypes.c_ulonglong, ctypes.c_void_p, ctypes.c_void_p]
    dec.restype = ctypes.c_int
    return lib

_SODIUM = None
def _sodium():
    global _SODIUM
    if _SODIUM is None: _SODIUM = _load_sodium()
    return _SODIUM

def argon2id(password: bytes, salt: bytes, memory_kib: int, passes: int, lanes: int) -> bytearray:
    if len(salt) != 16 or memory_kib < 65536 or passes < 2 or not 1 <= lanes <= 16:
        raise CryptoError("unsupported or unsafe Argon2id parameters")
    if memory_kib > 524288 or passes > 10:
        raise CryptoError("archive KDF parameters exceed the local resource ceiling")
    return bytearray(hash_secret_raw(password, salt, time_cost=passes, memory_cost=memory_kib,
                                     parallelism=lanes, hash_len=32, type=Type.ID, version=19))

def hkdf_sha512(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    prk = hmac.new(salt, ikm, hashlib.sha512).digest()
    out = bytearray(); previous = b""; counter = 1
    while len(out) < length:
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha512).digest()
        out.extend(previous); counter += 1
    return bytes(out[:length])

def aead_encrypt(key: bytes, nonce: bytes, plaintext: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 24:
        raise CryptoError("invalid XChaCha20-Poly1305 key or nonce length")
    lib = _sodium()
    out = ctypes.create_string_buffer(len(plaintext) + 16); out_len = ctypes.c_ulonglong()
    msg = ctypes.create_string_buffer(plaintext, len(plaintext)) if plaintext else ctypes.create_string_buffer(1)
    ad = ctypes.create_string_buffer(aad, len(aad)) if aad else ctypes.create_string_buffer(1)
    n = ctypes.create_string_buffer(nonce, len(nonce)); k = ctypes.create_string_buffer(key, len(key))
    rc = lib.crypto_aead_xchacha20poly1305_ietf_encrypt(out, ctypes.byref(out_len), msg,
        len(plaintext), ad, len(aad), None, n, k)
    if rc != 0: raise CryptoError("XChaCha20-Poly1305 encryption failed")
    return out.raw[:out_len.value]

def aead_decrypt(key: bytes, nonce: bytes, ciphertext_tag: bytes, aad: bytes) -> bytes:
    if len(key) != 32 or len(nonce) != 24 or len(ciphertext_tag) < 16:
        raise CryptoError("invalid XChaCha20-Poly1305 input")
    lib = _sodium()
    out = ctypes.create_string_buffer(max(1, len(ciphertext_tag) - 16)); out_len = ctypes.c_ulonglong()
    ct = ctypes.create_string_buffer(ciphertext_tag, len(ciphertext_tag))
    ad = ctypes.create_string_buffer(aad, len(aad)) if aad else ctypes.create_string_buffer(1)
    n = ctypes.create_string_buffer(nonce, len(nonce)); k = ctypes.create_string_buffer(key, len(key))
    rc = lib.crypto_aead_xchacha20poly1305_ietf_decrypt(out, ctypes.byref(out_len), None,
        ct, len(ciphertext_tag), ad, len(aad), n, k)
    if rc != 0: raise CryptoError("authentication failed")
    return out.raw[:out_len.value]
