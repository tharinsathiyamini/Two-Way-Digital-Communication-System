"""
crypto.py - AES-128-GCM for DATA frames, key loading, nonce manager
(plain Python, no GNU Radio).

Scheme
  key    : 16-byte pre-shared key (file: 32 hex chars, or 16 raw bytes)
  nonce  : SRC(1) | BOOT(4) | CTR(4) | 00 00 00      (12 bytes, see frame.nonce)
           BOOT = random at every start, CTR = 0,1,2,... per sent encrypted frame.
           (BOOT, CTR) never repeats for one node, so the nonce never repeats
           under the shared key. The counter is NOT reset while running; when it
           reaches 2^32-1 sealing refuses (restart the node = new BOOT).
  AAD    : (MODE & 0xFE) | HEADER   -> header and MODE flags are authenticated
           but not encrypted; the FEC bit is excluded so FEC can change on a
           retransmission without invalidating the tag.
  plain  : BLEN(2) | DATA | random pad   (padding is inside the encryption)
  BODY   : ciphertext | 16-byte tag

A retransmission must resend the stored INNER bytes; never call seal() again
for the same data (a new seal uses a new counter, so it would be a new frame).

Backends: `cryptography` (preferred) or `pycryptodome`.
"""

import os
import threading

import frame as P

try:                                            # preferred backend
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _AESGCM
    BACKEND = "cryptography"
except ImportError:                             # fallback backend
    try:
        from Crypto.Cipher import AES as _AES
        BACKEND = "pycryptodome"
    except ImportError as _exc:                 # pragma: no cover
        raise ImportError("Install 'cryptography' (pip install cryptography) "
                          "or 'pycryptodome'") from _exc


class CryptoError(P.FrameError):
    """Authentication failure, bad key or nonce exhaustion."""


# ---------------------------------------------------------------- backend
def _encrypt(key: bytes, nonce: bytes, plain: bytes, aad: bytes) -> bytes:
    """-> ciphertext || 16-byte tag"""
    if BACKEND == "cryptography":
        return _AESGCM(key).encrypt(nonce, plain, aad)
    c = _AES.new(key, _AES.MODE_GCM, nonce=nonce, mac_len=P.TAG_LEN)
    c.update(aad)
    ct, tag = c.encrypt_and_digest(plain)
    return ct + tag


def _decrypt(key: bytes, nonce: bytes, ct_tag: bytes, aad: bytes) -> bytes:
    if len(ct_tag) < P.TAG_LEN:
        raise CryptoError("body shorter than the GCM tag")
    try:
        if BACKEND == "cryptography":
            return _AESGCM(key).decrypt(nonce, ct_tag, aad)
        c = _AES.new(key, _AES.MODE_GCM, nonce=nonce, mac_len=P.TAG_LEN)
        c.update(aad)
        return c.decrypt_and_verify(ct_tag[:-P.TAG_LEN], ct_tag[-P.TAG_LEN:])
    except CryptoError:
        raise
    except Exception as exc:                    # InvalidTag / ValueError
        raise CryptoError("GCM authentication failed") from exc


# ---------------------------------------------------------------- key file
def load_key(path: str) -> bytes:
    """Read a 16-byte AES key: raw 16 bytes, or 32 hex characters (whitespace ok)."""
    try:
        with open(os.path.expanduser(path), "rb") as f:
            raw = f.read()
    except OSError as exc:
        raise CryptoError(f"cannot read key file {path!r}: {exc}") from exc
    if len(raw) == 16:
        return raw
    try:
        key = bytes.fromhex(raw.decode("ascii").strip())
    except (ValueError, UnicodeDecodeError) as exc:
        raise CryptoError("key file must hold 16 raw bytes or 32 hex characters") from exc
    if len(key) != 16:
        raise CryptoError(f"key must be 16 bytes (AES-128), got {len(key)}")
    return key


def generate_key_file(path: str) -> None:
    """Create a random key file (refuses to overwrite). Copy it to every node."""
    path = os.path.expanduser(path)
    if os.path.exists(path):
        raise CryptoError(f"{path} already exists - not overwriting")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(os.urandom(16).hex() + "\n")


# ---------------------------------------------------------------- nonce manager
class NonceManager:
    """Hands out unique (BOOT, CTR) pairs for one node."""

    def __init__(self, boot=None, start_ctr=0):
        self.boot = (int.from_bytes(os.urandom(4), "big") if boot is None
                     else int(boot) & 0xFFFFFFFF)
        self._ctr = int(start_ctr)
        self._lock = threading.Lock()

    def next(self):
        with self._lock:
            if self._ctr > 0xFFFFFFFF:
                raise CryptoError("nonce counter exhausted - restart the node")
            c = self._ctr
            self._ctr += 1
        return self.boot, c


# ---------------------------------------------------------------- frame cipher
class FrameCipher:
    """Seal/open the encrypted frame types (TEXT, FILE_START, FILE_CHUNK)."""

    def __init__(self, key: bytes, own_id: int, nonces: NonceManager = None):
        if len(key) != 16:
            raise CryptoError("AES-128 key must be 16 bytes")
        self.key = bytes(key)
        self.own_id = int(own_id)
        self.nonces = nonces if nonces is not None else NonceManager()

    @property
    def boot(self) -> int:
        return self.nonces.boot

    def seal(self, typ, dst, seq, data, mode=None, min_inner=P.MIN_FRAME_DEFAULT,
             max_inner=P.MAX_FRAME_DEFAULT, rng=os.urandom):
        """Build one encrypted INNER. -> (mode, inner, ctr)"""
        if typ not in P.ENCRYPTED_TYPES:
            raise P.FrameError(f"TYPE 0x{typ:02x} is not an encrypted type")
        mode = P.default_mode(typ) if mode is None else mode
        if not mode & P.MODE_ENC:
            raise P.FrameError("MODE.ENC must be set for encrypted types")
        plain = P.make_body(data, min_inner, max_inner, P.TAG_LEN, rng)
        boot, ctr = self.nonces.next()
        hdr = P.pack_header(typ, dst, self.own_id, seq, boot, ctr)
        body = _encrypt(self.key, P.nonce(self.own_id, boot, ctr), plain, P.aad(mode, hdr))
        return mode, P.build_inner(hdr, body), ctr

    def decrypt_body(self, mode, header: P.Header, header_bytes: bytes, body: bytes) -> bytes:
        """Decrypt a CRC-checked BODY -> DATA. Raises CryptoError."""
        if not mode & P.MODE_ENC:
            raise CryptoError("MODE.ENC not set")
        plain = _decrypt(self.key, P.nonce(header.src, header.boot, header.ctr),
                         body, P.aad(mode, header_bytes))
        return P.read_body(plain)

    def open(self, mode, inner: bytes):
        """CRC check + decrypt. -> (Header, DATA)"""
        h, hb, body = P.check_inner(inner)
        return h, self.decrypt_body(mode, h, hb, body)
