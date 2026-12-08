"""
frame.py - frame layout, header, MODE byte, CRC-32 and data-field helpers
(plain Python, no GNU Radio).

On-air layout (see framing.py for flags/stuffing):
    wire    = MODE MODE MODE | PAYLOAD
    PAYLOAD = INNER                 (MODE.FEC = 0)
            = conv_encode(INNER)    (MODE.FEC = 1, done in fec.py)
    INNER   = HEADER(13) | BODY | CRC32(4)       CRC-32 covers HEADER|BODY, big endian
    BODY    = AES-GCM(BLEN|DATA|pad) + 16 B tag  (MODE.ENC = 1: TEXT, FILE_START, FILE_CHUNK)
            = BLEN|DATA|random pad               (MODE.ENC = 0: ACK, HELLO, HELLO_REPLY)

HEADER (13 bytes, big endian):
    off 0  TYPE 1   off 1 DST 1   off 2 SRC 1   off 3 SEQ 2   off 5 BOOT 4   off 9 CTR 4

MODE bits: 0 FEC, 1 ENC, 2 PRIO, 3 MORE, 4-7 reserved (0). Sent three times,
bitwise majority vote. AAD for AES-GCM = (MODE & 0xFE) | HEADER (FEC bit not authenticated).
"""

import os
import struct
import zlib
from dataclasses import dataclass

# ---------------------------------------------------------------- constants
TYPE_TEXT = 0x01
TYPE_FILE_START = 0x02
TYPE_FILE_CHUNK = 0x03
TYPE_ACK = 0x04
TYPE_HELLO = 0x05
TYPE_HELLO_REPLY = 0x06
VALID_TYPES = (TYPE_TEXT, TYPE_FILE_START, TYPE_FILE_CHUNK, TYPE_ACK,
               TYPE_HELLO, TYPE_HELLO_REPLY)
ENCRYPTED_TYPES = (TYPE_TEXT, TYPE_FILE_START, TYPE_FILE_CHUNK)
HIGH_PRIO_TYPES = (TYPE_TEXT, TYPE_ACK, TYPE_HELLO, TYPE_HELLO_REPLY)

TYPE_NAMES = {TYPE_TEXT: "TEXT", TYPE_FILE_START: "FILE_START", TYPE_FILE_CHUNK: "FILE_CHUNK",
              TYPE_ACK: "ACK", TYPE_HELLO: "HELLO", TYPE_HELLO_REPLY: "HELLO_REPLY"}

BROADCAST = 0xFF
MAX_NODE_ID = 99

MODE_FEC = 0x01
MODE_ENC = 0x02
MODE_PRIO = 0x04
MODE_MORE = 0x08
MODE_RESERVED = 0xF0
MODE_AAD_MASK = 0xFE            # FEC bit excluded from the AAD

HDR_LEN = 13
CRC_LEN = 4
TAG_LEN = 16
BLEN_LEN = 2
MIN_FRAME_DEFAULT = 64          # minimum INNER length
MAX_FRAME_DEFAULT = 256         # maximum INNER length
MAX_NAME = 64                   # file-name bytes sent in FILE_START

ACK_TEXT = 0
ACK_FILE = 1

_HDR_FMT = ">BBBHII"
assert struct.calcsize(_HDR_FMT) == HDR_LEN


class FrameError(ValueError):
    """Frame failed a check (CRC, header, length, MODE). Caller drops it."""


class CrcError(FrameError):
    """INNER too short or CRC-32 mismatch (channel damage, as opposed to a
    well-formed frame with a bad header)."""


# ---------------------------------------------------------------- MODE byte
def make_mode(fec=False, enc=False, prio=False, more=False) -> int:
    return (MODE_FEC if fec else 0) | (MODE_ENC if enc else 0) | \
           (MODE_PRIO if prio else 0) | (MODE_MORE if more else 0)


def default_mode(typ: int, fec: bool = False) -> int:
    """MODE for a frame type: encryption for data types, priority for text/control."""
    return make_mode(fec=fec, enc=typ in ENCRYPTED_TYPES, prio=typ in HIGH_PRIO_TYPES)


def mode_has(mode: int, flag: int) -> bool:
    return bool(mode & flag)


def mode_encode(mode: int) -> bytes:
    return bytes([mode & 0xFF]) * 3


def mode_decode(three: bytes) -> int:
    """Bitwise majority vote of the three MODE copies. Raises FrameError if the
    voted value has reserved bits set."""
    if len(three) != 3:
        raise FrameError("MODE field must be 3 bytes")
    a, b, c = three
    m = (a & b) | (a & c) | (b & c)
    if m & MODE_RESERVED:
        raise FrameError("reserved MODE bits set")
    return m


# ---------------------------------------------------------------- header
@dataclass(frozen=True)
class Header:
    typ: int
    dst: int
    src: int
    seq: int
    boot: int
    ctr: int


def pack_header(typ, dst, src, seq, boot, ctr=0) -> bytes:
    if typ not in VALID_TYPES:
        raise FrameError(f"unknown TYPE 0x{typ:02x}")
    return struct.pack(_HDR_FMT, typ, dst, src, seq & 0xFFFF, boot & 0xFFFFFFFF,
                       ctr & 0xFFFFFFFF)


def parse_header(b: bytes) -> Header:
    if len(b) < HDR_LEN:
        raise FrameError("header too short")
    typ, dst, src, seq, boot, ctr = struct.unpack(_HDR_FMT, bytes(b[:HDR_LEN]))
    if typ not in VALID_TYPES:
        raise FrameError(f"unknown TYPE 0x{typ:02x}")
    if not (1 <= src <= MAX_NODE_ID):
        raise FrameError(f"invalid SRC {src}")
    if not (1 <= dst <= MAX_NODE_ID or dst == BROADCAST):
        raise FrameError(f"invalid DST {dst}")
    return Header(typ, dst, src, seq, boot, ctr)


def aad(mode: int, header: bytes) -> bytes:
    """Additional authenticated data for AES-GCM."""
    return bytes([mode & MODE_AAD_MASK]) + bytes(header[:HDR_LEN])


def nonce(src: int, boot: int, ctr: int) -> bytes:
    """12-byte GCM nonce: SRC | BOOT | CTR | 00 00 00"""
    return bytes([src]) + struct.pack(">II", boot & 0xFFFFFFFF, ctr & 0xFFFFFFFF) + b"\0\0\0"


# ---------------------------------------------------------------- CRC / INNER
def crc32(data: bytes) -> bytes:
    return struct.pack(">I", zlib.crc32(bytes(data)) & 0xFFFFFFFF)


def build_inner(header: bytes, body: bytes) -> bytes:
    """INNER = HEADER | BODY | CRC32(HEADER|BODY)"""
    if len(header) != HDR_LEN:
        raise FrameError("header must be 13 bytes")
    x = bytes(header) + bytes(body)
    return x + crc32(x)


def check_inner(inner: bytes):
    """Verify CRC-32 and the header. Returns (Header, header_bytes, body).
    Raises FrameError on a short frame, CRC mismatch or invalid header."""
    inner = bytes(inner)
    if len(inner) < HDR_LEN + BLEN_LEN + CRC_LEN:
        raise CrcError("INNER too short")
    if crc32(inner[:-CRC_LEN]) != inner[-CRC_LEN:]:
        raise CrcError("CRC-32 mismatch")
    hdr = inner[:HDR_LEN]
    return parse_header(hdr), hdr, inner[HDR_LEN:-CRC_LEN]


# ---------------------------------------------------------------- wire
def wire_pack(mode: int, payload: bytes) -> bytes:
    return mode_encode(mode) + bytes(payload)


def wire_unpack(wire: bytes):
    """-> (mode, payload). Raises FrameError."""
    if len(wire) < 3 + HDR_LEN + BLEN_LEN + CRC_LEN:
        raise FrameError("wire too short")
    return mode_decode(wire[:3]), bytes(wire[3:])


# ---------------------------------------------------------------- body padding
def make_body(data: bytes, min_inner=MIN_FRAME_DEFAULT, max_inner=MAX_FRAME_DEFAULT,
              overhead=0, rng=os.urandom) -> bytes:
    """BLEN(2) | DATA | random pad.
    overhead = extra bytes added later around this body (TAG_LEN=16 when it
    will be encrypted, 0 otherwise). The resulting INNER length is at least
    min_inner and DATA must fit in max_inner, else FrameError.
    Random (not zero) padding keeps the symbol-sync/Costas loops fed."""
    data = bytes(data)
    base = HDR_LEN + CRC_LEN + overhead + BLEN_LEN + len(data)
    if base > max_inner:
        raise FrameError(f"data too long: {len(data)} bytes, INNER would be {base} > {max_inner}")
    pad = max(0, min_inner - base)
    return struct.pack(">H", len(data)) + data + (rng(pad) if pad else b"")


def read_body(plain: bytes) -> bytes:
    """Inverse of make_body: strip BLEN and padding. Raises FrameError."""
    if len(plain) < BLEN_LEN:
        raise FrameError("body too short")
    (n,) = struct.unpack(">H", bytes(plain[:BLEN_LEN]))
    if BLEN_LEN + n > len(plain):
        raise FrameError("BLEN larger than body")
    return bytes(plain[BLEN_LEN:BLEN_LEN + n])


def max_text_bytes(max_inner=MAX_FRAME_DEFAULT) -> int:
    return max_inner - HDR_LEN - CRC_LEN - TAG_LEN - BLEN_LEN


def max_chunk_bytes(max_inner=MAX_FRAME_DEFAULT) -> int:
    return max_text_bytes(max_inner) - 6          # FILE_ID(2) + OFFSET(4)


# ---------------------------------------------------------------- DATA fields
def pack_file_start(file_id: int, size: int, name: str) -> bytes:
    nb = os.path.basename(name).encode("utf-8")
    if len(nb) > MAX_NAME:
        nb = nb[:MAX_NAME].decode("utf-8", "ignore").encode("utf-8")
    return struct.pack(">HIB", file_id & 0xFFFF, size, len(nb)) + nb


def unpack_file_start(d: bytes):
    if len(d) < 7:
        raise FrameError("FILE_START too short")
    fid, size, nlen = struct.unpack(">HIB", bytes(d[:7]))
    if len(d) < 7 + nlen:
        raise FrameError("FILE_START name truncated")
    return fid, size, bytes(d[7:7 + nlen]).decode("utf-8", "replace")


def pack_chunk(file_id: int, offset: int, data: bytes) -> bytes:
    return struct.pack(">HI", file_id & 0xFFFF, offset) + bytes(data)


def unpack_chunk(d: bytes):
    if len(d) < 6:
        raise FrameError("FILE_CHUNK too short")
    fid, off = struct.unpack(">HI", bytes(d[:6]))
    return fid, off, bytes(d[6:])


def pack_ack(kind: int, file_id: int = 0, base: int = 0, bitmap: int = 0, qual: int = 0) -> bytes:
    return struct.pack(">BHHHB", kind, file_id & 0xFFFF, base & 0xFFFF,
                       bitmap & 0xFFFF, max(0, min(100, int(qual))))


def unpack_ack(d: bytes):
    """-> (kind, file_id, base, bitmap, qual)"""
    if len(d) < 8:
        raise FrameError("ACK too short")
    return struct.unpack(">BHHHB", bytes(d[:8]))


def pack_hello(ver: int = 1, caps: int = 0) -> bytes:
    return bytes([ver & 0xFF, caps & 0xFF])


def unpack_hello(d: bytes):
    if len(d) < 2:
        raise FrameError("HELLO too short")
    return d[0], d[1]


# ---------------------------------------------------------------- sequence helpers
def seq_add(a: int, n: int = 1) -> int:
    return (a + n) & 0xFFFF


def seq_diff(a: int, b: int) -> int:
    """Signed distance a-b in a 16-bit sequence space (range -32768..32767)."""
    d = (a - b) & 0xFFFF
    return d - 0x10000 if d >= 0x8000 else d


def bitmap_from_seqs(base: int, received) -> int:
    """Bit i set = SEQ base+1+i received (base itself is by definition missing)."""
    bm = 0
    for s in received:
        d = seq_diff(s, base) - 1
        if 0 <= d < 16:
            bm |= 1 << d
    return bm


def bitmap_to_seqs(base: int, bitmap: int):
    return [seq_add(base, 1 + i) for i in range(16) if bitmap >> i & 1]


# ---------------------------------------------------------------- unencrypted frames
def seal_plain(typ, dst, src, seq, boot, data, fec=False,
               min_inner=MIN_FRAME_DEFAULT, max_inner=MAX_FRAME_DEFAULT, rng=os.urandom):
    """Complete unencrypted frame (ACK/HELLO/HELLO_REPLY): -> (mode, inner)."""
    if typ in ENCRYPTED_TYPES:
        raise FrameError("seal_plain is only for unencrypted types")
    hdr = pack_header(typ, dst, src, seq, boot, 0)
    body = make_body(data, min_inner, max_inner, 0, rng)
    return default_mode(typ, fec), build_inner(hdr, body)


def open_plain(inner: bytes):
    """CRC-checked INNER -> (Header, DATA) for unencrypted types."""
    h, _, body = check_inner(inner)
    if h.typ in ENCRYPTED_TYPES:
        raise FrameError("encrypted type passed to open_plain")
    return h, read_body(body)
