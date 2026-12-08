"""
framing.py - HDLC-style byte stuffing and flag handling (plain Python, no GNU Radio).

On-air frame = FLAG + stuff(wire) + FLAG
    FLAG = 0x7E, ESC = 0x7D
    stuff:   0x7D -> 0x7D 0x5D ,  0x7E -> 0x7D 0x5E
    destuff: 0x7D x -> (x ^ 0x20), only x in {0x5D, 0x5E} is legal

Rules enforced on RX (FramingError is raised, caller drops the frame):
  * first and last byte must be FLAG
  * no raw FLAG may appear between the two flags
  * ESC must be followed by 0x5D or 0x5E (so ESC at the end, ESC ESC, ESC <other> are errors)

Stuffing is applied AFTER encryption, CRC and FEC; destuffing is the FIRST RX step.
"""

FLAG = 0x7E
ESC = 0x7D
ESC_XOR = 0x20

_FLAG_B = bytes([FLAG])
_ESC_B = bytes([ESC])


class FramingError(ValueError):
    """Malformed on-air frame (missing flag, bad escape sequence, ...)."""


def stuff(data: bytes) -> bytes:
    """Escape every ESC and FLAG byte. ESC is replaced first, then FLAG; the
    ESC bytes introduced by the second replace are not processed again."""
    data = bytes(data)
    return data.replace(b"\x7d", b"\x7d\x5d").replace(b"\x7e", b"\x7d\x5e")


def destuff(data: bytes) -> bytes:
    """Inverse of stuff(). Raises FramingError on a raw FLAG or an invalid escape."""
    data = bytes(data)
    if _FLAG_B in data:
        raise FramingError("raw FLAG byte inside frame body")
    if _ESC_B not in data:
        return data
    parts = data.split(_ESC_B)
    out = [parts[0]]
    for p in parts[1:]:
        # p must start with 0x5D or 0x5E; empty means ESC at end or ESC ESC
        if not p or p[0] not in (0x5D, 0x5E):
            raise FramingError("invalid escape sequence")
        out.append(bytes([p[0] ^ ESC_XOR]))
        out.append(p[1:])
    return b"".join(out)


def add_flags(stuffed: bytes) -> bytes:
    return _FLAG_B + bytes(stuffed) + _FLAG_B


def strip_flags(air: bytes) -> bytes:
    """Remove the leading and trailing FLAG; raise FramingError if either is missing."""
    air = bytes(air)
    if len(air) < 2:
        raise FramingError("frame shorter than two flags")
    if air[0] != FLAG or air[-1] != FLAG:
        raise FramingError("missing start/end flag")
    return air[1:-1]


def to_air(wire: bytes) -> bytes:
    """wire -> FLAG + stuffed(wire) + FLAG"""
    return add_flags(stuff(wire))


def from_air(air: bytes) -> bytes:
    """FLAG + stuffed + FLAG -> wire (raises FramingError)"""
    return destuff(strip_flags(air))


def max_air_len(wire_len: int) -> int:
    """Worst case on-air length (every byte escaped) for a wire of wire_len bytes."""
    return 2 * wire_len + 2
