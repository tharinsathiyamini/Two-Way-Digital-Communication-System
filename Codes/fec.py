"""
fec.py - rate-1/2, constraint-length-7 convolutional code with hard-decision Viterbi
decoding (plain Python + numpy, no GNU Radio).

Code
  generators 171 and 133 (octal), K = 7, rate 1/2, 6 tail bits (zero-terminated).
  Polynomial convention: the MSB of a generator is the NEWEST input bit, i.e. for input
  u[t] the 7-bit register is  u[t] u[t-1] ... u[t-6]  and
        out_a[t] = parity(reg & 0o171)      out_b[t] = parity(reg & 0o133)
  Output order per input bit: out_a then out_b. Input bytes are sent MSB first.
  (Free distance 10: ANY 4 or fewer bit errors in a frame are always corrected.)

Frame size
  n input bytes -> 8n + 6 trellis steps -> 16n + 12 coded bits -> packed MSB first into
  exactly 2n + 2 bytes (4 zero pad bits at the end). The receiver therefore recovers n
  from the coded length alone: n = (m - 2) / 2. No length field is needed.

Interleaving (INTERLEAVE = True, the same on every node)
  Hard-decision Viterbi corrects scattered errors well but a burst of 6+ consecutive bit
  errors always kills a frame (a timing slip or interference burst on a real link looks
  like that). The coded bits are therefore sent in the order  out[i] = coded[(i*s) mod L]
  (a stride permutation, L = 16n+12, gcd(s, L) = 1, s about L/32 but at least 15), which
  turns a channel burst into isolated errors spaced >= s coded bits apart. The length
  stays 2n+2 bytes. Random errors are unaffected.

Where it sits (see link.py): INNER (header | body | CRC-32) is encoded as one block, then
MODE x3 is prepended and the result is byte-stuffed. Decoding is the mirror image; the
CRC-32 is checked AFTER decoding, so a frame is only accepted if it is bit-exact.

decode_ex() also returns the number of channel bit errors the decoder corrected (the
Hamming distance of the best path). The receiver counts a frame with corrections as
"damaged" for link-quality purposes, so the quality measure means the same thing with
FEC on and off (otherwise FEC would hide the bad channel from the controller that
decided to switch it on).
"""

import numpy as np

import frame as P

K = 7
N_STATES = 1 << (K - 1)                       # 64
GENERATORS = (0o171, 0o133)
TAIL_BITS = K - 1
INTERLEAVE = True                             # must be identical on all nodes


class FecError(P.FrameError):
    """Invalid coded length."""


def coded_len(n: int) -> int:
    """Coded bytes for n input bytes."""
    return 2 * n + 2


def data_len(m: int) -> int:
    """Input bytes for m coded bytes (raises FecError if m cannot come from encode())."""
    if m < 4 or m % 2:
        raise FecError(f"coded length {m} is not 2n+2 with n >= 1")
    return (m - 2) // 2


# ---------------------------------------------------------------- encoder
def _taps(g):
    return [(K - 1) - j for j in range(K) if g >> j & 1]          # delay k of each tap


_TAPS = tuple(_taps(g) for g in GENERATORS)


def encode_bits(bits: np.ndarray) -> np.ndarray:
    """bits (uint8 0/1, length L) -> coded bits (length 2*(L+6)), tail appended."""
    u = np.concatenate([np.asarray(bits, dtype=np.uint8), np.zeros(TAIL_BITS, np.uint8)])
    pad = np.concatenate([np.zeros(K - 1, np.uint8), u])
    n = len(u)
    out = np.empty(2 * n, dtype=np.uint8)
    for i, taps in enumerate(_TAPS):
        acc = np.zeros(n, np.uint8)
        for k in taps:
            acc ^= pad[K - 1 - k:K - 1 - k + n]
        out[i::2] = acc
    return out


_PERM_CACHE = {}


def _perm(L: int) -> np.ndarray:
    """Stride permutation of range(L): out[i] = coded[perm[i]]."""
    p = _PERM_CACHE.get(L)
    if p is None:
        s = max(15, L // 32)
        while np.gcd(s, L) != 1:
            s += 1
        p = (np.arange(L, dtype=np.int64) * s) % L
        _PERM_CACHE[L] = p
    return p


def encode(inner: bytes) -> bytes:
    """INNER bytes -> coded bytes (2n+2 of them)."""
    if not inner:
        raise FecError("nothing to encode")
    bits = np.unpackbits(np.frombuffer(bytes(inner), dtype=np.uint8))
    coded = encode_bits(bits)
    if INTERLEAVE:
        coded = coded[_perm(len(coded))]
    return np.packbits(coded).tobytes()


# ---------------------------------------------------------------- decoder
def _tables():
    """Per new state s' = h*32 + j, the two predecessors are 2j (b=0) and 2j+1 (b=1),
    the input bit is h. BM[rx][b] is a (2,32) array: Hamming distance between the received
    2-bit symbol rx and the symbol expected on that branch."""
    exp = np.zeros((2, 2, 32), dtype=np.int8)                       # [b][h][j] -> symbol
    for h in range(2):
        for j in range(32):
            for b in range(2):
                prev = ((j << 1) | b)
                reg = (h << (K - 1)) | prev
                a = bin(reg & GENERATORS[0]).count("1") & 1
                c = bin(reg & GENERATORS[1]).count("1") & 1
                exp[b, h, j] = (a << 1) | c
    pop = np.array([0, 1, 1, 2], dtype=np.int32)
    bm = np.empty((4, 2, 2, 32), dtype=np.int32)                     # [rx][b][h][j]
    for rx in range(4):
        for b in range(2):
            bm[rx, b] = pop[rx ^ exp[b].astype(np.int32)]
    return bm


_BM = _tables()
_BIG = 1 << 20


def decode_bits(coded_bits: np.ndarray):
    """coded bits (even length 2T, hard decisions) -> (info bits incl. tail, errors)."""
    r = np.asarray(coded_bits, dtype=np.uint8)
    T = len(r) // 2
    sym = (r[0::2].astype(np.int32) << 1) | r[1::2].astype(np.int32)
    pm = np.full(N_STATES, _BIG, dtype=np.int32)
    pm[0] = 0
    dec = np.empty((T, 2, 32), dtype=bool)
    for t in range(T):
        bm0 = _BM[sym[t], 0]
        bm1 = _BM[sym[t], 1]
        m0 = pm[0::2] + bm0                                          # (2,32) via broadcasting
        m1 = pm[1::2] + bm1
        d = m1 < m0
        dec[t] = d
        pm = np.minimum(m0, m1).reshape(N_STATES)
    flat = dec.reshape(T, N_STATES)
    out = np.empty(T, dtype=np.uint8)
    s = 0                                                            # zero-terminated
    for t in range(T - 1, -1, -1):
        out[t] = s >> (K - 2)                                        # newest input bit = MSB
        s = ((s & 31) << 1) | int(flat[t, s])
    return out, int(pm[0])


def decode_ex(coded: bytes):
    """coded bytes -> (INNER bytes, corrected channel bit errors). Raises FecError."""
    n = data_len(len(coded))
    bits = np.unpackbits(np.frombuffer(bytes(coded), dtype=np.uint8))[:2 * (8 * n + TAIL_BITS)]
    if INTERLEAVE:
        de = np.empty_like(bits)
        de[_perm(len(bits))] = bits
        bits = de
    info, errors = decode_bits(bits)
    return np.packbits(info[:8 * n]).tobytes(), errors


def decode(coded: bytes) -> bytes:
    """coded bytes -> INNER bytes (the hook signature used by link.RxPipeline)."""
    return decode_ex(coded)[0]
