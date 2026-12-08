"""
link.py - TX frame builder and RX pipeline (plain Python, no GNU Radio).
The GNU Radio blocks are thin wrappers around these two classes.

TX:  TxBuilder.build()   header + (encrypt | plain) + CRC-32  -> Sealed (stored by the
                          scheduler for retransmission)
     TxBuilder.to_air()  [FEC] + MODE x3 + byte stuffing + flags -> bytes for
                          PDU-to-Tagged-Stream (called at every transmit)
RX:  RxPipeline.process() flags/destuff -> MODE vote -> [FEC decode] -> CRC-32 ->
                          address filter -> decrypt -> RxResult
"""

import collections
import os
from dataclasses import dataclass, field

import crypto
import frame as P
import framing as F


# ================================================================== TX
@dataclass(frozen=True)
class Sealed:
    mode: int          # MODE byte without the FEC bit
    inner: bytes       # HEADER | BODY | CRC32  (stored for retransmission)
    typ: int
    dst: int
    seq: int
    ctr: int           # 0 for unencrypted frames
    boot: int


class TxBuilder:
    def __init__(self, own_id, cipher: crypto.FrameCipher,
                 min_inner=P.MIN_FRAME_DEFAULT, max_inner=P.MAX_FRAME_DEFAULT,
                 rng=os.urandom):
        if not 1 <= int(own_id) <= P.MAX_NODE_ID:
            raise P.FrameError("own_id must be 1..99")
        self.own_id = int(own_id)
        self.cipher = cipher
        self.min_inner = int(min_inner)
        self.max_inner = int(max_inner)
        self.rng = rng

    @property
    def boot(self):
        return self.cipher.boot

    def build(self, typ, dst, seq, data) -> Sealed:
        dst = int(dst)
        if not (1 <= dst <= P.MAX_NODE_ID or dst == P.BROADCAST):
            raise P.FrameError(f"invalid destination {dst}")
        if dst == self.own_id:
            raise P.FrameError("destination is this node")
        data = bytes(data)
        if typ in P.ENCRYPTED_TYPES:
            mode, inner, ctr = self.cipher.seal(typ, dst, seq, data, None,
                                                self.min_inner, self.max_inner, self.rng)
        else:
            mode, inner = P.seal_plain(typ, dst, self.own_id, seq, self.boot, data,
                                       False, self.min_inner, self.max_inner, self.rng)
            ctr = 0
        return Sealed(mode, inner, typ, dst, int(seq) & 0xFFFF, ctr, self.boot)

    @staticmethod
    def to_air(mode, inner, fec=False, fec_encode=None) -> bytes:
        """INNER -> on-air bytes. fec_encode(inner)->bytes is supplied by fec.py (Stage 6)."""
        if fec:
            if fec_encode is None:
                raise P.FrameError("FEC requested but no encoder available")
            mode |= P.MODE_FEC
            payload = fec_encode(inner)
        else:
            mode &= ~P.MODE_FEC & 0xFF
            payload = inner
        return F.to_air(P.wire_pack(mode, payload))


# ================================================================== RX
@dataclass
class RxResult:
    status: str                        # "ok" or "drop_*"
    header: P.Header = None
    data: bytes = b""
    mode: int = 0
    detail: str = ""
    qual: int = 0                      # % damaged frames among the last `window`
    fec_errors: int = 0                # channel bit errors the FEC decoder corrected


class RxPipeline:
    # statuses that count as channel damage in the quality window
    _BAD = ("drop_flags", "drop_mode", "drop_crc", "drop_fec_decode")

    def __init__(self, own_id, cipher: crypto.FrameCipher, fec_decode=None, window=20):
        self.own_id = int(own_id)
        self.cipher = cipher
        self.fec_decode = fec_decode
        self._win = collections.deque(maxlen=int(window))
        self.counts = collections.Counter()

    def quality(self) -> int:
        """Percentage of damaged frames in the sliding window (0..100)."""
        if not self._win:
            return 0
        return round(100 * sum(self._win) / len(self._win))

    def _end(self, status, detail="", fec_errors=0, **kw) -> RxResult:
        """A frame is "damaged" if it failed a channel check OR the FEC decoder had to
        correct bits in it. That keeps `qual` meaning "raw channel damage" with FEC on and
        off, so a controller that switched FEC on because of a bad channel does not see the
        damage disappear and switch it off again."""
        self.counts[status] += 1
        if fec_errors > 0 and status != "drop_fec_decode":
            self.counts["fec_corrected"] += 1
        if status != "drop_fec":                  # FEC-without-decoder: not channel damage
            self._win.append(1 if (status in self._BAD or fec_errors > 0) else 0)
        return RxResult(status, detail=detail, qual=self.quality(), fec_errors=fec_errors, **kw)

    def process(self, air: bytes) -> RxResult:
        try:
            wire = F.from_air(air)
        except F.FramingError as e:
            return self._end("drop_flags", str(e))
        try:
            mode, payload = P.wire_unpack(wire)
        except P.FrameError as e:
            return self._end("drop_mode", str(e))

        fec_errors = 0
        if mode & P.MODE_FEC:
            if self.fec_decode is None:
                return self._end("drop_fec", "FEC frame but FEC decoder not installed", mode=mode)
            try:
                out = self.fec_decode(payload)
                if isinstance(out, tuple):          # fec.decode_ex -> (bytes, corrected errors)
                    payload, fec_errors = out
                else:                               # plain decoder -> bytes
                    payload = out
            except Exception as e:
                return self._end("drop_fec_decode", str(e), mode=mode)

        try:
            h, hb, body = P.check_inner(payload)
        except P.CrcError as e:
            return self._end("drop_crc", str(e), mode=mode, fec_errors=fec_errors)
        except P.FrameError as e:                  # CRC ok, header invalid
            return self._end("drop_hdr", str(e), mode=mode, fec_errors=fec_errors)

        if h.src == self.own_id:
            return self._end("drop_self", "own transmission", header=h, mode=mode, fec_errors=fec_errors)
        if h.dst != self.own_id and h.dst != P.BROADCAST:
            return self._end("drop_addr", f"for {h.dst}", header=h, mode=mode, fec_errors=fec_errors)
        if (h.typ in P.ENCRYPTED_TYPES) != bool(mode & P.MODE_ENC):
            return self._end("drop_hdr", "MODE.ENC does not match TYPE", header=h, mode=mode, fec_errors=fec_errors)

        try:
            if h.typ in P.ENCRYPTED_TYPES:
                data = self.cipher.decrypt_body(mode, h, hb, body)
            else:
                data = P.read_body(body)
        except crypto.CryptoError as e:
            return self._end("drop_auth", str(e), header=h, mode=mode, fec_errors=fec_errors)
        except P.FrameError as e:
            return self._end("drop_hdr", str(e), header=h, mode=mode, fec_errors=fec_errors)
        return self._end("ok", header=h, data=data, mode=mode, fec_errors=fec_errors)
