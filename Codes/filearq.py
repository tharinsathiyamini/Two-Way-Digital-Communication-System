"""
filearq.py - file transfer: chunking, Selective Repeat ARQ with bitmap ACKs,
reassembly, chunk-size adaptation (plain Python, no GNU Radio).

Protocol (frame layouts are in frame.py)
  FILE_START  SEQ 0  : FILE_ID, SIZE, NAME.  The sender waits for its ACK before any chunk.
  FILE_CHUNK  SEQ 1.. : FILE_ID, OFFSET, data.  Chunks are cut lazily at send time, so
                        the current chunk size always applies; each carries its byte offset
                        so the receiver writes them in any order.
  ACK (KIND 1): FILE_ID, BASE = lowest SEQ not yet received, BITMAP bit i = SEQ BASE+1+i
                received, QUAL = receiver's percentage of damaged frames.
  The receiver sends ONE ACK every `ack_every` frames, or `ack_delay` s after the first
  unacknowledged frame, and at once for START and for completion - never one per chunk.

Selective Repeat
  Sender window = 8 SEQs counted from its lowest unacknowledged SEQ; the receiver accepts
  SEQs up to 16 beyond its base (the bitmap reach), so 8 <= 16 and the 16-bit SEQ space
  (65536) is far above 2 x window. A chunk is timed from the moment the scheduler reports
  it on the air ("sent"), timeout = retx_timeout (>= ack_delay + round trip), doubled per
  try up to 4x. A timed-out chunk is resent with a NEW seal (new CTR, same plaintext), so
  no nonce is ever reused.

Splitting: a chunk that timed out `split_after` times and is longer than min_chunk is cut
  in two. The first half keeps the SEQ (so the receiver's cumulative base cannot stall
  behind an abandoned SEQ), the second half gets a NEW SEQ; the receiver tolerates the
  overlap because it writes by offset. A split is deferred if the new SEQ would fall
  outside the receiver's 16-SEQ reach.

Chunk size (ChunkSizer): max chunk starts at max_chunk. It shrinks x0.75 when an ACK reports
  QUAL >= q_hi, or after `shrink_after_timeouts` timeouts in a row with no progress (the
  receiver may not even hear the frames). It grows +grow_step bytes after `grow_after_acks`
  consecutive ACKs with progress and QUAL <= q_lo. Between the two thresholds it holds.

Sender / receiver are state machines driven by a clock argument (testable with a virtual
clock). Their methods return lists of action tuples; the GNU Radio block executes them.
"""

import os
import re
import time
from dataclasses import dataclass

import frame as P

HARD_WINDOW = 16                       # bitmap reach: receiver accepts BASE+1 .. BASE+16

_EXT_SIGNATURES = [
    (b"\xff\xd8\xff", ".jpg"), (b"\x89PNG\r\n\x1a\n", ".png"), (b"GIF8", ".gif"),
    (b"BM", ".bmp"), (b"ID3", ".mp3"), (b"OggS", ".ogg"), (b"fLaC", ".flac"),
    (b"%PDF", ".pdf"),
]


def detect_ext(data: bytes) -> str:
    if data[:4] == b"RIFF" and data[8:12] == b"WAVE":
        return ".wav"
    for sig, ext in _EXT_SIGNATURES:
        if data.startswith(sig):
            return ext
    return ".bin"


def safe_name(name: str) -> str:
    return re.sub(r"[^\w.\- ]", "_", os.path.basename(name)).strip() or "file"


@dataclass
class FileCfg:
    window: int = 8
    min_chunk: int = 23                # data bytes in a minimum-size (64 B) frame
    max_chunk: int = 215               # data bytes in a maximum-size (256 B) frame
    retx_timeout: float = 1.6
    max_tries: int = 12
    split_after: int = 3
    queued_timeout: float = 20.0
    shrink_after_timeouts: int = 3
    shrink_factor: float = 0.75
    q_hi: int = 30
    q_lo: int = 10
    grow_step: int = 16
    grow_after_acks: int = 5
    ack_every: int = 4
    ack_delay: float = 1.0
    rx_timeout: float = 60.0
    max_file_bytes: int = 5_000_000
    max_seq: int = 60000               # abort rather than wrap the SEQ space
    out_dir: str = "received_files"


class IntervalSet:
    """Union of [start, end) byte ranges (chunks may overlap after a split)."""

    def __init__(self):
        self.iv = []

    def add(self, a: int, b: int):
        if b <= a:
            return
        out, placed = [], False
        for s, e in self.iv:
            if e < a:
                out.append((s, e))
            elif b < s:
                if not placed:
                    out.append((a, b))
                    placed = True
                out.append((s, e))
            else:
                a, b = min(a, s), max(b, e)
        if not placed:
            out.append((a, b))
        self.iv = out

    def total(self) -> int:
        return sum(e - s for s, e in self.iv)


class ChunkSizer:
    def __init__(self, cfg: FileCfg):
        self.cfg = cfg
        self.cur = cfg.max_chunk
        self._good = 0

    def current(self) -> int:
        return self.cur

    def shrink(self):
        self.cur = max(self.cfg.min_chunk, int(self.cur * self.cfg.shrink_factor))
        self._good = 0

    def on_ack(self, qual: int, progress: int):
        c = self.cfg
        if qual >= c.q_hi:
            self.shrink()
        elif progress and qual <= c.q_lo:
            self._good += 1
            if self._good >= c.grow_after_acks:
                self.cur = min(c.max_chunk, self.cur + c.grow_step)
                self._good = 0
        elif qual > c.q_lo:
            self._good = 0                         # hold in the hysteresis band

    def on_timeouts(self, in_row: int) -> bool:
        """True if the size was reduced (caller then resets its in-a-row counter)."""
        if in_row >= self.cfg.shrink_after_timeouts:
            self.shrink()
            return True
        return False


# ====================================================================== sender
class Chunk:
    __slots__ = ("seq", "off", "length", "acked", "state", "tries", "deadline", "queued_at")

    def __init__(self, seq, off, length):
        self.seq, self.off, self.length = seq, off, length
        self.acked = False
        self.state = "idle"            # idle -> queued (given to scheduler) -> sent (on air)
        self.tries = 0
        self.deadline = 0.0
        self.queued_at = 0.0


class FileSender:
    """Actions returned: ("start", file_id, size, name), ("chunk", seq, offset, data),
    ("log", text), ("done", seconds), ("failed", reason)."""

    def __init__(self, peer, file_id, name, data: bytes, cfg: FileCfg, sizer: ChunkSizer = None):
        self.peer, self.file_id, self.name = int(peer), int(file_id) & 0xFFFF, name
        self.data, self.size, self.cfg = bytes(data), len(data), cfg
        self.sizer = sizer or ChunkSizer(cfg)
        self.phase = "start"                       # start -> data -> done | failed
        self.start_state, self.start_tries = "idle", 0
        self.start_deadline = self.start_queued = 0.0
        self.chunks = {}
        self.next_off, self.next_seq, self.base = 0, 1, 1
        self.acked_bytes = 0
        self.t0 = None
        self.timeouts_in_row = 0
        self.splits = self.retransmissions = 0
        self._last_size = self.sizer.cur

    # ------------------------------------------------------------ helpers
    def _timeout(self, tries):
        return self.cfg.retx_timeout * min(4, 2 ** max(0, tries - 1))

    def _unacked(self):
        return sorted((c for c in self.chunks.values() if not c.acked), key=lambda c: c.seq)

    def _fail(self, reason, acts):
        self.phase = "failed"
        acts.append(("failed", reason))

    # ------------------------------------------------------------ events
    def on_sent(self, typ, seq, tx_end):
        """The scheduler put the frame on the air; start its timer from tx_end."""
        if typ == P.TYPE_FILE_START:
            if self.phase == "start" and self.start_state == "queued":
                self.start_state = "sent"
                self.start_deadline = tx_end + self._timeout(self.start_tries)
        elif typ == P.TYPE_FILE_CHUNK:
            c = self.chunks.get(seq)
            if c is not None and c.state == "queued" and not c.acked:
                c.state = "sent"
                c.deadline = tx_end + self._timeout(c.tries)

    def on_ack(self, file_id, base, bitmap, qual, now):
        acts = []
        if file_id != self.file_id or self.phase in ("done", "failed"):
            return acts
        if self.phase == "start":
            if P.seq_diff(base, 1) >= 0:
                self.phase = "data"
                acts.append(("log", "receiver accepted the file header"))
            return acts
        got = set(P.bitmap_to_seqs(base, bitmap))
        progress = 0
        for c in self._unacked():
            if P.seq_diff(c.seq, base) < 0 or c.seq in got:
                c.acked = True
                self.acked_bytes += c.length
                progress += 1
        un = self._unacked()
        self.base = un[0].seq if un else self.next_seq
        if progress:
            self.timeouts_in_row = 0
        self.sizer.on_ack(qual, progress)
        if self.sizer.cur != self._last_size:
            acts.append(("log", f"chunk size {self._last_size} -> {self.sizer.cur} bytes "
                                f"(receiver reports {qual}% damaged frames)"))
            self._last_size = self.sizer.cur
        if self.next_off >= self.size and not un:
            self.phase = "done"
            acts.append(("done", now - (self.t0 or now)))
        return acts

    # ------------------------------------------------------------ the clock
    def tick(self, now):
        acts = []
        if self.phase in ("done", "failed"):
            return acts
        if self.t0 is None:
            self.t0 = now
        if self.phase == "start":
            self._tick_start(now, acts)
        else:
            self._tick_data(now, acts)
        return acts

    def _tick_start(self, now, acts):
        if self.start_state == "sent" and now >= self.start_deadline:
            if self.start_tries >= self.cfg.max_tries:
                return self._fail("receiver did not answer the file header", acts)
            self.start_state = "idle"
        elif self.start_state == "queued" and now - self.start_queued > self.cfg.queued_timeout:
            self.start_state = "idle"
        if self.start_state == "idle":
            self.start_state = "queued"
            self.start_tries += 1
            self.start_queued = now
            acts.append(("start", self.file_id, self.size, self.name))

    def _tick_data(self, now, acts):
        timeouts = 0
        for c in self._unacked():
            if c.state == "sent" and now >= c.deadline:
                timeouts += 1
                if c.tries >= self.cfg.max_tries:
                    return self._fail(f"chunk {c.seq} not acknowledged after {c.tries} tries", acts)
                self.retransmissions += 1
                if (c.tries >= self.cfg.split_after and c.length > self.cfg.min_chunk
                        and self.next_seq - self.base < HARD_WINDOW - 1):
                    self._split(c, acts)
                else:
                    c.state = "idle"
            elif c.state == "queued" and now - c.queued_at > self.cfg.queued_timeout:
                c.state = "idle"
        if timeouts:
            self.timeouts_in_row += timeouts
            if self.sizer.on_timeouts(self.timeouts_in_row):
                self.timeouts_in_row = 0
                acts.append(("log", f"{self.cfg.shrink_after_timeouts} timeouts in a row: "
                                    f"chunk size -> {self.sizer.cur} bytes"))
                self._last_size = self.sizer.cur
        if self.next_seq >= self.cfg.max_seq:
            return self._fail("sequence space exhausted", acts)

        for c in self._unacked():                                  # resend first
            if c.state == "idle":
                self._emit(c, now, acts)
        while self.next_off < self.size and self.next_seq - self.base < self.cfg.window:
            n = min(self.sizer.current(), self.size - self.next_off)
            c = Chunk(self.next_seq, self.next_off, n)
            self.chunks[c.seq] = c
            self.next_seq += 1
            self.next_off += n
            self._emit(c, now, acts)

    def _emit(self, c: Chunk, now, acts):
        c.state, c.queued_at = "queued", now
        c.tries += 1
        acts.append(("chunk", c.seq, c.off, self.data[c.off:c.off + c.length]))

    def _split(self, c: Chunk, acts):
        first = c.length // 2
        second = Chunk(self.next_seq, c.off + first, c.length - first)
        self.next_seq += 1
        self.chunks[second.seq] = second
        c.length = first
        c.tries, c.state = 0, "idle"
        self.splits += 1
        self.sizer.shrink()
        acts.append(("log", f"chunk {c.seq} keeps failing: split into {first} + "
                            f"{second.length} bytes (new seq {second.seq})"))


# ====================================================================== receiver
class RxTransfer:
    def __init__(self, file_id, size, name, now, boot=None):
        self.file_id, self.size, self.name = file_id, size, name
        self.boot = boot                             # sender's BOOT id (None = unknown)
        self.buf = bytearray(size)
        self.cov = IntervalSet()
        self.base = 1
        self.got = set()
        self.unacked = 0
        self.ack_due = None
        self.qual = 0
        self.saved = False
        self.t0 = self.last = now
        self.shown = 0


class FileRx:
    """Actions returned: ("ack", src, file_id, base, bitmap, qual), ("log", text),
    ("saved", src, name, path, size, seconds)."""

    def __init__(self, cfg: FileCfg):
        self.cfg = cfg
        self.t = {}                                  # src -> RxTransfer

    def _check_boot(self, src, boot, acts):
        """A different BOOT from the same sender means it restarted: forget its transfer."""
        st = self.t.get(src)
        if st is not None and boot is not None and st.boot is not None and st.boot != boot:
            if not st.saved:
                acts.append(("log", f"from {src:02d}: sender restarted - unfinished "
                                    f"'{st.name}' discarded"))
            del self.t[src]

    def on_start(self, src, file_id, size, name, qual, now, boot=None):
        acts = []
        self._check_boot(src, boot, acts)
        if size <= 0 or size > self.cfg.max_file_bytes:
            acts.append(("log", f"from {src:02d}: refused '{name}' ({size} bytes; limit "
                                f"{self.cfg.max_file_bytes})"))
            return acts
        st = self.t.get(src)
        if st is not None and st.file_id == file_id:               # duplicate START
            st.qual, st.last = qual, now
            self._note(st, src, acts, immediate=True)
            return acts
        if st is not None and not st.saved:
            acts.append(("log", f"from {src:02d}: unfinished '{st.name}' discarded "
                                f"(new transfer started)"))
        st = RxTransfer(file_id, size, name, now, boot)
        st.qual = qual
        self.t[src] = st
        acts.append(("log", f"from {src:02d}: receiving '{name}' ({size} bytes)"))
        self._note(st, src, acts, immediate=True)
        return acts

    def on_chunk(self, src, seq, file_id, offset, data, qual, now, boot=None):
        acts = []
        self._check_boot(src, boot, acts)
        st = self.t.get(src)
        if st is None or st.file_id != file_id:
            acts.append(("log", f"chunk from {src:02d} without a matching file header - ignored"))
            return acts
        if offset + len(data) > st.size:
            acts.append(("log", f"malformed chunk from {src:02d} (beyond end of file) - ignored"))
            return acts
        st.last, st.qual = now, qual
        d = P.seq_diff(seq, st.base)
        if d < 0 or seq in st.got:
            pass                                                   # duplicate: just ACK later
        elif d > HARD_WINDOW:
            acts.append(("log", f"chunk seq {seq} from {src:02d} outside the window - ignored"))
            return acts
        else:
            st.buf[offset:offset + len(data)] = data
            st.cov.add(offset, offset + len(data))
            st.got.add(seq)
            while st.base in st.got:
                st.got.discard(st.base)
                st.base = P.seq_add(st.base)
            pct = 100 * st.cov.total() // st.size
            if pct >= st.shown + 10 and st.cov.total() < st.size:
                st.shown = pct - pct % 10
                acts.append(("log", f"from {src:02d}: '{st.name}' {st.shown} %"))
        complete = False
        if not st.saved and st.cov.total() >= st.size:
            complete = True
            st.saved = True
            try:
                path = self._save(src, st.name, bytes(st.buf))
                acts.append(("saved", src, st.name, path, st.size, now - st.t0))
            except OSError as exc:
                acts.append(("log", f"from {src:02d}: '{st.name}' received but could not be "
                                    f"saved: {exc}"))
        self._note(st, src, acts, immediate=complete)
        return acts

    def tick(self, now):
        acts = []
        for src, st in list(self.t.items()):
            if st.ack_due is not None and now >= st.ack_due:
                self._emit_ack(st, src, acts)
            if not st.saved and now - st.last > self.cfg.rx_timeout:
                acts.append(("log", f"from {src:02d}: '{st.name}' timed out "
                                    f"({st.cov.total()}/{st.size} bytes) - discarded"))
                del self.t[src]
        return acts

    # ------------------------------------------------------------ ACK policy
    def _note(self, st, src, acts, immediate):
        st.unacked += 1
        if immediate or st.unacked >= self.cfg.ack_every:
            self._emit_ack(st, src, acts)
        elif st.ack_due is None:
            st.ack_due = st.last + self.cfg.ack_delay

    def _emit_ack(self, st, src, acts):
        acts.append(("ack", src, st.file_id, st.base, P.bitmap_from_seqs(st.base, st.got), st.qual))
        st.unacked, st.ack_due = 0, None

    # ------------------------------------------------------------ saving
    def _save(self, src, name, data):
        base = safe_name(name)
        if not os.path.splitext(base)[1]:
            base += detect_ext(data)
        out_dir = os.path.expanduser(self.cfg.out_dir)
        path = os.path.join(out_dir, f"from{src:02d}_{base}")
        if os.path.exists(path):
            stem, ext = os.path.splitext(path)
            path = f"{stem}_{time.strftime('%Y%m%d_%H%M%S')}{ext}"
        os.makedirs(out_dir, exist_ok=True)
        with open(path, "wb") as f:
            f.write(data)
        return path
