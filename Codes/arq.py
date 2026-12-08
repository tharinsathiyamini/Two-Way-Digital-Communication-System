"""
arq.py - stop-and-wait state for text messages (plain Python, no GNU Radio).
(Selective-repeat classes for files are added here in Stage 4.)

TextTx : per-peer FIFO, ONE frame in flight per peer, sequence numbers 1,2,3,...
         (16 bit, wraps). Delivery/failure comes from the scheduler status events.
TextRx : duplicate suppression. A TEXT frame is new unless its SEQ equals the last
         accepted SEQ of that sender in the same BOOT session. A different BOOT means
         the sender restarted: state is reset, so a restarted node is never ignored
         (fixes the stale-sequence bug of the old MAC RX blocks).

Long texts (fragmentation)
  A text that fits ONE frame (<= max_text bytes) is sent exactly as before: DATA = the UTF-8
  text. A longer text is cut into fragments; each fragment is its own TEXT frame with its own
  SEQ and its own stop-and-wait ACK / retransmission, sent one after the other. Its DATA is
      FRAG_MARK (0xFE) | MSG_ID (2) | INDEX (2) | COUNT (2) | piece of the UTF-8 text
  0xFE never appears in UTF-8, so a receiver tells fragments from normal texts by the first
  byte. The receiver (Reassembler) collects INDEX 0..COUNT-1 of (sender, BOOT, MSG_ID) and
  shows the text once, when all pieces are there. The sender reports ONE result per message:
  "delivered" after the last fragment's ACK, "failed" as soon as one fragment fails (the
  remaining fragments are dropped; the receiver forgets the incomplete message after
  `timeout` seconds).
"""

import collections
import struct

import frame as P

FRAG_MARK = 0xFE
FRAG_HDR = struct.Struct(">BHHH")            # mark, msg_id, index, count
FRAG_HDR_LEN = FRAG_HDR.size                 # 7 bytes
MAX_MESSAGE = 1_000_000                      # bytes of one (long) text message


def is_fragment(data: bytes) -> bool:
    return len(data) >= FRAG_HDR_LEN and data[0] == FRAG_MARK


def split_message(data: bytes, max_text: int, msg_id: int):
    """-> list of frame DATA: [data] if it fits one frame, else fragments with headers."""
    if len(data) <= max_text:
        return [bytes(data)]
    piece = max_text - FRAG_HDR_LEN
    parts = [data[i:i + piece] for i in range(0, len(data), piece)]
    n = len(parts)
    return [FRAG_HDR.pack(FRAG_MARK, msg_id & 0xFFFF, i, n) + p for i, p in enumerate(parts)]


class _Msg:
    __slots__ = ("frames", "next", "size")

    def __init__(self, frames, size):
        self.frames, self.next, self.size = frames, 0, size


class TextTx:
    def __init__(self, own_id: int, max_text: int = None, max_message: int = MAX_MESSAGE):
        self.own_id = int(own_id)
        self.max_text = P.max_text_bytes() if max_text is None else int(max_text)
        self.max_message = int(max_message)
        self.queues = {}                   # peer -> deque[_Msg]
        self.next_seq = {}
        self.next_msg = {}                 # peer -> next MSG_ID for fragmented messages
        self.inflight = {}                 # peer -> (seq, data)   (the fragment on the air)

    def enqueue(self, peer: int, data: bytes):
        """Queue a message of any length up to max_message. Returns None, or an error string."""
        if not 1 <= peer <= P.MAX_NODE_ID:
            return f"invalid receiver ID {peer}"
        if peer == self.own_id:
            return "that is this node's own ID"
        if not data:
            return "empty message"
        if len(data) > self.max_message:
            return f"message is {len(data)} bytes, maximum is {self.max_message}"
        mid = self.next_msg.get(peer, 1)
        frames = split_message(bytes(data), self.max_text, mid)
        if len(frames) > 1:
            self.next_msg[peer] = (mid + 1) & 0xFFFF
        self.queues.setdefault(peer, collections.deque()).append(_Msg(frames, len(data)))
        return None

    def fragments(self, peer: int):
        """(index, count) of the frame in flight to `peer`, or None."""
        dq = self.queues.get(peer)
        if peer not in self.inflight or not dq:
            return None
        return dq[0].next, len(dq[0].frames)

    def take_ready(self):
        """-> [(peer, seq, data)] for every peer that is idle and has a queued message."""
        out = []
        for peer, dq in self.queues.items():
            if dq and peer not in self.inflight:
                data = dq[0].frames[dq[0].next]
                seq = self.next_seq.get(peer, 1)
                self.next_seq[peer] = P.seq_add(seq)
                self.inflight[peer] = (seq, data)
                out.append((peer, seq, data))
        return out

    def on_status(self, peer: int, seq: int, event: str = "delivered") -> bool:
        """Scheduler result for the frame in flight. True = the MESSAGE is finished (report
        ONE result: delivered after its last fragment, failed after any failed fragment).
        False = stale status, or a fragment was delivered and the next one is due."""
        cur = self.inflight.get(peer)
        if cur is None or cur[0] != seq:
            return False
        del self.inflight[peer]
        dq = self.queues[peer]
        msg = dq[0]
        if event == "delivered" and msg.next + 1 < len(msg.frames):
            msg.next += 1                  # next fragment of the same message
            return False
        dq.popleft()
        return True

    def pending(self, peer: int) -> int:
        """Messages queued or in flight for `peer`."""
        return len(self.queues.get(peer, ()))


class TextRx:
    def __init__(self):
        self.state = {}                    # src -> (boot, last accepted seq)

    def on_text(self, src: int, boot: int, seq: int) -> bool:
        """True = new frame (process it). False = duplicate retransmission.
        Either way the caller sends an ACK."""
        st = self.state.get(src)
        if st is None or st[0] != boot:
            self.state[src] = (boot, seq)
            return True
        if st[1] == seq:
            return False
        self.state[src] = (boot, seq)
        return True


class Reassembler:
    """Collects the fragments of long texts. add() -> the complete message bytes or None."""

    def __init__(self, timeout: float = 120.0, max_message: int = MAX_MESSAGE):
        self.timeout = float(timeout)
        self.max_message = int(max_message)
        self.parts = {}                    # (src, boot, msg_id) -> [count, {index: bytes}, last]

    def add(self, src: int, boot: int, data: bytes, now: float):
        """`data` is a fragment's DATA (is_fragment(data) must be True)."""
        self.purge(now)
        _, mid, idx, count = FRAG_HDR.unpack(bytes(data[:FRAG_HDR_LEN]))
        if count == 0 or idx >= count:
            return None
        for k in [k for k in self.parts if k[0] == src and k[1] != boot]:
            del self.parts[k]              # sender restarted: its old pieces are useless
        key = (src, boot, mid)
        st = self.parts.get(key)
        if st is None or st[0] != count:
            st = self.parts[key] = [count, {}, now]
        st[1][idx] = bytes(data[FRAG_HDR_LEN:])
        st[2] = now
        if sum(len(p) for p in st[1].values()) > self.max_message:
            del self.parts[key]
            return None
        if len(st[1]) < count:
            return None
        del self.parts[key]
        return b"".join(st[1][i] for i in range(count))

    def progress(self, src: int, boot: int, data: bytes):
        """(received, count) of the message this fragment belongs to (after add())."""
        _, mid, _, count = FRAG_HDR.unpack(bytes(data[:FRAG_HDR_LEN]))
        st = self.parts.get((src, boot, mid))
        return (count if st is None else len(st[1])), count

    def purge(self, now: float):
        for k in [k for k, st in self.parts.items() if now - st[2] > self.timeout]:
            del self.parts[k]
