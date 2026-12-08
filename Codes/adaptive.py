"""
adaptive.py - adaptive error control: per-peer FEC controller + the policy the TX Scheduler
asks at every transmission (plain Python, no GNU Radio).

Idea: retransmission (ARQ) is enough on a good channel; on a bad channel (many damaged
frames) rate-1/2 FEC makes frames survive, at twice the airtime. The controller switches
FEC per peer, from CHANNEL damage only - never from ACK timeouts alone, because collisions
cause timeouts too and FEC cannot help against collisions.

Samples (one per valid frame from the peer; each is a percentage 0..100 of damaged frames
over the receiver's last 20 frames, see link.RxPipeline.quality):
  * an ACK frame from the peer carries ITS view of OUR frames (QUAL field)  -> "ack" sample
  * any other valid frame from the peer carries OUR view of THEIR frames    -> "rx"  sample
A frame counts as damaged if a channel check failed (flags / MODE / CRC / FEC) or the FEC
decoder had to correct bits in it, so the number means "raw channel damage" with FEC on
and off.

Silent link ("probe"): if the channel is so bad that almost nothing passes without FEC, no
quality sample ever arrives. So, as a SECOND trigger (never the only evidence used to leave
FEC again), FEC is switched ON when the same frame has been transmitted `timeout_tries` (3)
times and nothing at all has been heard from that peer for `silent_s` (5 s). Collisions can
cause this too; then FEC is merely wasted airtime until clean samples switch it off again.

Decision for one peer, from the mean of its last `window` samples:
   FEC off -> ON  when mean >= on_pct (30)  and  at least min_on_samples (2) samples
   FEC on  -> OFF when mean <= off_pct (10) and  at least min_off_samples (4) samples
              and FEC has been on for min_dwell (10 s)
   between the two thresholds nothing changes (hysteresis). After every switch the window
   is cleared, so the next decision uses only samples taken in the new mode. If no sample
   arrives for `stale` seconds the old samples are dropped before a new one is added.

FecPolicy: the callable the scheduler uses, policy(peer) -> bool. A broadcast frame (HELLO to
0xFF) uses FEC if the default is on or any peer currently uses FEC.
"""

import collections
from dataclasses import dataclass

import frame as P


@dataclass
class AdaptCfg:
    window: int = 8
    on_pct: float = 30.0
    off_pct: float = 10.0
    min_on_samples: int = 2
    min_off_samples: int = 4
    min_dwell: float = 10.0
    stale: float = 120.0
    timeout_tries: int = 3
    silent_s: float = 5.0


class _Peer:
    def __init__(self, now):
        self.samples = collections.deque()
        self.fec = False
        self.since = now
        self.last = None
        self.sent = {}                        # frame key -> transmissions without any reply


class FecController:
    def __init__(self, cfg: AdaptCfg = None):
        self.cfg = cfg or AdaptCfg()
        self.peers = {}

    def state(self, peer) -> bool:
        p = self.peers.get(peer)
        return bool(p and p.fec)

    def damage(self, peer):
        """Mean of the stored samples, or None."""
        p = self.peers.get(peer)
        if not p or not p.samples:
            return None
        return sum(p.samples) / len(p.samples)

    def sample(self, peer: int, qual: float, now: float):
        """Feed one quality sample. -> [(peer, new_state)] if the decision changed."""
        c = self.cfg
        p = self.peers.get(peer)
        if p is None:
            p = self.peers[peer] = _Peer(now)
        if p.last is not None and now - p.last > c.stale:
            p.samples.clear()
        p.last = now
        p.sent.clear()                                   # we heard from the peer
        p.samples.append(max(0.0, min(100.0, float(qual))))
        while len(p.samples) > c.window:
            p.samples.popleft()
        n, mean = len(p.samples), sum(p.samples) / len(p.samples)
        if not p.fec and n >= c.min_on_samples and mean >= c.on_pct:
            return self._switch(peer, p, True, now)
        if (p.fec and n >= c.min_off_samples and mean <= c.off_pct
                and now - p.since >= c.min_dwell):
            return self._switch(peer, p, False, now)
        return []

    def on_sent(self, peer: int, key, now: float):
        """A frame to `peer` went on the air (key identifies it: typ, seq). Repeated
        transmissions of the same frame with silence from the peer switch FEC on."""
        c = self.cfg
        p = self.peers.get(peer)
        if p is None:
            p = self.peers[peer] = _Peer(now)
        p.sent[key] = p.sent.get(key, 0) + 1
        if (not p.fec and p.sent[key] >= c.timeout_tries
                and (p.last is None or now - p.last >= c.silent_s)):
            return self._switch(peer, p, True, now)
        return []

    def _switch(self, peer, p, on, now):
        p.fec, p.since = on, now
        p.samples.clear()
        p.sent.clear()
        return [(peer, on)]

    def report(self, peer):
        p = self.peers.get(peer)
        if p is None:
            return {"peer": peer, "fec": False, "damage": None, "samples": 0}
        return {"peer": peer, "fec": p.fec, "damage": self.damage(peer),
                "samples": len(p.samples)}

    def feed_frame(self, src: int, typ: int, data: bytes, local_qual: int, now: float):
        """Convert one Deframer frame into a sample. ACK -> the peer's QUAL, else our own."""
        if typ == P.TYPE_ACK:
            try:
                q = P.unpack_ack(data)[4]
            except P.FrameError:
                return []
        else:
            q = local_qual
        return self.sample(src, q, now)


class FecPolicy:
    """policy(peer) -> bool, used by the scheduler at every transmit."""

    def __init__(self):
        self.states = {}
        self.default = False

    def set(self, peer: int, on: bool):
        self.states[int(peer)] = bool(on)

    def set_default(self, on: bool):
        self.default = bool(on)

    def __call__(self, peer: int) -> bool:
        if peer == P.BROADCAST:
            return self.default or any(self.states.values())
        return self.states.get(peer, self.default)
