"""
txsched.py - TX scheduler core: priority queue + non-persistent CSMA/CA +
stop-and-wait retransmission + ACK fast path (plain Python, no GNU Radio).

It is a pure state machine driven by tick(now) with an injectable clock and RNG,
so it can be tested with a virtual clock. The GNU Radio block only feeds it
events and publishes what it produces.

Classes (highest first)
  ack  : ACK frames. Sent `sifs` after submission WITHOUT carrier sensing.
  high : TEXT, HELLO ... (MODE.PRIO set). Contention window cw_high = (2, 8) slots.
  low  : FILE frames.                      Contention window cw_low  = (16, 64) slots.

Non-persistent CSMA/CA for one frame
  1. draw a random back-off of N slots (N uniform in the class window)
  2. wait; do NOT sense while waiting
  3. at the end of the back-off sense ONCE: idle -> transmit
                                              busy -> draw a new back-off (the upper
                                              bound doubles per busy result, max
                                              2**max_backoff_doublings) and go to 2
  After `max_defer` seconds of deferring the frame is sent anyway (logged).
  If a high frame arrives while a low frame is backing off, the low frame goes back
  to the head of its queue and the high frame starts its own back-off (no waiting
  behind file traffic).

Inter-chunk gap (Stage 5)
  After every transmission of a LOW frame the scheduler will not start contending for
  the next LOW frame for `low_gap` seconds (counted from the end of that burst). The
  channel is therefore guaranteed idle for at least that long (plus the next low
  back-off), so a text of ours (own back-off 2..8 slots) or any frame of the peer (text,
  file ACK, HELLO) gets in between two file chunks. HIGH frames are never held back by
  the gap.

Retransmission (frames submitted with meta["arq"] = 1, keyed by (dst, seq))
  The scheduler keeps the sealed INNER bytes and resends them unchanged when no ACK
  arrives within the RTO (never re-encrypted). RTO = srtt + 4*rttvar (Jacobson, Karn:
  retransmitted frames give no RTT sample), doubled per retry, clamped to
  [min_rto, max_rto]. After max_retries retransmissions a "failed" status is emitted.

Events returned by tick():
  Event("tx",     {"air", "duration", "typ", "peer", "seq", "try", "fec", "cls"})
  Event("status", {"event": "delivered"|"failed", "peer", "seq", "typ", "tries", "rtt"})
  Event("status", {"event": "sent", "peer", "seq", "typ", "try", "tx_end"})   (only for frames
                   submitted with meta["report"]=1; tx_end is in the caller's clock domain)
  Event("log",    "text")
`duration` is the time the sensor must be told to ignore (own transmission):
padded burst length at the Pluto buffer size + tx_margin.
"""

import collections
import math
import random
from dataclasses import dataclass

import frame as P
import link

Event = collections.namedtuple("Event", "kind data")


@dataclass
class SchedConfig:
    slot_time: float = 0.010
    sifs: float = 0.005
    cw_high: tuple = (2, 8)
    cw_low: tuple = (16, 64)
    max_backoff_doublings: int = 3
    low_gap: float = 0.05
    init_rto: float = 0.8
    min_rto: float = 0.3
    max_rto: float = 3.0
    max_retries: int = 8
    max_defer: float = 5.0
    samp_rate: float = 1.2e6
    sps: int = 4
    buffer_size: int = 4096
    preamble_bytes: int = 48
    postamble_bytes: int = 16
    header_bytes: int = 12
    tx_margin: float = 0.03
    cs_max_age: float = 0.5


@dataclass
class Entry:
    meta: dict
    inner: bytes
    cls: str
    arq: bool
    peer: int
    seq: int
    typ: int
    mode: int
    ready_at: float
    first_ready: float
    busy_count: int = 0
    deadline: float = 0.0
    tries: int = 0
    tx_end: float = 0.0
    ack_deadline: float = 0.0

    @property
    def key(self):
        return (self.peer, self.seq)


class Scheduler:
    def __init__(self, cfg: SchedConfig = None, rng=None, fec_policy=None, fec_encode=None):
        self.cfg = cfg or SchedConfig()
        self.rng = rng or random.Random()
        self.fec_policy = fec_policy          # callable(peer) -> bool   (Stage 6)
        self.fec_encode = fec_encode          # callable(inner) -> bytes (Stage 6)
        self.q = {"ack": collections.deque(), "high": collections.deque(),
                  "low": collections.deque()}
        self.cont = None                      # entry currently backing off
        self.waiting = {}                     # key -> entry (sent, waiting for ACK)
        self.pending = set()                  # arq keys queued / contending / waiting
        self.tx_until = 0.0
        self.low_hold = 0.0                   # no LOW contention before this time
        self.srtt = None
        self.rttvar = None
        self.rto = self.cfg.init_rto
        self._busy = False
        self._cs_time = None
        self._cs_warned = False
        self._ev = []
        self.stats = collections.Counter()

    # ------------------------------------------------------------ helpers
    def _log(self, text):
        self._ev.append(Event("log", text))

    def airtime(self, air_len: int) -> float:
        """Seconds the transmit chain keeps the radio busy for a frame of air_len bytes."""
        c = self.cfg
        n_bytes = c.preamble_bytes + c.header_bytes + air_len + c.postamble_bytes
        samples = n_bytes * 8 * c.sps
        padded = math.ceil(samples / c.buffer_size) * c.buffer_size
        return padded / c.samp_rate + c.tx_margin

    def _backoff(self, e: Entry) -> float:
        lo, hi = self.cfg.cw_high if e.cls == "high" else self.cfg.cw_low
        hi_eff = hi * (2 ** min(e.busy_count, self.cfg.max_backoff_doublings))
        return self.rng.randint(lo, hi_eff) * self.cfg.slot_time

    def _channel_idle(self, now) -> bool:
        self.stats["sense"] += 1
        if self._cs_time is None or now - self._cs_time > self.cfg.cs_max_age:
            if not self._cs_warned:
                self._log("WARNING: no recent data from Channel Sensor - treating the "
                          "channel as idle. Check the 'cs' connection.")
                self._cs_warned = True
            return True
        self._cs_warned = False
        return not self._busy

    def snapshot(self) -> dict:
        """Counters and queue depths for the dashboard (all numbers)."""
        s = self.stats
        return {"q_ack": len(self.q["ack"]), "q_high": len(self.q["high"]),
                "q_low": len(self.q["low"]), "contending": 1 if self.cont is not None else 0,
                "waiting_ack": len(self.waiting), "tx": s["tx"], "retx": s["retransmissions"],
                "delivered": s["delivered"], "failed": s["failed"], "deferred": s["deferred"],
                "preempted": s["preempted"], "srtt": -1.0 if self.srtt is None else self.srtt,
                "rto": self.rto}

    # ------------------------------------------------------------ inputs
    def set_channel(self, busy: bool, now: float):
        self._busy = bool(busy)
        self._cs_time = now

    def submit(self, meta: dict, inner: bytes, now: float):
        typ, dst, seq = int(meta["typ"]), int(meta["dst"]), int(meta["seq"])
        mode = int(meta["mode"])
        arq = bool(int(meta.get("arq", 0)))
        cls = "ack" if typ == P.TYPE_ACK else ("high" if mode & P.MODE_PRIO else "low")
        e = Entry(dict(meta), bytes(inner), cls, arq, dst, seq, typ, mode,
                  ready_at=now + (self.cfg.sifs if cls == "ack" else 0.0), first_ready=now)
        if arq:
            if e.key in self.pending:
                self._log(f"duplicate submit for {e.key} ignored")
                return
            self.pending.add(e.key)
        self.q[cls].append(e)
        self.stats["submitted"] += 1

    def _extract(self, key):
        """Remove the arq entry `key` from wherever it is. -> (entry or None, was_waiting)"""
        e = self.waiting.pop(key, None)
        if e is not None:
            return e, True
        for dq in self.q.values():                        # queued for a retransmission
            for cand in dq:
                if cand.arq and cand.key == key:
                    dq.remove(cand)
                    return cand, False
        if self.cont is not None and self.cont.arq and self.cont.key == key:
            e, self.cont = self.cont, None
            return e, False
        return None, False

    def on_ack(self, peer: int, seq: int, now: float, qual=None):
        key = (int(peer), int(seq))
        e, was_waiting = self._extract(key)
        if e is None:
            self._log(f"ACK from {peer:02d} seq {seq}: nothing outstanding (late/duplicate)")
            return
        self.pending.discard(key)
        rtt = None
        if was_waiting and e.tries == 1:                  # Karn: no sample after a retransmission
            rtt = max(0.0, now - e.tx_end)
            if self.srtt is None:
                self.srtt, self.rttvar = rtt, rtt / 2
            else:
                self.rttvar = 0.75 * self.rttvar + 0.25 * abs(self.srtt - rtt)
                self.srtt = 0.875 * self.srtt + 0.125 * rtt
            self.rto = min(self.cfg.max_rto, max(self.cfg.min_rto, self.srtt + 4 * self.rttvar))
        self.stats["delivered"] += 1
        self._ev.append(Event("status", {"event": "delivered", "peer": e.peer, "seq": e.seq,
                                         "typ": e.typ, "tries": e.tries,
                                         "rtt": -1.0 if rtt is None else rtt}))

    # ------------------------------------------------------------ the state machine
    def tick(self, now: float):
        for e in list(self.waiting.values()):
            if now >= e.ack_deadline:
                self._timeout(e, now)

        if now >= self.tx_until:
            if self.q["ack"] and self.q["ack"][0].ready_at <= now:      # ACK fast path
                self._transmit(self.q["ack"].popleft(), now)
            else:
                self._contend(now)

        ev, self._ev = self._ev, []
        return ev

    def _timeout(self, e: Entry, now):
        del self.waiting[e.key]
        if e.tries > self.cfg.max_retries:
            self.pending.discard(e.key)
            self.stats["failed"] += 1
            self._ev.append(Event("status", {"event": "failed", "peer": e.peer, "seq": e.seq,
                                             "typ": e.typ, "tries": e.tries, "rtt": -1.0}))
            return
        e.busy_count = 0
        e.first_ready = e.ready_at = now
        self.q[e.cls].appendleft(e)
        self.stats["retransmissions"] += 1
        self._log(f"no ACK from {e.peer:02d} for seq {e.seq} (try {e.tries}) - will retransmit")

    def _contend(self, now):
        # a newly arrived high frame preempts a low frame that is still backing off
        if self.cont is not None and self.cont.cls == "low" and self.q["high"]:
            self.q["low"].appendleft(self.cont)
            self.cont = None
            self.stats["preempted"] += 1
        if self.cont is None:
            for cls in ("high", "low"):
                if cls == "low" and now < self.low_hold:      # inter-chunk gap
                    continue
                if self.q[cls]:
                    e = self.q[cls].popleft()
                    e.deadline = now + self._backoff(e)
                    self.cont = e
                    break
        c = self.cont
        if c is None or now < c.deadline:
            return
        forced = now - c.first_ready >= self.cfg.max_defer
        if self._channel_idle(now) or forced:                          # ONE sense per back-off
            if forced:
                self._log(f"channel busy for {self.cfg.max_defer:.1f} s - transmitting anyway")
            self.cont = None
            self._transmit(c, now)
        else:
            c.busy_count += 1
            c.deadline = now + self._backoff(c)
            self.stats["deferred"] += 1

    def _transmit(self, e: Entry, now):
        fec = bool(self.fec_policy(e.peer)) if self.fec_policy else False
        air = link.TxBuilder.to_air(e.mode, e.inner, fec, self.fec_encode)
        dur = self.airtime(len(air))
        self.tx_until = now + dur
        e.tries += 1
        e.tx_end = self.tx_until
        if e.cls == "low":
            self.low_hold = self.tx_until + self.cfg.low_gap
        if e.arq:
            e.ack_deadline = e.tx_end + min(self.cfg.max_rto, self.rto * 2 ** (e.tries - 1))
            self.waiting[e.key] = e
        self.stats["tx"] += 1
        self._ev.append(Event("tx", {"air": air, "duration": dur, "typ": e.typ, "peer": e.peer,
                                     "seq": e.seq, "try": e.tries, "fec": fec, "cls": e.cls}))
        if int(e.meta.get("report", 0)):          # tell the sender the frame is really on the air
            self._ev.append(Event("status", {"event": "sent", "peer": e.peer, "seq": e.seq,
                                             "typ": e.typ, "try": e.tries, "tx_end": e.tx_end}))
