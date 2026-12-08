"""
peers.py - peer table, HELLO discovery, offline buffering with TTL, command parser
(plain Python, no GNU Radio). Pure state machine: every method takes `now` and returns
a list of ACTION tuples that the Peer Manager block executes. Testable with a virtual clock.

Peer states
  (unknown)  never heard a valid frame from it
  online     any valid frame from it was received (TEXT, FILE_*, ACK, HELLO, HELLO_REPLY)
  offline    nothing (no HELLO / HELLO_REPLY beacon, no other frame) was heard from it for
             `offline_after` seconds. Any valid frame brings it back online.
             A FAILED delivery does NOT make a peer offline: the item is reported as failed
             and dropped (the user can retry it, e.g. with the Retry button in the dashboard).
             Every node must therefore send beacons (beacon=(min, max) seconds) well inside
             offline_after, or idle peers go offline.

User traffic goes through two lanes per peer, "text" and "file". At most ONE item per
(peer, lane) is handed to the MAC at a time ("in flight"); the MAC reports the outcome
with on_result(), so the manager always knows which item a result belongs to. Items for a
peer that is not online wait in the buffer until their TTL runs out. When the peer
shows up (HELLO or any frame) the buffer is flushed. A failed item is dropped (NOT
re-queued, peer state unchanged) and the next buffered item of that lane is released.

Discovery
  start(): HELLO (broadcast, no ACK) `hello_count` times, random gaps.
  a HELLO from X is answered with HELLO_REPLY to X after a random jitter.
  optional beacon: unsolicited HELLO_REPLY broadcast every U(beacon) seconds (no answers
  are triggered by it). beacon=(0,0) = off.
  probe: while something is buffered for a peer that is not online, a broadcast HELLO is
  sent at most every `probe_interval` seconds.

New BOOT from a peer (BOOT is in every frame header) means it restarted:
  * FILE lane: ("reset", peer) -> the File MAC aborts its FileSender for that peer (the
    receiver lost the transfer state); the file that was in flight goes back to the front
    of the buffer and is sent again from the start.
  * TEXT lane: NOT reset on purpose. A text in flight is retransmitted unchanged by the
    scheduler until it is ACKed (the restarted peer accepts it: its TextRx is keyed by OUR
    boot, which did not change) or fails (-> OFFLINE, buffered). Dropping and re-sending it
    here would show it twice when the restarted peer had already received it.
  * RECEIVER state (TextRx, FileRx) is reset inside the MACs by comparing BOOT (race free).

Actions
  ("say", text)                      print to the user
  ("text", peer, text)               send text through the Text MAC (any length: it splits
                                     long texts into numbered parts, ONE result per text)
  ("file", peer, path)               send a file through the File MAC
  ("reset", peer)                    peer restarted: abort the File MAC sender for it
  ("hello", dst, typ)                send HELLO (typ 5) / HELLO_REPLY (typ 6) frame
  ("event", name, peer[, detail])    online | offline | restarted | expired | dropped | failed
"""

import collections
import heapq
import os
import random
from dataclasses import dataclass

import frame as P


@dataclass
class PeerCfg:
    ttl_text: float = 300.0
    ttl_file: float = 600.0
    max_queue: int = 50                    # buffered items per (peer, lane)
    max_text: int = P.max_text_bytes()     # longest text that fits ONE frame
    max_long_text: int = 1_000_000         # longest text accepted; the Text MAC splits texts
                                           # longer than one frame into numbered parts
    hello_count: int = 3
    hello_first: tuple = (0.2, 1.0)        # delay before the first HELLO
    hello_gap: tuple = (0.5, 2.0)          # gap between HELLOs
    reply_jitter: tuple = (0.05, 0.5)
    beacon: tuple = (0.0, 0.0)             # (min, max) seconds; min <= 0 -> off
    probe_interval: float = 5.0
    offline_after: float = 30.0            # s without any frame from a peer -> offline (0 = never)


@dataclass
class PeerInfo:
    boot: int
    first_seen: float
    last_seen: float
    state: str = "online"
    qual: int = 0                          # QUAL the peer reported in its last ACK


@dataclass
class Item:
    kind: str                              # "text" | "file"
    peer: int
    payload: str                           # text, or file path
    t_submit: float
    deadline: float
    tries: int = 0

    def preview(self):
        if self.kind == "file":
            return "'" + os.path.basename(self.payload) + "'"
        t = self.payload
        return "'" + (t if len(t) <= 40 else t[:37] + "...") + "'"


class Peers:
    def __init__(self, own_id, cfg: PeerCfg = None, rng=None):
        self.own_id = int(own_id)
        self.cfg = cfg or PeerCfg()
        self.rng = rng or random.Random()
        self.peers = {}                                # id -> PeerInfo
        self.q = {}                                    # (peer, kind) -> deque[Item]
        self.inflight = {}                             # (peer, kind) -> Item
        self._timers = []                              # heap (due, n, kind, arg)
        self._n = 0
        self._reply_pending = set()
        self.last_probe = None
        self.stats = collections.Counter()

    # ------------------------------------------------------------ helpers
    def _sched(self, due, kind, arg=None):
        self._n += 1
        heapq.heappush(self._timers, (due, self._n, kind, arg))

    def _u(self, rng_pair):
        return self.rng.uniform(*rng_pair)

    def state(self, peer):
        info = self.peers.get(peer)
        return info.state if info else "unknown"

    def buffered(self, peer=None):
        return sum(len(dq) for (p, _), dq in self.q.items() if peer is None or p == peer)

    def _expired(self, it):
        self.stats["expired"] += 1
        return [("say", f"to {it.peer:02d}: {it.kind} {it.preview()} NOT delivered - "
                        f"buffer time ({it.deadline - it.t_submit:.0f} s) ran out"),
                ("event", "expired", it.peer, it.kind)]

    def _release(self, peer, now):
        """Hand the next buffered item of each idle lane to its MAC (peer must be online)."""
        if self.state(peer) != "online":
            return []
        acts = []
        for kind in ("text", "file"):
            key = (peer, kind)
            if key in self.inflight:
                continue
            dq = self.q.get(key)
            while dq:
                it = dq.popleft()
                if it.deadline <= now:
                    acts += self._expired(it)
                    continue
                it.tries += 1
                self.inflight[key] = it
                acts.append((kind, peer, it.payload))
                break
        return acts

    # ------------------------------------------------------------ lifecycle
    def start(self, now):
        t = now
        for i in range(self.cfg.hello_count):
            t += self._u(self.cfg.hello_first if i == 0 else self.cfg.hello_gap)
            self._sched(t, "hello")
        if self.cfg.beacon[0] > 0:
            self._sched(now + self._u(self.cfg.beacon), "beacon")
        return []

    # ------------------------------------------------------------ user input
    def submit(self, kind, peer, payload, now):
        c = self.cfg
        if not 1 <= peer <= P.MAX_NODE_ID:
            return [("say", f"not sent: invalid receiver ID {peer}")]
        if peer == self.own_id:
            return [("say", "not sent: that is this node's own ID")]
        if kind == "text":
            n = len(payload.encode("utf-8"))
            if n == 0:
                return [("say", "not sent: empty message")]
            if n > c.max_long_text:
                return [("say", f"not sent: message is {n} bytes, maximum is {c.max_long_text}")]
        elif not payload.strip():
            return [("say", "not sent: no file path given")]
        key = (peer, kind)
        dq = self.q.setdefault(key, collections.deque())
        if len(dq) >= c.max_queue:
            return [("say", f"not sent: buffer for {peer:02d} is full ({c.max_queue} {kind} items)")]
        ttl = c.ttl_text if kind == "text" else c.ttl_file
        it = Item(kind, peer, payload, now, now + ttl)
        dq.append(it)
        acts = []
        st = self.state(peer)
        if st != "online":
            what = "not heard yet" if st == "unknown" else "OFFLINE"
            acts.append(("say", f"{peer:02d} is {what} - {kind} {it.preview()} buffered "
                                f"for up to {ttl:.0f} s"))
        return acts + self._release(peer, now)

    # ------------------------------------------------------------ frames from the Deframer
    def on_frame(self, src, boot, typ, now, qual=None):
        """Any valid frame (already address-filtered/authenticated). `qual` = QUAL carried
        by an ACK frame (the peer's view of the channel), else None."""
        acts = []
        info = self.peers.get(src)
        if info is None:
            info = self.peers[src] = PeerInfo(boot, now, now)
            self.stats["discovered"] += 1
            acts += [("say", f"peer {src:02d} is online (first contact)"),
                     ("event", "online", src)]
        else:
            if info.boot != boot:
                acts += self._reset(src)
                info.boot = boot
                self.stats["restarts"] += 1
                acts += [("say", f"peer {src:02d} restarted (new boot id) - per-peer state reset"),
                         ("event", "restarted", src)]
            if info.state != "online":
                info.state = "online"
                acts += [("say", f"peer {src:02d} is online again"), ("event", "online", src)]
            info.last_seen = now
        if qual is not None:
            info.qual = int(qual)
        if typ == P.TYPE_HELLO and src not in self._reply_pending:
            self._reply_pending.add(src)
            self._sched(now + self._u(self.cfg.reply_jitter), "reply", src)
        return acts + self._release(src, now)

    def _reset(self, peer):
        acts = [("reset", peer)]
        it = self.inflight.pop((peer, "file"), None)
        if it is not None:                             # sent again (from the start) after the reset
            self.q.setdefault((peer, "file"), collections.deque()).appendleft(it)
        return acts

    # ------------------------------------------------------------ MAC results
    def on_result(self, kind, peer, event, now, silent=True, reason=""):
        """event: delivered | failed | rejected. `silent` is accepted for compatibility and
        ignored: every failure is reported and dropped, and the peer state is unchanged."""
        key = (peer, kind)
        it = self.inflight.pop(key, None)
        if it is None:                                 # stale (e.g. after a reset)
            return []
        acts = []
        if event == "delivered":
            self.stats["delivered"] += 1
        elif event == "rejected":
            self.stats["rejected"] += 1
            acts += [("say", f"to {peer:02d}: {kind} {it.preview()} dropped ({reason})"),
                     ("event", "dropped", peer, kind)]
        elif event == "failed":
            # NOT marked offline (only missing beacons / HELLOs do that) and NOT re-queued:
            # the user decides whether to send it again (dashboard Retry button or console).
            self.stats["failed"] += 1
            why = f" ({reason})" if reason else ""
            acts += [("say", f"to {peer:02d}: {kind} {it.preview()} FAILED{why} - "
                             f"send it again to retry"),
                     ("event", "failed", peer, kind)]
        return acts + self._release(peer, now)

    # ------------------------------------------------------------ the clock
    def tick(self, now):
        acts = []
        while self._timers and self._timers[0][0] <= now:
            _, _, kind, arg = heapq.heappop(self._timers)
            if kind == "hello":
                acts.append(("hello", P.BROADCAST, P.TYPE_HELLO))
            elif kind == "reply":
                self._reply_pending.discard(arg)
                acts.append(("hello", arg, P.TYPE_HELLO_REPLY))
            elif kind == "beacon":
                acts.append(("hello", P.BROADCAST, P.TYPE_HELLO_REPLY))
                self._sched(now + self._u(self.cfg.beacon), "beacon")
        for key, dq in self.q.items():                 # TTL expiry of buffered items
            if dq and any(i.deadline <= now for i in dq):
                keep = collections.deque()
                for it in dq:
                    if it.deadline <= now:
                        acts += self._expired(it)
                    else:
                        keep.append(it)
                self.q[key] = keep
        if self.cfg.offline_after > 0:                 # liveness: beacons / HELLOs / any frame
            for pid, info in self.peers.items():
                if info.state == "online" and now - info.last_seen > self.cfg.offline_after:
                    info.state = "offline"
                    acts += [("say", f"peer {pid:02d} is OFFLINE - nothing heard for "
                                     f"{now - info.last_seen:.0f} s"),
                             ("event", "offline", pid)]
        need = any(dq and self.state(k[0]) != "online" for k, dq in self.q.items())
        if need and (self.last_probe is None or now - self.last_probe >= self.cfg.probe_interval):
            self.last_probe = now
            acts.append(("hello", P.BROADCAST, P.TYPE_HELLO))
        return acts

    def snapshot(self, now):
        """Peer table + buffer counts for the dashboard (JSON-able). Peers that only appear
        in the buffer (never heard) are listed as "unknown"."""
        ids = set(self.peers) | {k[0] for k, dq in self.q.items() if dq} | {k[0] for k in self.inflight}
        rows = []
        for pid in sorted(ids):
            i = self.peers.get(pid)
            rows.append({"id": pid, "state": i.state if i else "unknown",
                         "last_seen_ago": (now - i.last_seen) if i else -1.0,
                         "boot": i.boot if i else 0, "qual": i.qual if i else 0,
                         "buffered": self.buffered(pid),
                         "inflight": sum(1 for k in self.inflight if k[0] == pid)})
        return {"peers": rows, "buffered": self.buffered(), "inflight": len(self.inflight),
                "stats": dict(self.stats)}

    # ------------------------------------------------------------ reports
    def peer_lines(self, now):
        if not self.peers:
            return ["no peer heard yet"]
        out = []
        for pid in sorted(self.peers):
            i = self.peers[pid]
            out.append(f"{pid:02d}  {i.state:7s}  last seen {now - i.last_seen:5.0f} s ago  "
                       f"boot {i.boot:08x}  peer-reported damage {i.qual}%  "
                       f"buffered {self.buffered(pid)}  in flight "
                       f"{sum(1 for k in self.inflight if k[0] == pid)}")
        return out

    def queue_lines(self, now):
        out = []
        for key in sorted(self.q):
            for it in self.q[key]:
                out.append(f"to {it.peer:02d} {it.kind:4s} {it.preview()}  waiting "
                           f"{now - it.t_submit:.0f} s, expires in {it.deadline - now:.0f} s")
        for key in sorted(self.inflight):
            it = self.inflight[key]
            out.append(f"to {it.peer:02d} {it.kind:4s} {it.preview()}  IN FLIGHT (try {it.tries})")
        return out or ["nothing buffered or in flight"]


HELP = ("commands:\n"
        "  <id> <message>          send text            (also:  t <id> <message>)\n"
        "  f <id> <path>           send a file          (also:  file <id> <path>)\n"
        "  peers                   peer table\n"
        "  queue                   buffered / in-flight items\n"
        "  help")


def parse_command(line):
    """-> ("text", id, msg) | ("file", id, path) | ("peers",) | ("queue",) | ("help",)
       | ("error", message) | None for an empty line."""
    line = line.strip()
    if not line:
        return None
    parts = line.split(None, 1)
    cmd = parts[0].lower()
    rest = parts[1] if len(parts) > 1 else ""
    if cmd in ("peers", "queue", "help"):
        return (cmd,)
    if cmd.isdigit():                                  # "<id> <message>"
        if not rest:
            return ("error", "usage: <id> <message>")
        return ("text", int(cmd), rest)
    if cmd in ("t", "text", "f", "file"):
        sub = rest.split(None, 1)
        if len(sub) < 2 or not sub[0].isdigit():
            return ("error", f"usage: {cmd} <id> <{'message' if cmd[0] == 't' else 'path'}>")
        kind = "text" if cmd[0] == "t" else "file"
        arg = sub[1].strip()
        if kind == "file":
            arg = arg.strip("'\"")
        return (kind, int(sub[0]), arg)
    return ("error", f"unknown command '{cmd}' - type help")
