"""
dashboard.py - state model, text renderer and web server for the node dashboard
(plain Python, no GNU Radio).

DashState collects what the blocks report (every input is optional - connect what you have):
  rx_text   received text messages            (Text MAC)
  rx_file   received files                    (File MAC)
  sent      texts / files handed to the MACs  (Peer Manager 'text' and 'file' outputs, a tap)
  info      running transfers + chunk size    (File MAC, JSON)
  peers     peer table, buffered/in-flight    (Peer Manager, JSON)
  link      FEC state + damage per peer       (Link Adapter)
  sched     TX queues and counters            (TX Scheduler, JSON)
  rx        receive statistics + quality      (Deframer, JSON)
  cs        channel level / busy              (Channel Sensor)
  result    delivered / failed outcomes       (Text MAC, File MAC)
  log       free text lines                   (Text MAC, File MAC)
and turns them into one JSON-able snapshot(). render_text() draws it for a terminal,
WebDash serves the same snapshot as /state.json plus a self-contained chat page at /
(messaging-app look: peer list with online/offline state on the left, one conversation per
peer on the right, received messages left, sent messages right with delivery ticks, files as
bubbles with a picture preview and Open / Save buttons, and the link statistics in a
collapsible panel). POST /send lets the page send a text, POST /upload a file
picked with the browser's file chooser, both through the Peer Manager (see WebDash).

Outgoing message states (the ticks on the page)
  queued     typed, waiting in the Peer Manager buffer (peer offline / not heard yet / busy)
  sent       handed to the Text MAC / File MAC, waiting for the ACK         (one tick)
  delivered  ACKed by the peer                                              (two ticks)
  failed     rejected, dropped, or the buffer time ran out                   (red cross)
A silent failure (peer stopped answering) puts the message back to "queued": the Peer Manager
keeps it in its buffer and sends it again when the peer is back.

SECURITY: received text and file names come from other nodes and are untrusted. The page is
built with textContent only (never innerHTML), and the server listens on 127.0.0.1 by
default and has no password. Sending needs a random per-run token that only the page knows,
a JSON content type and (on 127.0.0.1) a matching Host/Origin, so other web sites open in the
same browser cannot send through it. Do not expose it to a network you do not trust.
"""

import collections
import hmac
import http.server
import json
import mimetypes
import os
import secrets
import shutil
import threading
import time
import urllib.parse

MAX_NODE_ID = 99                 # = frame.MAX_NODE_ID
QUEUE_GRACE = 3.0                # s before a "queued" message is compared with the peer table
MAX_NAME = 32                    # characters in a display name


def clean_name(name):
    """-> a display name (stripped, no control characters, at most MAX_NAME characters) or
    "" (= no name). Raises ValueError if it is too long."""
    name = " ".join("".join(ch if ch.isprintable() else " " for ch in str(name)).split())
    if len(name) > MAX_NAME:
        raise ValueError(f"name is longer than {MAX_NAME} characters")
    return name


def load_names(path):
    """names.json -> {id: name}. A missing or broken file gives {} (never raises)."""
    try:
        with open(path, encoding="utf-8") as f:
            raw = json.load(f)
        out = {}
        for k, v in raw.items():
            pid, name = int(k), clean_name(v)
            if 1 <= pid <= MAX_NODE_ID and name:
                out[pid] = name
        return out
    except (OSError, ValueError, TypeError, AttributeError):
        return {}


def save_names(path, names):
    """Atomic write of {id: name} as {"5": "Tharinsa", ...}."""
    tmp = f"{path}.tmp{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump({str(k): v for k, v in sorted(names.items())}, f, indent=1, ensure_ascii=False)
    os.replace(tmp, path)


class DashState:
    def __init__(self, own_id, max_events=200, max_texts=50, max_files=30, max_msgs=500,
                 max_text=None, names_path=None, clock=time.monotonic, wall=time.time):
        self.own_id = int(own_id)
        self.names_path = names_path          # names.json (None = names kept in memory only)
        self.names = load_names(names_path) if names_path else {}   # id -> display name
        self.clock, self.wall = clock, wall
        self.t0 = clock()
        self.events = collections.deque(maxlen=max_events)
        self.texts = collections.deque(maxlen=max_texts)
        self.files = collections.deque(maxlen=max_files)
        self.msgs = collections.deque(maxlen=max_msgs)  # the chat: in + out, texts + files
        self._mid = 0
        self.max_text = None if max_text is None else int(max_text)   # bytes, None = no check
        self.can_send = False                 # set by the block when POST /send is wired
        self.peers = {}                       # id -> row from the Peer Manager
        self.peers_at = None
        self.peer_totals = {"buffered": 0, "inflight": 0}
        self.link = {}                        # id -> {"fec", "damage", "samples"}
        self.transfers, self.transfers_at = [], None
        self.sched = self.sched_at = None
        self.rx = self.rx_at = None
        self.channel = None                   # {"db", "busy", "masked", "at"}
        self.counters = collections.Counter()
        self.mode = None

    # ------------------------------------------------------------ names (display only:
    # the numeric node ID is still what goes over the air)
    def label(self, pid):
        n = self.names.get(int(pid))
        return f"{int(pid):02d} {n}" if n else f"{int(pid):02d}"

    def set_name(self, pid, name):
        """Give node `pid` (also this node's own ID) a display name; "" removes it.
        -> None or an error text. Saved to names.json, merged with what is on disk so two
        dashboards sharing the file do not undo each other's names."""
        try:
            pid = int(pid)
            if not 1 <= pid <= MAX_NODE_ID:
                return f"invalid node ID {pid} (1..{MAX_NODE_ID})"
            name = clean_name(name)
        except (TypeError, ValueError) as exc:
            return str(exc)
        if name and any(n.lower() == name.lower() and k != pid for k, n in self.names.items()):
            return f"the name '{name}' is already used for another node"
        if self.names_path:
            disk = load_names(self.names_path)
            disk.update({k: v for k, v in self.names.items() if k not in disk})
            self.names = disk
        if name:
            self.names[pid] = name
        else:
            self.names.pop(pid, None)
        if self.names_path:
            try:
                save_names(self.names_path, self.names)
            except OSError as exc:
                return f"name set, but not saved to {self.names_path}: {exc}"
        self._ev("name", f"node {pid:02d} is now shown as '{name}'" if name else
                 f"node {pid:02d}: name removed")
        return None

    # ------------------------------------------------------------ helpers
    def _ev(self, kind, text):
        self.events.append({"t": self.wall(), "kind": kind, "text": str(text)})

    def _msg(self, peer, direction, kind, **kw):
        self._mid += 1
        m = {"id": self._mid, "t": self.wall(), "peer": int(peer), "dir": direction, "kind": kind}
        m.update(kw)
        self.msgs.append(m)
        return m

    def _outgoing(self, peer, kind, statuses):
        return [m for m in self.msgs if m["dir"] == "out" and m["peer"] == peer
                and m["kind"] == kind and m.get("status") in statuses]

    # ------------------------------------------------------------ inputs
    def on_rx_text(self, src, seq, text, now=None):
        self.counters["texts_rx"] += 1
        self.texts.append({"t": self.wall(), "src": int(src), "seq": int(seq), "text": str(text)})
        self._msg(src, "in", "text", text=str(text), seq=int(seq))
        self._ev("text", f"from {self.label(src)}: {text}")

    def on_rx_file(self, d, now=None):
        self.counters["files_rx"] += 1
        row = {"t": self.wall(), "src": int(d.get("src", 0)), "name": str(d.get("name", "?")),
               "size": int(d.get("size", 0)), "secs": float(d.get("secs", 0.0)),
               "path": str(d.get("path", ""))}
        self.files.append(row)
        self._msg(row["src"], "in", "file", name=row["name"], size=row["size"],
                  secs=row["secs"], path=row["path"])
        self._ev("file", f"received '{row['name']}' ({row['size']} B) from {row['src']:02d}")

    def submit(self, kind, peer, payload, now, retry_of=None):
        """A message typed on the web page. -> (command line for the Peer Manager 'user'
        port, None) or (None, error text). Adds a "queued" bubble on success.
        retry_of = id of a FAILED bubble that the page's Retry button sends again: that
        bubble is marked "retried" (its button disappears) once the new one is accepted."""
        try:
            peer = int(peer)
        except (TypeError, ValueError):
            return None, "invalid peer ID"
        if not 1 <= peer <= MAX_NODE_ID:
            return None, f"invalid peer ID {peer} (1..{MAX_NODE_ID})"
        if peer == self.own_id:
            return None, "that is this node's own ID"
        payload = str(payload)
        if kind == "text":
            payload = payload.strip()        # the Peer Manager's parser strips the same way
            if not payload:
                return None, "empty message"
            payload = " ".join(payload.splitlines())      # one line for the Peer Manager
            n = len(payload.encode("utf-8"))
            if self.max_text is not None and n > self.max_text:
                return None, f"message is {n} bytes, maximum is {self.max_text}"
            line = f"{peer} {payload}"
            self._msg(peer, "out", "text", text=payload, status="queued", _qt=now)
        elif kind == "file":
            payload = payload.strip().strip("'\"")
            if not payload or "\n" in payload or "\r" in payload:
                return None, "no file path given"
            if not os.path.isfile(payload):
                return None, f"no such file on this computer: {payload}"
            line = f"f {peer} {payload}"
            self._msg(peer, "out", "file", path=payload, name=os.path.basename(payload),
                      size=os.path.getsize(payload), status="queued", _qt=now)
        else:
            return None, f"unknown kind {kind!r}"
        if retry_of is not None:
            for m in self.msgs:
                if m["id"] == retry_of and m["dir"] == "out" and m.get("status") == "failed":
                    m["retried"] = True
                    break
        return line, None

    def on_sent(self, kind, peer, payload, now):
        """The Peer Manager handed a text / file to its MAC (tap on its 'text' / 'file'
        output). Moves the matching queued bubble to "sent"; texts typed in the Peer Manager
        console have no bubble yet and get a new one."""
        peer, payload = int(peer), str(payload)
        key = "text" if kind == "text" else "path"
        # a file can also be re-sent without a result (peer restarted): match "sent" too
        statuses = ("queued",) if kind == "text" else ("queued", "sent")
        for m in self._outgoing(peer, kind, statuses):
            if m.get(key) == payload:
                m.update(status="sent", t_sent=self.wall(), _qt=None)
                m.pop("reason", None)
                return m
        if kind == "text":
            return self._msg(peer, "out", "text", text=payload, status="sent", t_sent=self.wall())
        size = os.path.getsize(payload) if os.path.isfile(payload) else None
        return self._msg(peer, "out", "file", path=payload, name=os.path.basename(payload),
                         size=size, status="sent", t_sent=self.wall())

    def on_info(self, d, now):
        self.transfers = [dict(x) for x in d.get("transfers", [])]
        self.transfers_at = now

    def on_peers(self, d, now):
        new = {int(r["id"]): dict(r) for r in d.get("peers", [])}
        for pid, r in new.items():
            old = self.peers.get(pid)
            if old is None and r["state"] == "online":
                self._ev("peer", f"peer {pid:02d} online (first contact)")
            elif old is not None and old["state"] != r["state"]:
                self._ev("peer", f"peer {pid:02d} {r['state'].upper()}")
            r["seen_at"] = now - r["last_seen_ago"] if r.get("last_seen_ago", -1) >= 0 else None
        self.peers, self.peers_at = new, now
        self.peer_totals = {"buffered": int(d.get("buffered", 0)), "inflight": int(d.get("inflight", 0))}
        self._reconcile(now)

    def _reconcile(self, now):
        """Queued bubbles the Peer Manager no longer holds (buffer time ran out, or it
        refused the item) become "failed". Oldest first, after QUEUE_GRACE seconds."""
        waiting = collections.defaultdict(list)
        for m in self.msgs:
            if m["dir"] == "out" and m.get("status") == "queued" and m.get("_qt") is not None \
                    and now - m["_qt"] >= QUEUE_GRACE:
                waiting[m["peer"]].append(m)
        for pid, ms in waiting.items():
            row = self.peers.get(pid)
            held = (int(row.get("buffered", 0)) + int(row.get("inflight", 0))) if row else 0
            for m in ms[:max(0, len(ms) - held)]:
                m.update(status="failed", t_done=self.wall(), _qt=None,
                         reason="not delivered: buffer time ran out or the Peer Manager "
                                "refused it (see its console)")

    def on_link(self, d, now=None):
        pid = int(d["peer"])
        damage = float(d.get("damage", -1.0))
        old = self.link.get(pid)
        fec = bool(d.get("fec", False))
        if old is not None and old["fec"] != fec:
            self._ev("link", f"peer {pid:02d}: FEC {'ON' if fec else 'off'}")
        elif old is None and fec:
            self._ev("link", f"peer {pid:02d}: FEC ON")
        self.link[pid] = {"fec": fec, "damage": None if damage < 0 else damage,
                          "samples": int(d.get("samples", 0))}
        self.mode = d.get("mode", self.mode)

    def on_sched(self, d, now):
        self.sched, self.sched_at = dict(d), now

    def on_rx(self, d, now):
        self.rx, self.rx_at = dict(d), now

    def on_cs(self, d, now):
        self.channel = {"db": float(d.get("db", 0.0)), "busy": bool(d.get("busy", False)),
                        "masked": bool(d.get("masked", False)), "at": now}

    def on_result(self, d, now=None):
        kind, ev, peer = str(d.get("kind", "?")), str(d.get("event", "?")), int(d.get("peer", 0))
        self.counters[f"{kind}_{ev}"] += 1
        what = d.get("name") or ""
        rtt = d.get("rtt", -1.0)
        extra = f" ({rtt * 1000:.0f} ms)" if isinstance(rtt, (int, float)) and rtt >= 0 else ""
        if ev == "delivered":
            self._ev("result", f"{kind} {what} delivered to {peer:02d}{extra}")
        elif ev in ("failed", "rejected"):
            why = f": {d['reason']}" if d.get("reason") else ""
            self._ev("result", f"{kind} {what} to {peer:02d} {ev.upper()}{why}")
        self._result_to_bubble(kind, ev, peer, d, now)

    def _result_to_bubble(self, kind, ev, peer, d, now):
        if kind not in ("text", "file") or ev not in ("delivered", "failed", "rejected"):
            return
        # one item per (peer, lane) is in flight, so the result belongs to the oldest "sent"
        # bubble (or, without the 'sent' tap, the oldest "queued" one)
        cands = self._outgoing(peer, kind, ("sent",)) or self._outgoing(peer, kind, ("queued",))
        if kind == "file" and d.get("name"):
            named = [m for m in cands if m.get("name") == d["name"]]
            cands = named or cands
        if not cands:
            return
        m = cands[0]
        reason = str(d.get("reason") or "")
        if ev == "delivered":
            m.update(status="delivered", t_done=self.wall(), _qt=None)
            if isinstance(d.get("rtt"), (int, float)) and d["rtt"] >= 0:
                m["rtt"] = float(d["rtt"])
            m.pop("reason", None)
        else:
            # final: the Peer Manager drops failed items (no automatic re-send); the page
            # offers a Retry button on the bubble
            m.update(status="failed", t_done=self.wall(), _qt=None,
                     reason=reason or ("not delivered" if ev == "failed" else "dropped"))

    def on_log(self, text, now=None):
        self._ev("log", text)

    # ------------------------------------------------------------ files for the page's Open button
    def file_path(self, mid):
        """Path of the file of message `mid` (received or sent) if it still exists, else
        None. Only files that appear in the chat can be opened - never an arbitrary path."""
        for m in self.msgs:
            if m["id"] == mid and m["kind"] == "file" and m.get("path"):
                return m["path"] if os.path.isfile(m["path"]) else None
        return None

    @staticmethod
    def _public(m):
        d = {k: v for k, v in m.items() if not k.startswith("_")}
        if m["kind"] == "file":
            d["openable"] = bool(m.get("path")) and os.path.isfile(m["path"])
        return d

    # ------------------------------------------------------------ snapshot
    def snapshot(self, now=None):
        now = self.clock() if now is None else now
        chat_ids = {m["peer"] for m in self.msgs}
        ids = sorted(set(self.peers) | set(self.link) | chat_ids)
        peers = []
        for pid in ids:
            p, k = self.peers.get(pid, {}), self.link.get(pid, {})
            seen = p.get("seen_at")
            peers.append({"id": pid, "state": p.get("state", "unknown"),
                          "last_seen_ago": None if seen is None else max(0.0, now - seen),
                          "fec": k.get("fec"), "damage": k.get("damage"),
                          "samples": k.get("samples", 0), "peer_qual": p.get("qual"),
                          "buffered": p.get("buffered", 0), "inflight": p.get("inflight", 0),
                          "boot": p.get("boot")})
        ch = None
        if self.channel:
            ch = dict(self.channel)
            ch["age"] = max(0.0, now - ch.pop("at"))
        return {
            "node": self.own_id, "uptime": now - self.t0, "wall": self.wall(), "mode": self.mode,
            "channel": ch, "peers": peers, "peer_totals": dict(self.peer_totals),
            "transfers": list(self.transfers), "sched": self.sched, "rx": self.rx,
            "texts": list(self.texts), "files": list(self.files), "events": list(self.events),
            "messages": [self._public(m) for m in self.msgs],
            "can_send": self.can_send, "max_text": self.max_text,
            "names": {str(k): v for k, v in sorted(self.names.items())},
            "counters": dict(self.counters),
        }


# ====================================================================== text view
def _bar(pct, width=10):
    pct = max(0, min(100, pct))
    n = round(width * pct / 100)
    return "[" + "#" * n + "-" * (width - n) + "]"


def _hms(sec):
    sec = int(sec)
    return f"{sec // 3600:02d}:{sec % 3600 // 60:02d}:{sec % 60:02d}"


_TICK = {"queued": "(waiting)", "sent": "(sent)", "delivered": "(delivered)", "failed": "(FAILED)"}


def render_text(s: dict, n_events=10, n_texts=6) -> str:
    L = []
    ch = s.get("channel")
    chs = "no sensor data" if not ch else (
        f"{ch['db']:.1f} dB  {'MASKED (own TX)' if ch['masked'] else ('BUSY' if ch['busy'] else 'idle')}")
    names = s.get("names", {})

    def lab(pid):
        n = names.get(str(pid))
        return f"{pid:02d} {n}" if n else f"{pid:02d}"
    own = names.get(str(s["node"]))
    L.append(f"=== NODE {s['node']:02d}{' (' + own + ')' if own else ''}   up {_hms(s['uptime'])}   {time.strftime('%H:%M:%S', time.localtime(s['wall']))}"
             f"   channel: {chs}" + (f"   FEC mode: {s['mode']}" if s.get("mode") else "") + " ===")
    L.append("")
    L.append("PEERS")
    L.append(" id  state    last seen   FEC  our damage  peer-reported  buffered  in flight  name")
    if not s["peers"]:
        L.append(" (none yet)")
    for p in s["peers"]:
        seen = ("" if p["state"] == "online" else
                "-" if p["last_seen_ago"] is None else f"{p['last_seen_ago']:.0f} s")
        fec = "?" if p["fec"] is None else ("ON" if p["fec"] else "off")
        dmg = "-" if p["damage"] is None else f"{p['damage']:.0f}%"
        pq = "-" if p["peer_qual"] is None else f"{p['peer_qual']}%"
        L.append(f" {p['id']:02d}  {p['state']:7s}  {seen:>9s}   {fec:3s}  {dmg:>10s}  {pq:>13s}  "
                 f"{p['buffered']:8d}  {p['inflight']:9d}  {names.get(str(p['id']), '')}".rstrip())
    L.append("")
    L.append("TRANSFERS")
    if not s["transfers"]:
        L.append(" (none running)")
    for t in s["transfers"]:
        pct = 100 * t["done"] // t["total"] if t["total"] else 0
        arrow = "->" if t["dir"] == "send" else "<-"
        chunk = f"  chunk {t['chunk']} B" if t["dir"] == "send" and t.get("chunk") else ""
        L.append(f" {arrow} {t['peer']:02d}  {t['name'][:30]:30s} {_bar(pct)} {pct:3d}%  "
                 f"{t['done']}/{t['total']} B{chunk}")
    L.append("")
    sc, rx = s.get("sched"), s.get("rx")
    L.append("TX SCHEDULER")
    if not sc:
        L.append(" (no data)")
    else:
        rtt = "-" if sc["srtt"] < 0 else f"{sc['srtt'] * 1000:.0f} ms"
        L.append(f" queue: ack {sc['q_ack']} high {sc['q_high']} low {sc['q_low']}  waiting for ACK {sc['waiting_ack']}"
                 f"   tx {sc['tx']}  retx {sc['retx']}  delivered {sc['delivered']}  failed {sc['failed']}"
                 f"  deferred {sc['deferred']}  preempted {sc['preempted']}  srtt {rtt}  rto {sc['rto'] * 1000:.0f} ms")
    L.append("RECEIVER")
    if not rx:
        L.append(" (no data)")
    else:
        c = rx["counts"]
        drops = "  ".join(f"{k[5:]} {v}" for k, v in sorted(c.items()) if k.startswith("drop_"))
        L.append(f" ok {c.get('ok', 0)}  fec-corrected {c.get('fec_corrected', 0)}  "
                 f"channel damage (last 20 frames) {rx['qual']}%" + (f"   drops: {drops}" if drops else ""))
    cn = s["counters"]
    L.append(f"MESSAGES  text rx {cn.get('texts_rx', 0)}  delivered {cn.get('text_delivered', 0)}  "
             f"failed {cn.get('text_failed', 0)}   files rx {cn.get('files_rx', 0)}  "
             f"delivered {cn.get('file_delivered', 0)}  failed {cn.get('file_failed', 0)}   "
             f"buffered {s['peer_totals']['buffered']}  in flight {s['peer_totals']['inflight']}")
    L.append("")
    L.append("LAST MESSAGES")
    msgs = s.get("messages", [])
    if not msgs:
        L.append(" (none)")
    for m in msgs[-n_texts:]:
        what = m["text"] if m["kind"] == "text" else f"[file] {m.get('name', '?')}"
        if m["dir"] == "in":
            L.append(f" {time.strftime('%H:%M:%S', time.localtime(m['t']))}  from {lab(m['peer'])}: {what}")
        else:
            L.append(f" {time.strftime('%H:%M:%S', time.localtime(m['t']))}  to   {lab(m['peer'])}: {what}  "
                     f"{_TICK.get(m.get('status'), '')}")
    L.append("RECEIVED FILES")
    if not s["files"]:
        L.append(" (none)")
    for f in s["files"][-4:]:
        L.append(f" {time.strftime('%H:%M:%S', time.localtime(f['t']))}  from {f['src']:02d}: {f['name']} "
                 f"({f['size']} B, {f['secs']:.1f} s)")
    L.append("")
    L.append("EVENTS")
    for e in s["events"][-n_events:]:
        L.append(f" {time.strftime('%H:%M:%S', time.localtime(e['t']))}  [{e['kind']}] {e['text']}")
    return "\n".join(L)


# ====================================================================== web view
PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>SDR node chat</title>
<style>
:root { --bg:#eae6df; --side:#fff; --head:#f0f2f5; --fg:#111b21; --mut:#667781; --line:#e9edef;
        --in:#fff; --out:#d9fdd3; --ok:#25a244; --bad:#d93025; --warn:#c98a00; --acc:#53bdeb;
        --sel:#f0f2f5; --bar:#d1d7db; --wall:#efeae2; --outmut:#667781; --av:#6b7c85; --btn:#f0f2f5; }
@media (prefers-color-scheme: dark) { :root { --bg:#0b141a; --side:#111b21; --head:#202c33;
        --fg:#e9edef; --mut:#8696a0; --line:#222d34; --in:#202c33; --out:#005c4b; --ok:#3fcf6b;
        --bad:#ff6b5e; --warn:#f0b24a; --acc:#53bdeb; --sel:#2a3942; --bar:#374248; --wall:#0b141a;
        --outmut:#a8c5bd; --av:#6b7c85; --btn:#2a3942; } }
* { box-sizing:border-box; }
html, body { height:100%; }
body { margin:0; background:var(--bg); color:var(--fg); font:14.5px/1.4 system-ui,"Segoe UI",sans-serif;
       display:flex; flex-direction:column; }
#app { flex:1; display:flex; min-height:0; }
.mut { color:var(--mut); }
/* ---------- left: peer list */
#side { width:340px; min-width:260px; background:var(--side); border-right:1px solid var(--line);
        display:flex; flex-direction:column; }
#me { background:var(--head); padding:12px 16px; display:flex; align-items:center; gap:10px; }
#me b { font-size:16px; } #meid { font-size:12px; } #conn { margin-left:auto; font-size:12px; }
.pen { background:transparent; padding:2px 6px; color:var(--mut); font-size:15px; }
.pen:hover { color:var(--fg); }
.pid { font-size:12px; color:var(--mut); font-weight:400; }
#rename { display:flex; gap:6px; align-items:center; flex:1; flex-wrap:wrap; }
#rename input { background:var(--side); min-width:180px; }
#chan { padding:6px 16px; font-size:12px; border-bottom:1px solid var(--line); }
.busy { color:var(--bad); } .idle { color:var(--ok); }
#plist { list-style:none; margin:0; padding:0; overflow-y:auto; flex:1; }
#plist li { display:flex; gap:12px; padding:10px 16px; cursor:pointer; border-bottom:1px solid var(--line); }
#plist li:hover, #plist li.sel { background:var(--sel); }
.av { position:relative; flex:none; width:44px; height:44px; border-radius:50%; background:var(--av);
      color:#fff; display:flex; align-items:center; justify-content:center; font-weight:600; }
.dot { position:absolute; right:0; bottom:0; width:12px; height:12px; border-radius:50%;
       border:2px solid var(--side); background:var(--mut); }
.dot.online { background:var(--ok); } .dot.offline { background:var(--bad); }
.pbody { flex:1; min-width:0; }
.prow { display:flex; align-items:baseline; gap:6px; }
.pname { font-weight:600; flex:1; } .ptime { font-size:12px; color:var(--mut); }
.pprev { font-size:13px; color:var(--mut); white-space:nowrap; overflow:hidden; text-overflow:ellipsis; flex:1; }
.unread { background:var(--ok); color:#fff; border-radius:10px; font-size:11px; padding:1px 7px; font-weight:600; }
#newchat { display:flex; gap:6px; padding:10px 16px; border-top:1px solid var(--line); }
#newchat input { flex:1; min-width:0; }
input, button { font:inherit; color:inherit; }
input { background:var(--btn); border:0; border-radius:8px; padding:8px 12px; outline:none; }
button { background:var(--btn); border:0; border-radius:8px; padding:8px 12px; cursor:pointer; }
button:disabled { opacity:.45; cursor:default; }
/* ---------- right: chat */
#chat { flex:1; display:flex; flex-direction:column; min-width:0; background:var(--wall); }
#chathead { background:var(--head); padding:10px 16px; display:flex; align-items:center; gap:12px; min-height:62px; }
#chathead .av { width:40px; height:40px; }
#cname { font-weight:600; } #cstate { font-size:12.5px; }
#clink { margin-left:auto; font-size:12px; text-align:right; }
.badge { display:inline-block; padding:1px 8px; border-radius:10px; font-size:11.5px; color:#fff; background:var(--mut); }
.badge.fecon { background:var(--warn); } .badge.online { background:var(--ok); } .badge.offline { background:var(--bad); }
#msgs { flex:1; overflow-y:auto; padding:14px 7%; display:flex; flex-direction:column; gap:3px; }
.empty { margin:auto; text-align:center; color:var(--mut); }
.day { align-self:center; background:var(--head); color:var(--mut); font-size:12px; padding:4px 12px;
       border-radius:8px; margin:10px 0 6px; }
.msg { max-width:65%; padding:6px 9px 4px; border-radius:8px; box-shadow:0 1px .5px rgba(0,0,0,.13);
       word-wrap:break-word; white-space:pre-wrap; }
.msg.in { align-self:flex-start; background:var(--in); border-top-left-radius:0; }
.msg.out { align-self:flex-end; background:var(--out); border-top-right-radius:0; }
.meta { float:right; margin:6px 0 -2px 12px; font-size:11px; color:var(--mut); white-space:nowrap; }
.msg.out .meta, .msg.out .fsub { color:var(--outmut); }
.thumb { display:block; max-width:260px; max-height:220px; border-radius:6px; margin:2px 0 4px; }
.fbtns { display:flex; gap:6px; margin-top:6px; }
a.openbtn { color:var(--fg); background:var(--btn); border-radius:6px; padding:3px 10px; font-size:12px; text-decoration:none; }
a.openbtn:hover { background:var(--sel); }
#chat.drop { outline:3px dashed var(--acc); outline-offset:-10px; }
#status { padding:0 16px; font-size:12.5px; color:var(--acc); background:var(--head); }
.tick { margin-left:4px; font-weight:700; letter-spacing:-3px; }
.tick.delivered { color:var(--acc); } .tick.failed { color:var(--bad); letter-spacing:0; }
.why { clear:both; font-size:11.5px; color:var(--bad); white-space:normal; }
.why.retry { color:var(--warn); }
.retrybtn { clear:both; display:block; margin-top:6px; padding:4px 10px; font-size:12px; color:var(--bad); }
.file { display:flex; gap:10px; align-items:center; min-width:220px; padding:4px 2px; }
.ficon { flex:none; width:36px; height:40px; border-radius:4px; background:#8fa3ad; color:#fff;
         font-size:11px; font-weight:700; display:flex; align-items:center; justify-content:center; }
.fname { font-weight:600; word-break:break-all; } .fsub { font-size:12px; color:var(--mut); }
.bar { height:5px; background:var(--bar); border-radius:3px; overflow:hidden; margin-top:4px; min-width:80px; }
.bar > i { display:block; height:100%; background:var(--ok); } .bar.dmg > i { background:var(--warn); }
.ghost { opacity:.8; font-style:italic; }
#composer { display:flex; gap:8px; align-items:center; padding:8px 14px; background:var(--head); }
#box { flex:1; min-width:0; background:var(--side); padding:10px 14px; }
#count { font-size:11px; min-width:52px; text-align:right; }
#senderr { padding:0 16px; font-size:12.5px; color:var(--bad); background:var(--head); }
/* ---------- bottom: link stats */
#stats { background:var(--side); border-top:1px solid var(--line); max-height:45vh; overflow:auto; }
#stats summary { padding:7px 16px; cursor:pointer; font-size:12.5px; color:var(--mut); }
#statsgrid { display:grid; grid-template-columns:repeat(auto-fit,minmax(380px,1fr)); gap:10px; padding:4px 16px 12px; }
#statsgrid section { border:1px solid var(--line); border-radius:8px; padding:8px 10px; overflow-x:auto; font-size:13px; }
h2 { font-size:11px; letter-spacing:.06em; text-transform:uppercase; color:var(--mut); margin:0 0 6px; }
table { border-collapse:collapse; width:100%; } th,td { text-align:left; padding:3px 8px 3px 0; white-space:nowrap; }
th { color:var(--mut); font-weight:500; border-bottom:1px solid var(--line); }
ul.log { list-style:none; margin:0; padding:0; max-height:180px; overflow-y:auto; }
ul.log li { padding:2px 0; border-bottom:1px solid var(--line); word-break:break-word; }
.kind { color:var(--mut); font-size:12px; margin-right:6px; }
@media (max-width: 720px) { #side { width:42%; min-width:0; } .msg { max-width:85%; } #msgs { padding:10px 8px; } }
</style></head><body>
<div id="app">
<aside id="side">
  <div id="me"><div class="av" id="meav">me</div><div><b id="title">Node</b><div id="meid" class="mut"></div></div>
    <button id="mename" class="pen" type="button" title="set the name of this node">&#9998;</button>
    <span id="conn" class="mut">connecting...</span></div>
  <div id="chan" class="mut"></div>
  <ul id="plist"></ul>
  <div id="newchat"><input id="newid" placeholder="chat with a name or node ID..." maxlength="32">
    <button id="newbtn" type="button">Open</button></div>
</aside>
<main id="chat">
  <div id="chathead"></div>
  <div id="msgs"></div>
  <div id="status"></div>
  <div id="senderr"></div>
  <form id="composer" autocomplete="off">
    <button id="clip" type="button" title="choose a file to send (or drop files on the chat)">&#128206;</button>
    <input id="picker" type="file" multiple hidden>
    <input id="box" placeholder="Type a message">
    <span id="count" class="mut"></span>
    <button id="sendbtn" type="submit" title="send">&#10148;</button>
  </form>
</main>
</div>
<details id="stats"><summary id="statsum">Link stats</summary>
<div id="statsgrid">
<section><h2>Peers <span id="clock" class="mut"></span> <span id="mode" class="mut"></span></h2><div id="peers"></div></section>
<section><h2>Transfers</h2><div id="transfers"></div></section>
<section><h2>TX scheduler</h2><div id="sched"></div></section>
<section><h2>Receiver</h2><div id="rx"></div></section>
<section style="grid-column:1/-1"><h2>Events</h2><ul id="events" class="log"></ul></section>
</div></details>
<script>
"use strict";
// Everything below uses textContent / createElement only: texts and file names come from
// other nodes and must never be interpreted as HTML.
const TOKEN = "__DASH_TOKEN__";
const ui = { sel: null, uploading: 0, last: null, chatKey: "", seen: {}, firstLoad: true, editing: null };
function $(id) { return document.getElementById(id); }
function el(tag, cls, text) { const e = document.createElement(tag); if (cls) e.className = cls;
  if (text !== undefined && text !== null) e.textContent = String(text); return e; }
function id2(n) { return String(n).padStart(2, "0"); }
function hhmm(t) { const d = new Date(t * 1000);
  return String(d.getHours()).padStart(2, "0") + ":" + String(d.getMinutes()).padStart(2, "0"); }
function hhmmss(t) { return new Date(t * 1000).toLocaleTimeString(); }
function dayOf(t) { return new Date(t * 1000).toDateString(); }
function size(b) { if (b === null || b === undefined) return "";
  return b < 1024 ? b + " B" : b < 1048576 ? (b / 1024).toFixed(1) + " KB" : (b / 1048576).toFixed(1) + " MB"; }
function ago(s) { if (s === null || s === undefined) return "never heard";
  if (s < 60) return "last seen " + Math.round(s) + " s ago";
  if (s < 3600) return "last seen " + Math.round(s / 60) + " min ago";
  return "last seen " + Math.round(s / 3600) + " h ago"; }
function seenText(p) { return p.state === "online" ? "online" : ago(p.last_seen_ago); }  // no "last seen" while online
function bar(pct, cls) { const b = el("div", "bar " + (cls || "")); const i = el("i");
  i.style.width = Math.max(0, Math.min(100, pct)) + "%"; b.appendChild(i); return b; }
function table(head, rows) { const t = el("table"); const tr = el("tr");
  head.forEach(h => tr.appendChild(el("th", "", h))); t.appendChild(tr);
  rows.forEach(r => { const row = el("tr"); r.forEach(c => { const td = el("td");
    if (c instanceof Node) td.appendChild(c); else td.textContent = c; row.appendChild(td); });
    t.appendChild(row); }); return t; }
function put(id, node) { $(id).replaceChildren(node); }
function nm(pid) { const n = ui.last && ui.last.names ? ui.last.names[String(pid)] : undefined; return n || null; }
function disp(pid) { return nm(pid) || "Node " + id2(pid); }
function initials(n) { return n.split(" ").filter(w => w).slice(0, 2).map(w => Array.from(w)[0].toUpperCase()).join(""); }
function avatar(pid, state) { const n = nm(pid); const a = el("div", "av", n ? initials(n) : id2(pid));
  if (state !== undefined) a.appendChild(el("span", "dot " + state)); return a; }
const TICK = { queued: "\u{1F552}", sent: "✓", delivered: "✓✓", failed: "✗" };
const TICK_TITLE = { queued: "waiting (peer offline / not heard yet / busy)", sent: "sent, waiting for the ACK",
  delivered: "delivered", failed: "not delivered" };

// ------------------------------------------------------------------ peer list
function peerRows(s) {
  const rows = {};
  s.peers.forEach(p => { rows[p.id] = { p: p, last: null, unread: 0 }; });
  s.messages.forEach(m => { const r = rows[m.peer] || (rows[m.peer] = { p: { id: m.peer, state: "unknown",
      last_seen_ago: null, fec: null, damage: null }, last: null, unread: 0 });
    r.last = m; if (m.dir === "in" && m.id > (ui.seen[m.peer] || 0) && m.peer !== ui.sel) r.unread++; });
  if (ui.sel !== null && !rows[ui.sel]) rows[ui.sel] = { p: { id: ui.sel, state: "unknown",
      last_seen_ago: null, fec: null, damage: null }, last: null, unread: 0 };
  return Object.values(rows).sort((a, b) => ((b.last ? b.last.id : 0) - (a.last ? a.last.id : 0)) || (a.p.id - b.p.id));
}
function preview(m) { if (!m) return ""; const what = m.kind === "file" ? "\u{1F4C4} " + m.name : m.text;
  return (m.dir === "out" ? (TICK[m.status] || "") + " " : "") + what; }
function renderPeers(s) {
  const ul = $("plist"); ul.replaceChildren();
  const rows = peerRows(s);
  if (!rows.length) { ul.appendChild(el("li", "mut", "no peer heard yet - open a chat by ID below")); return; }
  rows.forEach(r => { const li = el("li", r.p.id === ui.sel ? "sel" : "");
    li.appendChild(avatar(r.p.id, r.p.state));
    const b = el("div", "pbody"); const top = el("div", "prow");
    const pn = el("span", "pname", disp(r.p.id)); if (nm(r.p.id)) pn.appendChild(el("span", "pid", " \u00b7 " + id2(r.p.id)));
    top.appendChild(pn);
    top.appendChild(el("span", "ptime", r.last ? hhmm(r.last.t) : r.p.state));
    const bot = el("div", "prow"); bot.appendChild(el("span", "pprev", r.last ? preview(r.last) : seenText(r.p)));
    if (r.unread) bot.appendChild(el("span", "unread", r.unread));
    b.appendChild(top); b.appendChild(bot); li.appendChild(b);
    li.onclick = () => select(r.p.id); ul.appendChild(li); });
}

// ------------------------------------------------------------------ conversation
const IMG = /\.(png|jpe?g|gif|webp|bmp)$/i;
function fileUrl(m, dl) { return "/file/" + Number(m.id) + "?t=" + TOKEN + (dl ? "&dl=1" : ""); }
function link(m, dl, cls, text) { const a = el("a", cls, text); a.href = fileUrl(m, dl);
  if (dl) a.download = m.name; else { a.target = "_blank"; a.rel = "noopener"; }
  a.title = (dl ? "save " : "open ") + m.name; return a; }
function bubble(m, s) {
  const b = el("div", "msg " + m.dir);
  if (m.kind === "file") { const f = el("div", "file");
    const ext = (m.name.includes(".") ? m.name.split(".").pop() : "file").slice(0, 4).toUpperCase();
    f.appendChild(el("div", "ficon", ext)); const info = el("div");
    info.appendChild(el("div", "fname", m.name));
    const tr = s.transfers.find(t => t.peer === m.peer && t.name === m.name && t.dir === "send");
    if (m.dir === "out" && m.status === "sent" && tr && tr.total) { const pct = Math.floor(100 * tr.done / tr.total);
      info.appendChild(el("div", "fsub", size(tr.done) + " / " + size(tr.total) + "  " + pct + "%"));
      info.appendChild(bar(pct)); }
    else info.appendChild(el("div", "fsub", size(m.size) + (m.dir === "in" && m.secs ? " · " + m.secs.toFixed(1) + " s" : "")));
    if (m.dir === "in" && m.path) info.appendChild(el("div", "fsub", "saved: " + m.path));
    f.appendChild(info);
    if (m.openable && IMG.test(m.name)) { const a = link(m, false, "", ""); const im = el("img", "thumb");
      im.src = fileUrl(m, false); im.alt = m.name;
      im.onload = () => { if (ui.stick) { const bx = $("msgs"); bx.scrollTop = bx.scrollHeight; } }; a.appendChild(im); b.appendChild(a); }
    b.appendChild(f);
    if (m.openable) { const btns = el("div", "fbtns");
      btns.appendChild(link(m, false, "openbtn", "Open")); btns.appendChild(link(m, true, "openbtn", "Save as\u2026"));
      b.appendChild(btns); }
    else if (m.path) b.appendChild(el("div", "fsub", "file not found on this computer")); }
  else b.appendChild(document.createTextNode(m.text));
  const meta = el("span", "meta", hhmm(m.t));
  if (m.dir === "out") { const t = el("span", "tick " + m.status, TICK[m.status] || "");
    t.title = TICK_TITLE[m.status] + (m.rtt !== undefined ? " (" + Math.round(m.rtt * 1000) + " ms)" : "");
    meta.appendChild(t); }
  b.appendChild(meta);
  if (m.dir === "out" && m.reason && (m.status === "failed" || m.status === "queued"))
    b.appendChild(el("div", m.status === "queued" ? "why retry" : "why",
      (m.status === "failed" && m.kind === "file" ? "File failed: " : "") + m.reason));
  if (m.dir === "out" && m.status === "failed" && !m.retried && s.can_send) {
    const r = el("button", "retrybtn", "\u21bb Retry"); r.type = "button";
    r.title = "send this " + (m.kind === "file" ? "file" : "message") + " again";
    r.onclick = () => retry(m, r); b.appendChild(r); }
  else if (m.dir === "out" && m.status === "failed" && m.retried) b.appendChild(el("div", "why mut", "sent again below"));
  return b;
}
function renderHead(s) {
  const h = $("chathead");
  if (ui.editing !== null) return;                       // do not wipe a rename in progress
  h.replaceChildren();
  if (ui.sel === null) { h.appendChild(el("span", "mut", "Select a peer on the left")); return; }
  const p = s.peers.find(x => x.id === ui.sel) || { state: "unknown", last_seen_ago: null, fec: null, damage: null };
  h.appendChild(avatar(ui.sel, p.state));
  const n = el("div");
  const name = el("div", "", disp(ui.sel)); name.id = "cname";
  if (nm(ui.sel)) name.appendChild(el("span", "pid", " \u00b7 node " + id2(ui.sel)));
  const st = el("div", p.state === "online" ? "idle" : (p.state === "offline" ? "busy" : "mut"),
    p.state === "online" ? "online" : p.state === "offline" ? "offline \u00b7 " + ago(p.last_seen_ago) : "not heard yet");
  st.id = "cstate"; n.replaceChildren(name, st); h.appendChild(n);
  const pen = el("button", "pen", "\u270e"); pen.type = "button"; pen.title = "set the name of this peer";
  pen.onclick = () => startRename(ui.sel); h.appendChild(pen);
  const link = el("div", "mut"); link.id = "clink";
  if (p.fec !== null && p.fec !== undefined) link.appendChild(el("span", p.fec ? "badge fecon" : "badge", p.fec ? "FEC ON" : "FEC off"));
  if (p.damage !== null && p.damage !== undefined) link.appendChild(el("div", "", "damage " + Math.round(p.damage) + "%"));
  if (p.buffered) link.appendChild(el("div", "", p.buffered + " waiting in buffer"));
  h.appendChild(link);
}
function startRename(pid) {
  ui.editing = pid; const h = $("chathead"); h.replaceChildren();
  const f = el("form", ""); f.id = "rename";
  f.appendChild(el("span", "", pid === (ui.last && ui.last.node) ? "Name of this node (" + id2(pid) + "):" : "Name for node " + id2(pid) + ":"));
  const inp = el("input"); inp.id = "renamebox"; inp.value = nm(pid) || ""; inp.placeholder = "e.g. Tharinsa (empty = no name)";
  inp.maxLength = 32; f.appendChild(inp);
  const ok = el("button", "", "Save"); ok.type = "submit"; f.appendChild(ok);
  const no = el("button", "", "Cancel"); no.type = "button"; no.onclick = endRename; f.appendChild(no);
  f.onsubmit = e => { e.preventDefault(); saveName(pid, inp.value); };
  h.appendChild(f); if (inp.focus) inp.focus();
}
function endRename() { ui.editing = null; if (ui.last) render(ui.last); }
function saveName(pid, name) {
  post("/name", { peer: pid, name: name }).then(j => { if (j.ok) { $("senderr").textContent = ""; endRename(); poll(); }
    else $("senderr").textContent = "name not saved: " + j.error; })
    .catch(() => { $("senderr").textContent = "name not saved: dashboard not reachable"; });
}
function renderChat(s) {
  const box = $("msgs");
  const mine = ui.sel === null ? [] : s.messages.filter(m => m.peer === ui.sel);
  const incoming = ui.sel === null ? [] : s.transfers.filter(t => t.peer === ui.sel && t.dir !== "send");
  const outfiles = s.transfers.filter(t => t.peer === ui.sel && t.dir === "send");
  const key = ui.sel + "|" + JSON.stringify(mine.map(m => [m.id, m.status, m.reason, m.openable, m.retried])) + JSON.stringify(incoming) + JSON.stringify(outfiles);
  if (key === ui.chatKey) return;
  const changedPeer = ui.chatKey.split("|")[0] !== String(ui.sel);
  const atBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 60;
  ui.chatKey = key; box.replaceChildren();
  if (ui.sel === null) { box.appendChild(el("div", "empty", "Pick a peer, or open a chat by node ID.")); return; }
  if (!mine.length && !incoming.length) box.appendChild(el("div", "empty", "No messages with node " + id2(ui.sel) + " yet."));
  let day = null;
  mine.forEach(m => { const d = dayOf(m.t); if (d !== day) { day = d; box.appendChild(el("div", "day",
      d === dayOf(Date.now() / 1000) ? "Today" : d)); } box.appendChild(bubble(m, s)); });
  incoming.forEach(t => { const b = el("div", "msg in ghost"); const f = el("div", "file");
    f.appendChild(el("div", "ficon", "↓")); const info = el("div");
    const pct = t.total ? Math.floor(100 * t.done / t.total) : 0;
    info.appendChild(el("div", "fname", t.name)); info.appendChild(el("div", "fsub", "receiving " + size(t.done) + " / " + size(t.total) + "  " + pct + "%"));
    info.appendChild(bar(pct)); f.appendChild(info); b.appendChild(f); box.appendChild(b); });
  ui.stick = atBottom || changedPeer;            // pictures that load later keep the view at the bottom
  if (ui.stick) box.scrollTop = box.scrollHeight;
}
function renderComposer(s) {
  const can = s.can_send && ui.sel !== null;
  $("box").disabled = !can; $("sendbtn").disabled = !can; $("clip").disabled = !can || ui.uploading > 0;
  $("box").placeholder = !s.can_send ? "sending from the browser is off (connect Dashboard 'cmd' -> Peer Manager 'user')"
    : "Message " + disp(ui.sel);
  updateCount();
}
function updateCount() { const s = ui.last; const c = $("count");
  if (!s || !s.max_text) { c.textContent = ""; return; }
  const n = new TextEncoder().encode($("box").value || "").length;
  c.textContent = n ? n + "/" + s.max_text + " B" : ""; c.className = n > s.max_text ? "busy" : "mut"; }

// ------------------------------------------------------------------ link stats panel
function renderStats(s) {
  $("title").textContent = disp(s.node); $("meid").textContent = nm(s.node) ? "node " + id2(s.node) : "click \u270e to set your name";
  $("meav").textContent = nm(s.node) ? initials(nm(s.node)) : "me";
  $("clock").textContent = "up " + Math.floor(s.uptime / 60) + " min";
  $("mode").textContent = s.mode ? "FEC mode: " + s.mode : "";
  const c = $("chan"); c.replaceChildren();
  let chs = "channel: no sensor data";
  if (s.channel) { c.appendChild(el("span", "mut", "channel "));
    const st = s.channel.masked ? "own TX" : (s.channel.busy ? "BUSY" : "idle");
    chs = s.channel.db.toFixed(1) + " dB " + st;
    c.appendChild(el("b", s.channel.busy && !s.channel.masked ? "busy" : "idle", chs)); }
  else c.appendChild(el("span", "mut", chs));
  const on = s.peers.filter(p => p.state === "online").length;
  const fec = s.peers.filter(p => p.fec).length;
  $("statsum").textContent = "Link stats · " + on + "/" + s.peers.length + " peers online · FEC on for " + fec +
    (s.rx ? " · damage " + s.rx.qual + "%" : "") + (s.sched ? " · retx " + s.sched.retx : "") + " · " + chs;
  const prow = s.peers.map(p => {
    const st = el("span", "badge " + p.state, p.state);
    const fe = p.fec === null ? "?" : el("span", p.fec ? "badge fecon" : "mut", p.fec ? "FEC ON" : "off");
    const dmg = p.damage === null ? "-" : bar(p.damage, "dmg");
    return [id2(p.id), nm(p.id) || "", st,
      p.state === "online" ? "" : p.last_seen_ago === null ? "-" : Math.round(p.last_seen_ago) + " s",
      fe, dmg, p.damage === null ? "" : Math.round(p.damage) + "%",
      p.peer_qual === null ? "-" : p.peer_qual + "%", p.buffered, p.inflight]; });
  put("peers", prow.length ? table(["id","name","state","last seen","FEC","our damage","","peer says","buffered","in flight"], prow)
    : el("div", "mut", "no peer heard yet"));
  const trow = s.transfers.map(t => { const pct = t.total ? Math.floor(100 * t.done / t.total) : 0;
    return [t.dir === "send" ? "to " + t.peer : "from " + t.peer, t.name, bar(pct), pct + "%",
      t.done + " / " + t.total + " B", t.dir === "send" && t.chunk ? "chunk " + t.chunk + " B" : ""]; });
  put("transfers", trow.length ? table(["","file","","","bytes","size"], trow) : el("div", "mut", "none running"));
  const sc = s.sched;
  put("sched", sc ? table(["queue ack","high","low","waiting ACK","tx","retx","delivered","failed","deferred","srtt (ms)","rto (ms)"],
    [[sc.q_ack, sc.q_high, sc.q_low, sc.waiting_ack, sc.tx, sc.retx, sc.delivered, sc.failed, sc.deferred,
      sc.srtt < 0 ? "-" : Math.round(sc.srtt * 1000), Math.round(sc.rto * 1000)]]) : el("div", "mut", "no data"));
  const rx = s.rx;
  if (rx) { const d = el("div"); const k = rx.counts;
    d.appendChild(el("div", "", "ok " + (k.ok || 0) + "   FEC-corrected " + (k.fec_corrected || 0) +
      "   damage (last 20 frames) " + rx.qual + "%")); d.appendChild(bar(rx.qual, "dmg"));
    const drops = Object.keys(k).filter(x => x.startsWith("drop_")).sort().map(x => x.slice(5) + " " + k[x]).join("   ");
    d.appendChild(el("div", "mut", drops ? "drops: " + drops : "no drops")); put("rx", d); }
  else put("rx", el("div", "mut", "no data"));
  const ul = $("events"); ul.replaceChildren();
  const evs = s.events.slice(-40).reverse();
  if (!evs.length) ul.appendChild(el("li", "mut", "(none)"));
  evs.forEach(e => { const li = el("li"); li.appendChild(el("span", "kind", hhmmss(e.t) + " [" + e.kind + "]"));
    li.appendChild(document.createTextNode(e.text)); ul.appendChild(li); });
}

// ------------------------------------------------------------------ main
function render(s) {
  ui.last = s;
  if (ui.firstLoad) { ui.firstLoad = false;                     // history is not "unread"
    s.messages.forEach(m => { ui.seen[m.peer] = Math.max(ui.seen[m.peer] || 0, m.id); }); }
  if (ui.sel === null) { const rows = peerRows(s); if (rows.length) ui.sel = rows[0].p.id; }
  if (ui.sel !== null) s.messages.forEach(m => { if (m.peer === ui.sel) ui.seen[m.peer] = Math.max(ui.seen[m.peer] || 0, m.id); });
  renderStats(s); renderPeers(s); renderHead(s); renderChat(s); renderComposer(s);
}
function select(pid) { ui.sel = pid; ui.chatKey = ""; ui.editing = null; $("senderr").textContent = ""; if (ui.last) render(ui.last); }
function findPeer(text) { const t = text.trim(); if (/^[0-9]{1,2}$/.test(t)) return parseInt(t, 10);
  const names = (ui.last && ui.last.names) || {}; const k = Object.keys(names).find(x => names[x].toLowerCase() === t.toLowerCase());
  return k === undefined ? null : parseInt(k, 10); }
function openById() { const v = findPeer($("newid").value);
  if (v !== null && v >= 1 && v <= 99 && (!ui.last || v !== ui.last.node)) { $("newid").value = ""; select(v); }
  else $("senderr").textContent = "enter a known name or a node ID from 1 to 99 (not this node's own)"; }
function post(path, body) {
  return fetch(path, { method: "POST", headers: { "Content-Type": "application/json", "X-Dash-Token": TOKEN },
                       body: JSON.stringify(body) }).then(r => r.json()); }
function send() {
  const v = $("box").value; if (!v.trim() || ui.sel === null) return;
  const body = { peer: ui.sel, text: v };
  $("sendbtn").disabled = true;
  post("/send", body).then(j => { if (j.ok) { $("box").value = ""; $("senderr").textContent = "";
      poll(); } else $("senderr").textContent = "not sent: " + j.error; })
    .catch(() => { $("senderr").textContent = "not sent: dashboard not reachable"; })
    .finally(() => { $("sendbtn").disabled = false; updateCount(); });
}
function uploadFiles(files) {
  if (ui.sel === null || !ui.last || !ui.last.can_send) { $("senderr").textContent = "pick a peer first"; return; }
  const peer = ui.sel; const list = Array.from(files); if (!list.length) return;
  ui.uploading = list.length; $("clip").disabled = true;
  const next = i => {
    if (i >= list.length) { ui.uploading = 0; $("status").textContent = ""; if (ui.last) renderComposer(ui.last); poll(); return; }
    const f = list[i];
    $("status").textContent = "preparing " + f.name + " (" + size(f.size) + ")" + (list.length > 1 ? "  " + (i + 1) + "/" + list.length : "");
    fetch("/upload?peer=" + peer + "&name=" + encodeURIComponent(f.name),
          { method: "POST", headers: { "Content-Type": "application/octet-stream", "X-Dash-Token": TOKEN }, body: f })
      .then(r => r.json()).then(j => { if (!j.ok) $("senderr").textContent = f.name + " not sent: " + j.error;
        else $("senderr").textContent = ""; })
      .catch(() => { $("senderr").textContent = f.name + " not sent: dashboard not reachable"; })
      .finally(() => next(i + 1));
  };
  next(0);
}
function retry(m, btn) {
  const body = { peer: m.peer, retry: m.id }; body[m.kind === "file" ? "file" : "text"] = m.kind === "file" ? m.path : m.text;
  btn.disabled = true;
  post("/send", body).then(j => { if (j.ok) { $("senderr").textContent = ""; poll(); }
      else { $("senderr").textContent = "not sent: " + j.error; btn.disabled = false; } })
    .catch(() => { $("senderr").textContent = "not sent: dashboard not reachable"; btn.disabled = false; });
}
function poll() { fetch("/state.json", {cache: "no-store"}).then(r => r.json()).then(s => {
    $("conn").textContent = "live"; render(s); })
  .catch(() => { $("conn").textContent = "disconnected"; }); }
function boot() {
  $("composer").addEventListener("submit", e => { e.preventDefault(); send(); });
  $("box").addEventListener("input", updateCount);
  $("clip").addEventListener("click", () => $("picker").click());
  $("msgs").addEventListener("scroll", () => { const b = $("msgs"); ui.stick = b.scrollHeight - b.scrollTop - b.clientHeight < 60; });
  $("picker").addEventListener("change", () => { uploadFiles($("picker").files); $("picker").value = ""; });
  const chat = $("chat");
  chat.addEventListener("dragover", e => { if (e.dataTransfer && Array.from(e.dataTransfer.types).includes("Files")) {
    e.preventDefault(); chat.className = "drop"; } });
  chat.addEventListener("dragleave", () => { chat.className = ""; });
  chat.addEventListener("drop", e => { e.preventDefault(); chat.className = ""; uploadFiles(e.dataTransfer.files); });
  $("newbtn").addEventListener("click", openById);
  $("mename").addEventListener("click", () => { if (ui.last) startRename(ui.last.node); });
  $("newid").addEventListener("keydown", e => { if (e.key === "Enter") openById(); });
  poll(); setInterval(poll, 1000);
}
boot();
</script></body></html>
"""


def safe_filename(name):
    """A browser-supplied file name -> a plain file name (no folders, no control characters,
    no leading dots, at most 120 characters). Never empty."""
    name = str(name).replace("\\", "/").split("/")[-1]
    name = "".join(ch for ch in name if ch.isprintable()).strip().lstrip(".").strip()
    if len(name) > 120:
        stem, dot, ext = name.rpartition(".")
        name = (stem[:110] + dot + ext[:9]) if dot and len(ext) < 10 else name[:120]
    return name or "file"


# what "Open" shows inside the browser; everything else is downloaded (and the browser /
# desktop opens it with its normal program)
_INLINE = {"image/png", "image/jpeg", "image/gif", "image/webp", "image/bmp", "application/pdf"}
_AS_TEXT = {"application/json", "application/xml", "application/javascript", "application/x-sh",
            "application/x-python-code"}
_TEXT_EXT = {".txt", ".log", ".csv", ".md", ".py", ".c", ".h", ".cpp", ".json", ".xml", ".ini",
             ".cfg", ".yml", ".yaml", ".grc"}


def file_type(path):
    """-> (Content-Type, inline?) for serving a chat file to the page."""
    ext = os.path.splitext(path)[1].lower()
    mime = mimetypes.guess_type(path)[0] or "application/octet-stream"
    if ext in _TEXT_EXT or mime in _AS_TEXT or (mime.startswith("text/")):
        return "text/plain; charset=utf-8", True          # html / svg sources are shown, not run
    if mime in _INLINE or mime.startswith("audio/") or mime.startswith("video/"):
        return mime, True
    return "application/octet-stream", False


class WebDash:
    """Serves PAGE at /, the snapshot at /state.json and (only if on_send is given)
    POST /send  {"peer": 5, "text": "hi"}  or  {"peer": 5, "file": "/path/on/this/pc"}.
    on_send(kind, peer, payload[, retry_of]) -> None on success or an error string
    (retry_of = id of the failed bubble the page's Retry button re-sends).
    POST /name  {"peer": 5, "name": "Tharinsa"}   ("" removes the name; only if on_name is given)
    on_name(peer, name) -> None or an error string.
    POST /upload?peer=5&name=photo.jpg  body = the file (picked with the page's file browser):
         stored as <upload_dir>/<time>-<n>/photo.jpg, then on_send("file", 5, that path).
         Needs on_send and upload_dir.
    GET  /file/<message id>?t=<token>[&dl=1]   opens (or downloads) the file of a chat bubble;
         get_file(id) -> path or None decides which files exist. Pictures, PDF, audio, video
         and text open in the browser (text as plain text, never as a web page; a sandbox
         policy stops any script); everything else is downloaded.

    Every POST (and GET /file) is protected against other web pages in the same browser: it needs the random
    token embedded in the page (header X-Dash-Token), Content-Type application/json (which a
    foreign page cannot send without a CORS pre-flight that this server never allows) and,
    when listening on a loopback address, a Host/Origin of this server (DNS rebinding)."""

    MAX_BODY = 4096
    MAX_UPLOAD = 20 * 1024 * 1024        # bytes per file picked in the page

    def __init__(self, get_snapshot, host="127.0.0.1", port=8080, on_send=None, on_name=None,
                 get_file=None, upload_dir=None):
        self.get_snapshot, self.host, self.port = get_snapshot, host, int(port)
        self.on_send = on_send
        self.on_name = on_name
        self.get_file = get_file          # message id -> path or None   (GET /file/<id>)
        # where files picked in the page are stored before sending. An older Dashboard block
        # does not pass it: then use dashboard_outbox/ next to this file (the project folder),
        # so the file browser works with any block version that allows sending.
        if upload_dir is None and on_send is not None:
            upload_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard_outbox")
        self.upload_dir = upload_dir
        self._up_n = 0
        self._up_lock = threading.Lock()
        self.token = secrets.token_hex(16)
        self.httpd = None
        self._thread = None

    def _host_ok(self, host_hdr, origin):
        names = {f"127.0.0.1:{self.port}", f"localhost:{self.port}", f"{self.host}:{self.port}"}
        loopback = self.host in ("127.0.0.1", "localhost", "::1")
        if loopback and host_hdr not in names:
            return False
        if origin is not None and origin != f"http://{host_hdr}":
            return False
        return True

    def store_upload(self, name, rfile, n):
        """Copy n bytes of rfile to a new folder in upload_dir. -> path. Raises OSError."""
        with self._up_lock:
            self._up_n += 1
            sub = time.strftime("%Y%m%d-%H%M%S") + f"-{os.getpid()}-{self._up_n}"
        folder = os.path.join(self.upload_dir, sub)
        os.makedirs(folder, exist_ok=False)
        path = os.path.join(folder, safe_filename(name))
        left = n
        try:
            with open(path, "wb") as f:
                while left > 0:
                    chunk = rfile.read(min(65536, left))
                    if not chunk:
                        raise OSError("upload ended early")
                    f.write(chunk)
                    left -= len(chunk)
        except OSError:
            shutil.rmtree(folder, ignore_errors=True)
            raise
        return path

    def start(self) -> int:
        """Start serving; returns the port actually used (0 = pick a free one). OSError if busy."""
        dash = self
        get = self.get_snapshot

        class H(http.server.BaseHTTPRequestHandler):
            def _send(self, code, ctype, body):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("Content-Security-Policy",
                                 "default-src 'none'; style-src 'unsafe-inline'; img-src 'self'; "
                                 "script-src 'unsafe-inline'; connect-src 'self'; "
                                 "frame-ancestors 'none'")
                self.end_headers()
                self.wfile.write(body)

            def _json(self, code, obj):
                self._send(code, "application/json", json.dumps(obj).encode("utf-8"))

            def _send_file(self, fpath, download):
                ctype, inline = file_type(fpath)
                try:
                    f = open(fpath, "rb")
                except OSError:
                    self._send(404, "text/plain", b"file is gone")
                    return
                with f:
                    size = os.fstat(f.fileno()).st_size
                    disp = "inline" if inline and not download else "attachment"
                    fname = os.path.basename(fpath)
                    ascii_name = "".join(c if c.isalnum() or c in "._-" else "_" for c in fname)
                    self.send_response(200)
                    self.send_header("Content-Type", ctype)
                    self.send_header("Content-Length", str(size))
                    self.send_header("Content-Disposition",
                                     f"{disp}; filename=\"{ascii_name}\"; "
                                     f"filename*=UTF-8''{urllib.parse.quote(fname)}")
                    self.send_header("Cache-Control", "no-store")
                    self.send_header("X-Content-Type-Options", "nosniff")
                    if ctype != "application/pdf":              # the PDF viewer needs scripts
                        self.send_header("Content-Security-Policy",
                                         "sandbox; default-src 'none'; img-src 'self'; "
                                         "media-src 'self'; style-src 'unsafe-inline'")
                    self.end_headers()
                    shutil.copyfileobj(f, self.wfile, 65536)

            def do_GET(self):
                path, _, query = self.path.partition("?")
                if not dash._host_ok(self.headers.get("Host", ""), None):
                    self._send(403, "text/plain", b"bad host")      # DNS rebinding
                    return
                if path.startswith("/file/"):
                    q = urllib.parse.parse_qs(query)
                    if dash.get_file is None or not hmac.compare_digest(
                            (q.get("t") or [""])[0], dash.token):
                        self._send(403, "text/plain", b"not allowed - reload the dashboard")
                        return
                    try:
                        fpath = dash.get_file(int(path[len("/file/"):]))
                    except (ValueError, Exception):
                        fpath = None
                    if not fpath:
                        self._send(404, "text/plain", b"no such file")
                        return
                    self._send_file(fpath, (q.get("dl") or [""])[0] == "1")
                    return
                if path == "/":
                    page = PAGE.replace("__DASH_TOKEN__", dash.token)
                    self._send(200, "text/html; charset=utf-8", page.encode("utf-8"))
                elif path == "/state.json":
                    try:
                        body = json.dumps(get()).encode("utf-8")
                    except Exception as exc:                    # never crash the server thread
                        self._send(500, "text/plain", f"snapshot failed: {exc}".encode())
                        return
                    self._send(200, "application/json", body)
                else:
                    self._send(404, "text/plain", b"not found")

            def do_POST(self):
                path, _, query = self.path.partition("?")
                fn = {"/send": dash.on_send, "/name": dash.on_name,
                      "/upload": dash.on_send if dash.upload_dir else None}.get(path, "404")
                if fn == "404":
                    self._send(404, "text/plain", b"not found")
                    return
                if fn is None:
                    why = ("names cannot be changed here" if path == "/name" else
                           "sending from the browser is off: set allow_send = True in the "
                           "Dashboard block" if dash.on_send is None else
                           "file upload is off in the Dashboard block")
                    self._json(403, {"ok": False, "error": why})
                    return
                if not dash._host_ok(self.headers.get("Host", ""), self.headers.get("Origin")):
                    self._json(403, {"ok": False, "error": "bad host / origin"})
                    return
                if not hmac.compare_digest(self.headers.get("X-Dash-Token", ""), dash.token):
                    self._json(403, {"ok": False, "error": "bad token - reload the page"})
                    return
                if path == "/upload":
                    self._upload(query)
                    return
                if not self.headers.get("Content-Type", "").startswith("application/json"):
                    self._json(415, {"ok": False, "error": "JSON expected"})
                    return
                try:
                    n = int(self.headers.get("Content-Length", "0"))
                except ValueError:
                    n = -1
                if not 0 < n <= WebDash.MAX_BODY:
                    self._json(413, {"ok": False, "error": "request too large"})
                    return
                try:
                    d = json.loads(self.rfile.read(n).decode("utf-8"))
                    peer = d["peer"]
                    if not isinstance(peer, int) or isinstance(peer, bool):
                        raise ValueError("peer must be a number")
                    if path == "/name":
                        if not isinstance(d.get("name"), str):
                            raise ValueError("'name' expected")
                        args = (peer, d["name"])
                    elif isinstance(d.get("text"), str):
                        args = ("text", peer, d["text"])
                    elif isinstance(d.get("file"), str):
                        args = ("file", peer, d["file"])
                    else:
                        raise ValueError("'text' or 'file' expected")
                    if path == "/send" and d.get("retry") is not None:     # Retry button
                        if not isinstance(d["retry"], int) or isinstance(d["retry"], bool):
                            raise ValueError("retry must be a message id")
                        args = args + (d["retry"],)
                except (ValueError, KeyError, TypeError, UnicodeDecodeError) as exc:
                    self._json(400, {"ok": False, "error": f"bad request: {exc}"})
                    return
                try:
                    err = fn(*args)
                except Exception as exc:
                    err = f"internal error: {exc!r}"
                if err:
                    self._json(400, {"ok": False, "error": str(err)})
                else:
                    self._json(200, {"ok": True})

            def _upload(self, query):
                if not self.headers.get("Content-Type", "").startswith("application/octet-stream"):
                    self._json(415, {"ok": False, "error": "file data expected"})
                    return
                try:
                    q = urllib.parse.parse_qs(query, strict_parsing=True)
                    peer = int(q["peer"][0])
                    name = q["name"][0]
                    n = int(self.headers.get("Content-Length", "-1"))
                except (KeyError, ValueError, IndexError):
                    self._json(400, {"ok": False, "error": "bad request: peer, name and size needed"})
                    return
                if n <= 0:
                    self._json(400, {"ok": False, "error": "the file is empty"})
                    return
                if n > WebDash.MAX_UPLOAD:
                    self._json(413, {"ok": False, "error": f"file is larger than "
                                     f"{WebDash.MAX_UPLOAD // 1048576} MB"})
                    self.close_connection = True
                    return
                try:
                    fpath = dash.store_upload(name, self.rfile, n)
                except OSError as exc:
                    self._json(500, {"ok": False, "error": f"could not store the file: {exc}"})
                    self.close_connection = True
                    return
                try:
                    err = dash.on_send("file", peer, fpath)
                except Exception as exc:
                    err = f"internal error: {exc!r}"
                if err:
                    shutil.rmtree(os.path.dirname(fpath), ignore_errors=True)
                    self._json(400, {"ok": False, "error": str(err)})
                else:
                    self._json(200, {"ok": True})

            def log_message(self, *a):
                pass

        self.httpd = http.server.ThreadingHTTPServer((self.host, self.port), H)
        self.httpd.request_queue_size = 16
        self.httpd.daemon_threads = True
        self.port = self.httpd.server_address[1]
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self.port

    def stop(self):
        if self.httpd is not None:
            self.httpd.shutdown()
            self.httpd.server_close()
            self.httpd = None
