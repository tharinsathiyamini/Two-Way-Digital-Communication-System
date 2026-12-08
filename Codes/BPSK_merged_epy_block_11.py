"""
Peer Manager   (GNU Radio Embedded Python Block)  -  discovery, offline buffering, the ONE console

Ports
-----
  in  msg 'frames'  <- Deframer 'frames'        every valid frame (PDU: meta typ/src/boot/..., DATA)
  in  msg 'result'  <- Text MAC 'result' AND File MAC 'result'   (two connections, one port)
  in  msg 'log'     <- Text MAC 'log' AND File MAC 'log'          lines shown in the console
  in  msg 'user'    <- optional (dashboard / tests): dict {"line": "02 hello"} = a typed command
  out msg 'req'     -> Frame Builder 'req'      HELLO / HELLO_REPLY frames (arq=0)
  out msg 'text'    -> Text MAC 'tx'            PDU meta {"dst"}, data = UTF-8 text
  out msg 'file'    -> File MAC 'send'          dict {"dst","path"} or {"cmd":"reset","peer"}
  out msg 'status'  -> Dashboard 'peers'        JSON PDU, once a second: peer table (state, last seen,
                                                 buffered / in-flight per peer) + counters (Stage 7)

What it does (all logic is in peers.py)
  * peer table: last_seen is refreshed by ANY valid frame; first frame = online;
    scheduler/File-sender FAILED = offline; any frame brings a peer back.
  * on start: broadcast HELLO `hello_count` times with random gaps (no ACK). A HELLO is
    answered with HELLO_REPLY after a random jitter. Optional beacon: an unsolicited
    HELLO_REPLY broadcast every beacon_min..beacon_max seconds (0 = off).
  * user items for peers that are offline / not yet heard are buffered (TTL ttl_text /
    ttl_file seconds) and flushed when the peer shows up; on expiry the console says so.
    While something is buffered a broadcast HELLO probes every probe_interval seconds.
  * ONE item per (peer, text|file) lane is in flight, so every 'result' is unambiguous.
  * new BOOT of a peer: the File MAC sender for it is reset and its file restarts.
  * ACK frames' QUAL is stored per peer (peer-reported damage %, used by Stage 6/7).

Console (console=True; opens a terminal): 
    <id> <message>      send text         t <id> <message>
    f <id> <path>       send file         file <id> <path>
    peers | queue | help
Run the Text MAC and the File MAC with console=False.

Parameters: own_id, max_frame (= Frame Builder), ttl_text, ttl_file (s), max_queue (items per
peer and lane), hello_count, reply_jitter_max (s), beacon_min / beacon_max (s, 0 = off),
probe_interval (s), console, verbose
"""

import os
import sys

import threading
import time

import pmt
from gnuradio import gr


def _load_project(project_dir):
    """Put the project folder on sys.path and import the project modules.

    Called from __init__, not at the top of the file: GRC reads this code before any
    parameter exists, so a top-level import of a project module fails with
    "Can't interpret source code: No module named ..." when the folder isn't on the path.
    An empty project_dir falls back to $SDR_PROJECT, then ~/sdr_project.
    """
    global PROJECT_DIR, console_util, P, PM, make_json, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import console_util
        import frame as P
        import peers as PM
        from pdu_util import make_json, make_pdu, parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


class blk(gr.basic_block):

    def __init__(self, own_id=1, max_frame=256, ttl_text=300.0, ttl_file=600.0, max_queue=50,
                 hello_count=3, reply_jitter_max=0.5, beacon_min=0.0, beacon_max=0.0,
                 probe_interval=5.0, console=True, verbose=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Peer Manager', in_sig=None, out_sig=None)
            for _p in ('frames', 'result', 'log', 'user'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('req', 'text', 'file', 'status'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Peer Manager')
            return
        gr.basic_block.__init__(self, name="Peer Manager", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.verbose = bool(verbose)
        self.use_console = bool(console)
        bmin = float(beacon_min)
        self.cfg = PM.PeerCfg(
            ttl_text=float(ttl_text), ttl_file=float(ttl_file), max_queue=int(max_queue),
            max_text=P.max_text_bytes(int(max_frame)), hello_count=int(hello_count),
            reply_jitter=(0.05, max(0.05, float(reply_jitter_max))),
            beacon=(bmin, max(bmin, float(beacon_max))), probe_interval=float(probe_interval))
        self.core = PM.Peers(self.own_id, self.cfg)
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread = None
        self._console = None
        self._hello_seq = 0

        for p, h in (("frames", self._on_frames), ("result", self._on_result),
                     ("log", self._on_log), ("user", self._on_user)):
            self.message_port_register_in(pmt.intern(p))
            self.set_msg_handler(pmt.intern(p), h)
        for p in ("req", "text", "file", "status"):
            self.message_port_register_out(pmt.intern(p))

    # ------------------------------------------------------------ lifecycle
    def start(self):
        self._stop_evt.clear()
        with self._lock:
            self.core.start(time.monotonic())
        if self.use_console:
            self._console = console_util.Console(
                f"PEER console - node {self.own_id:02d}",
                "type:  <id> <message>   |   f <id> <path>   |   peers   |   queue   |   help",
                self._line, "PEERS")
            self._console.start()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print(f"[PEERS] node {self.own_id:02d} started (ttl text {self.cfg.ttl_text:.0f} s, "
              f"file {self.cfg.ttl_file:.0f} s, hello x{self.cfg.hello_count}, "
              f"beacon {'off' if self.cfg.beacon[0] <= 0 else self.cfg.beacon})")
        return True

    def stop(self):
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            n = self.core.buffered()
            k = len(self.core.inflight)
        if n or k:
            print(f"[PEERS] stopping: {n} buffered and {k} in-flight item(s) are lost")
        if self._console is not None:
            self._console.stop()
        return True

    def _show(self, text):
        if self._console is not None:
            self._console.show(text)
        else:
            print(f"[PEERS] {text}")

    # ------------------------------------------------------------ user input
    def _on_user(self, msg):
        d = pmt.to_python(msg)
        if isinstance(d, dict) and "line" in d:
            self._line(str(d["line"]))

    def _line(self, line):
        c = PM.parse_command(line)
        if c is None:
            return
        now = time.monotonic()
        if c[0] == "error":
            self._show(c[1])
        elif c[0] == "help":
            for ln in PM.HELP.splitlines():
                self._show(ln)
        elif c[0] in ("peers", "queue"):
            with self._lock:
                lines = self.core.peer_lines(now) if c[0] == "peers" else self.core.queue_lines(now)
            for ln in lines:
                self._show(ln)
        else:
            with self._lock:
                acts = self.core.submit(c[0], c[1], c[2], now)
            self._run(acts)

    # ------------------------------------------------------------ inputs from the chain
    def _on_frames(self, msg):
        try:
            meta, data = parse_pdu(msg)
            typ, src, boot = int(meta["typ"]), int(meta["src"]), int(meta["boot"])
        except (KeyError, ValueError) as exc:
            print(f"[PEERS] bad frame PDU: {exc}")
            return
        qual = None
        if typ == P.TYPE_ACK:
            try:
                qual = P.unpack_ack(data)[4]
            except P.FrameError:
                pass
        with self._lock:
            acts = self.core.on_frame(src, boot, typ, time.monotonic(), qual)
        self._run(acts)

    def _on_result(self, msg):
        d = pmt.to_python(msg)
        if not isinstance(d, dict):
            return
        try:
            kind, peer, event = str(d["kind"]), int(d["peer"]), str(d["event"])
        except (KeyError, ValueError):
            print(f"[PEERS] bad result message: {d}")
            return
        with self._lock:
            acts = self.core.on_result(kind, peer, event, time.monotonic(),
                                       silent=bool(d.get("silent", True)),
                                       reason=str(d.get("reason", "")))
        self._run(acts)

    def _on_log(self, msg):
        text = pmt.to_python(msg)
        if isinstance(text, str) and text:
            self._show(text)

    # ------------------------------------------------------------ worker
    def _loop(self):
        last_status = 0.0
        while not self._stop_evt.is_set():
            now = time.monotonic()
            with self._lock:
                acts = self.core.tick(now)
                snap = self.core.snapshot(now) if now - last_status >= 1.0 else None
            if snap is not None:
                last_status = now
                self.message_port_pub(pmt.intern("status"), make_json(snap))
            try:
                self._run(acts)
            except Exception as exc:                      # never kill the worker
                print(f"[PEERS] ERROR in worker: {exc!r}")
            time.sleep(0.05)

    # ------------------------------------------------------------ actions
    def _run(self, acts):
        for a in acts:
            k = a[0]
            if k == "say":
                self._show(a[1])
            elif k == "text":
                self.message_port_pub(pmt.intern("text"),
                                      make_pdu({"dst": a[1]}, a[2].encode("utf-8")))
            elif k == "file":
                self.message_port_pub(pmt.intern("file"),
                                      pmt.to_pmt({"dst": a[1], "path": a[2]}))
            elif k == "reset":
                self.message_port_pub(pmt.intern("file"),
                                      pmt.to_pmt({"cmd": "reset", "peer": a[1]}))
            elif k == "hello":
                self._hello_seq = (self._hello_seq + 1) & 0xFFFF
                self.message_port_pub(pmt.intern("req"), make_pdu(
                    {"typ": a[2], "dst": a[1], "seq": self._hello_seq, "arq": 0},
                    P.pack_hello(1, 0)))
                if self.verbose:
                    print(f"[PEERS] {P.TYPE_NAMES[a[2]]} -> "
                          f"{'all' if a[1] == P.BROADCAST else format(a[1], '02d')}")
            elif k == "event" and self.verbose:
                print(f"[PEERS] event {a[1:]}")
