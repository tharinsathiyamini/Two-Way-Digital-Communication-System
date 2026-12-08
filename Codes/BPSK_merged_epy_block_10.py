"""
File MAC - file send/receive with Selective Repeat   (GNU Radio Embedded Python Block)

Ports
-----
  in  msg 'frames'  <- Deframer 'frames'      (FILE_START, FILE_CHUNK and file ACK frames)
  in  msg 'status'  <- TX Scheduler 'status'  ({"event": "sent", ...} for our frames)
  in  msg 'send'    <- Peer Manager 'file'    dict {"dst": id, "path": "/file"}  (send a file)
                                                 or {"cmd": "reset", "peer": id}   (peer restarted:
                                                 abort the transfer to it, forget queued files)
  out msg 'req'     -> Frame Builder 'req'    (FILE_START / FILE_CHUNK / ACK; report=1, arq=0)
  out msg 'result'  -> Peer Manager 'result'  {"kind": "file", "event": "delivered"|"failed"|
                                               "rejected", "peer", "name", "reason", "silent"}
                                               silent=True: the peer stopped answering
  out msg 'log'     -> Peer Manager 'log'     text line (used when console=False)
  out msg 'rx_file' -> Dashboard 'rx_file'    JSON PDU per received file: {"src","name","size","secs","path"}
  out msg 'info'    -> Dashboard 'info'       JSON PDU once a second: {"transfers": [{"dir": "send"|"recv",
                                                 "peer", "name", "done", "total", "chunk"}]}

Sending: type  `<receiver id> <path>`  in the console (images, audio clips, any file).
  Protocol, windowing, chunk-size adaptation and splitting: see filearq.py. Files are
  low priority: the TX Scheduler gives them the large contention window, so text slips in.
With the Peer Manager (Stage 5) run this block with console=False; the manager hands over
ONE file per peer at a time and learns the outcome from 'result'.
Restarted peers: FileRx discards a half-received file of a sender whose BOOT changed
(decided inside this block from the frame's BOOT); the manager's "reset" aborts our own
transfer towards that peer.
Receiving: files are reassembled by byte offset and saved as
  <out_dir>/from<sender id>_<original name>   (a time stamp is added if the name exists).

Parameters
  own_id         this node
  max_frame      must equal the Frame Builder (sets the largest chunk)
  out_dir        folder for received files
  window         selective-repeat window (SEQs), 1..8
  min_chunk      smallest chunk in bytes (23 = a minimum-size frame)
  retx_timeout   s, chunk timer after it was on the air: must exceed ack_delay + round trip
  ack_every      receiver ACKs every N frames ...
  ack_delay      ... or this many seconds after the first unacknowledged one
  max_image_px   >0: shrink JPEG/PNG so the longer side is at most this (needs Pillow)
  max_file_bytes largest file accepted/sent
  console, verbose
"""

import os
import sys

import io
import secrets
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
    global PROJECT_DIR, console_util, FA, P, make_json, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import console_util
        import filearq as FA
        import frame as P
        from pdu_util import make_json, make_pdu, parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


def _maybe_shrink(data, name, max_px, log):
    """Downscale a JPEG/PNG so its longer side is <= max_px. Returns the new bytes."""
    if max_px <= 0:
        return data
    ext = FA.detect_ext(data)
    if ext not in (".jpg", ".png"):
        return data
    try:
        from PIL import Image
    except ImportError:
        log("max_image_px set but Pillow is not installed - sending the original")
        return data
    try:
        img = Image.open(io.BytesIO(data))
        if max(img.size) <= max_px:
            return data
        img.thumbnail((max_px, max_px))
        buf = io.BytesIO()
        if ext == ".jpg":
            img.convert("RGB").save(buf, "JPEG", quality=85)
        else:
            img.save(buf, "PNG", optimize=True)
        log(f"image shrunk: {len(data)} -> {len(buf.getvalue())} bytes")
        return buf.getvalue()
    except Exception as exc:
        log(f"could not shrink image ({exc}) - sending the original")
        return data


class blk(gr.basic_block):

    def __init__(self, own_id=1, max_frame=256, out_dir="~/received_files", window=8,
                 min_chunk=23, retx_timeout=1.6, ack_every=4, ack_delay=1.0,
                 max_image_px=0, max_file_bytes=5000000, console=True, verbose=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='File MAC (selective repeat)', in_sig=None, out_sig=None)
            for _p in ('frames', 'status', 'send'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('req', 'result', 'log', 'rx_file', 'info'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'File MAC (selective repeat)')
            return
        gr.basic_block.__init__(self, name="File MAC (selective repeat)", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.verbose = bool(verbose)
        self.max_image_px = int(max_image_px)
        self.use_console = bool(console)
        self.cfg = FA.FileCfg(window=max(1, min(8, int(window))), min_chunk=int(min_chunk),
                              max_chunk=P.max_chunk_bytes(int(max_frame)),
                              retx_timeout=float(retx_timeout), ack_every=int(ack_every),
                              ack_delay=float(ack_delay), max_file_bytes=int(max_file_bytes),
                              out_dir=str(out_dir))
        self.rx = FA.FileRx(self.cfg)
        self.senders = {}                    # peer -> FileSender (one active file per peer)
        self.queued = {}                     # peer -> list of (path, name, data)
        self._shown = {}
        self._last_id = -1
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread = None
        self._console = None
        for p, h in (("frames", self._on_frames), ("status", self._on_status), ("send", self._on_send)):
            self.message_port_register_in(pmt.intern(p))
            self.set_msg_handler(pmt.intern(p), h)
        for p in ("req", "result", "log", "rx_file", "info"):
            self.message_port_register_out(pmt.intern(p))

    # ------------------------------------------------------------ lifecycle
    def start(self):
        self._stop_evt.clear()
        if self.use_console:
            self._console = console_util.Console(
                f"FILE console - node {self.own_id:02d}",
                "type:  <receiver id> <path of the file>      e.g.  02 ~/Pictures/photo.jpg\n"
                f"received files are saved in {self.cfg.out_dir}",
                self._console_line, "FILE MAC")
            self._console.start()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print(f"[FILE] node {self.own_id:02d} started (window {self.cfg.window}, "
              f"chunk {self.cfg.min_chunk}..{self.cfg.max_chunk} bytes)")
        return True

    def stop(self):
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        with self._lock:
            for peer, s in self.senders.items():
                print(f"[FILE] transfer of '{s.name}' to {peer:02d} interrupted "
                      f"({s.acked_bytes}/{s.size} bytes)")
        if self._console is not None:
            self._console.stop()
        return True

    def _show(self, text):
        if self._console is not None:
            self._console.show(text)
        else:
            print(f"[FILE] {text}")
            self.message_port_pub(pmt.intern("log"), pmt.intern(text))   # Peer Manager console

    def _result(self, event, peer, **kw):
        d = {"kind": "file", "event": event, "peer": int(peer)}
        d.update(kw)
        self.message_port_pub(pmt.intern("result"), pmt.to_pmt(d))

    # ------------------------------------------------------------ sending a file
    def _console_line(self, line):
        parts = line.split(None, 1)
        if len(parts) < 2 or not parts[0].isdigit():
            self._show("usage: <receiver id> <path>")
            return
        self.send_file(int(parts[0]), parts[1].strip().strip("'\""))

    def _on_send(self, msg):
        d = pmt.to_python(msg)
        if not isinstance(d, dict):
            return
        if d.get("cmd") == "reset" and "peer" in d:
            self._reset_peer(int(d["peer"]))
        elif "dst" in d and "path" in d:
            self.send_file(int(d["dst"]), str(d["path"]))

    def _reset_peer(self, peer):
        """The peer restarted: it lost the transfer state, so abort ours (no result is sent;
        the Peer Manager re-submits the file)."""
        with self._lock:
            s = self.senders.pop(peer, None)
            dropped = len(self.queued.pop(peer, []))
            self._shown.pop(peer, None)
        if s is not None or dropped:
            self._show(f"-> {peer:02d}: peer restarted - transfer aborted"
                       + (f" ('{s.name}' at {s.acked_bytes}/{s.size} bytes)" if s else ""))

    def send_file(self, peer, path):
        path = os.path.expanduser(path)

        def reject(reason):
            self._show(f"not sent: {reason}")
            self._result("rejected", peer, name=os.path.basename(path), reason=reason)

        if not 1 <= peer <= P.MAX_NODE_ID or peer == self.own_id:
            return reject(f"invalid receiver ID {peer}")
        try:
            with open(path, "rb") as f:
                data = f.read(self.cfg.max_file_bytes + 1)
        except OSError as exc:
            return reject(f"cannot read '{path}': {exc}")
        data = _maybe_shrink(data, path, self.max_image_px, self._show)
        if not data:
            return reject("file is empty")
        if len(data) > self.cfg.max_file_bytes:
            return reject(f"file is larger than {self.cfg.max_file_bytes} bytes")
        with self._lock:
            self.queued.setdefault(peer, []).append((os.path.basename(path), data))
        self._start_next(peer)

    def _start_next(self, peer):
        with self._lock:
            if peer in self.senders or not self.queued.get(peer):
                return
            name, data = self.queued[peer].pop(0)
            fid = secrets.randbelow(65536)
            while fid == self._last_id:
                fid = secrets.randbelow(65536)
            self._last_id = fid
            self.senders[peer] = FA.FileSender(peer, fid, name, data, self.cfg)
            self._shown[peer] = 0
        self._show(f"-> {peer:02d}: sending '{name}' ({len(data)} bytes)")

    # ------------------------------------------------------------ frames from the Deframer
    def _on_frames(self, msg):
        try:
            meta, data = parse_pdu(msg)
            typ, src, seq = int(meta["typ"]), int(meta["src"]), int(meta["seq"])
            qual = int(meta.get("qual", 0))
            boot = int(meta["boot"]) if "boot" in meta else None
        except (KeyError, ValueError) as exc:
            print(f"[FILE] bad frame PDU: {exc}")
            return
        now = time.monotonic()
        try:
            if typ == P.TYPE_FILE_START:
                fid, size, name = P.unpack_file_start(data)
                with self._lock:
                    acts = self.rx.on_start(src, fid, size, name, qual, now, boot)
                self._do_rx(acts)
            elif typ == P.TYPE_FILE_CHUNK:
                fid, off, chunk = P.unpack_chunk(data)
                with self._lock:
                    acts = self.rx.on_chunk(src, seq, fid, off, chunk, qual, now, boot)
                self._do_rx(acts)
            elif typ == P.TYPE_ACK:
                kind, fid, base, bitmap, peer_qual = P.unpack_ack(data)
                if kind == P.ACK_FILE:
                    with self._lock:
                        s = self.senders.get(src)
                        acts = s.on_ack(fid, base, bitmap, peer_qual, now) if s else []
                    self._do_tx(src, acts)
                    self._progress(src)
        except P.FrameError as exc:
            print(f"[FILE] malformed frame from {src:02d}: {exc}")

    def _on_status(self, msg):
        d = pmt.to_python(msg)
        if not isinstance(d, dict) or d.get("event") != "sent":
            return
        typ = int(d.get("typ", 0))
        if typ not in (P.TYPE_FILE_START, P.TYPE_FILE_CHUNK):
            return
        with self._lock:
            s = self.senders.get(int(d["peer"]))
            if s is not None:
                s.on_sent(typ, int(d["seq"]), float(d["tx_end"]))

    # ------------------------------------------------------------ actions
    def _req(self, typ, dst, seq, data, report):
        self.message_port_pub(pmt.intern("req"), make_pdu(
            {"typ": typ, "dst": dst, "seq": seq, "arq": 0, "report": report}, data))

    def _do_rx(self, acts):
        for a in acts:
            if a[0] == "ack":
                _, src, fid, base, bitmap, qual = a
                self._req(P.TYPE_ACK, src, 0, P.pack_ack(P.ACK_FILE, fid, base, bitmap, qual), 0)
                if self.verbose:
                    print(f"[FILE] ACK to {src:02d}: base={base} bitmap={bitmap:04x} qual={qual}%")
            elif a[0] == "saved":
                _, src, name, path, size, secs = a
                self._show(f"from {src:02d}: FILE COMPLETE '{name}' ({size} bytes, "
                           f"{secs:.1f} s) -> {path}")
                self.message_port_pub(pmt.intern("rx_file"), make_json(
                    {"src": src, "name": name, "size": size, "secs": round(secs, 2), "path": path}))
            elif a[0] == "log":
                self._show(a[1])

    def _do_tx(self, peer, acts):
        for a in acts:
            if a[0] == "start":
                _, fid, size, name = a
                with self._lock:
                    alive = peer in self.senders              # aborted by a reset meanwhile?
                if alive:
                    self._req(P.TYPE_FILE_START, peer, 0, P.pack_file_start(fid, size, name), 1)
            elif a[0] == "chunk":
                _, seq, off, data = a
                with self._lock:
                    s = self.senders.get(peer)
                    fid = s.file_id if s else None
                if fid is not None:
                    self._req(P.TYPE_FILE_CHUNK, peer, seq, P.pack_chunk(fid, off, data), 1)
            elif a[0] == "log":
                self._show(f"-> {peer:02d}: {a[1]}")
            elif a[0] in ("done", "failed"):
                with self._lock:
                    s = self.senders.pop(peer, None)
                if s is not None:
                    if a[0] == "done":
                        rate = s.size / a[1] if a[1] > 0 else 0
                        self._show(f"-> {peer:02d}: '{s.name}' DELIVERED ({s.size} bytes, "
                                   f"{a[1]:.1f} s, {rate:.0f} B/s, {s.retransmissions} "
                                   f"retransmissions, {s.splits} splits)")
                        self._result("delivered", peer, name=s.name, reason="", silent=False)
                    else:
                        self._show(f"-> {peer:02d}: '{s.name}' FAILED: {a[1]}")
                        self._result("failed", peer, name=s.name, reason=str(a[1]),
                                     silent="sequence" not in str(a[1]))
                self._start_next(peer)

    def _progress(self, peer):
        with self._lock:
            s = self.senders.get(peer)
            if s is None or s.size == 0:
                return
            pct = 100 * s.acked_bytes // s.size
            if pct < self._shown.get(peer, 0) + 10 or s.acked_bytes >= s.size:
                return
            self._shown[peer] = pct - pct % 10
            line = f"-> {peer:02d}: '{s.name}' {self._shown[peer]} % (chunk {s.sizer.cur} B)"
        self._show(line)

    # ------------------------------------------------------------ worker
    def _loop(self):
        last_info = 0.0
        while not self._stop_evt.is_set():
            now = time.monotonic()
            info = None
            with self._lock:
                rx_acts = self.rx.tick(now)
                tx = [(p, s.tick(now)) for p, s in list(self.senders.items())]
                if now - last_info >= 1.0:
                    last_info = now
                    info = [{"dir": "send", "peer": p, "name": s.name, "done": s.acked_bytes,
                             "total": s.size, "chunk": s.sizer.cur}
                            for p, s in self.senders.items()]
                    info += [{"dir": "recv", "peer": p, "name": t.name, "done": t.cov.total(),
                              "total": t.size, "chunk": 0}
                             for p, t in self.rx.t.items() if not t.saved]
            if info is not None:
                self.message_port_pub(pmt.intern("info"), make_json({"transfers": info}))
            try:
                self._do_rx(rx_acts)
                for peer, acts in tx:
                    self._do_tx(peer, acts)
            except Exception as exc:
                print(f"[FILE] ERROR in worker: {exc!r}")
            time.sleep(0.05)
