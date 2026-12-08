"""
Link Adapter - adaptive FEC controller   (GNU Radio Embedded Python Block)

Ports
-----
  in  msg 'frames'  <- Deframer 'frames'      every valid frame (meta typ/src/qual, DATA)
  in  msg 'sched'   <- TX Scheduler 'status'  {"event": "sent", peer, typ, seq, ...} (Text MAC and
                                              File MAC ask for these reports)
  out msg 'fec'     -> TX Scheduler 'fec'     {"peer": id, "on": bool}   (peer 0 = default)
  out msg 'status'  -> (Stage 7 dashboard)    {"peer", "fec", "damage", "samples", "mode"}

Decides per peer whether the TX Scheduler should protect frames with rate-1/2 FEC
(all logic in adaptive.py):
  * every valid frame from a peer is one quality sample: an ACK frame carries the peer's
    view of OUR frames (QUAL), any other frame carries OUR view of THEIR frames (the
    Deframer's `qual` = % of damaged frames among the last 20; a frame the FEC decoder had
    to correct counts as damaged)
  * mean of the last `window` samples >= on_pct  -> FEC ON  (needs >= 2 samples)
    mean <= off_pct, >= 4 samples and FEC on for >= min_dwell s -> FEC off
  * ACK timeouts alone are NOT used (collisions cause them too, FEC cannot fix collisions).
    One exception, for a link so bad that no sample ever arrives: the same frame sent 3 times
    while nothing at all was heard from the peer for 5 s switches FEC on as a probe; clean
    samples switch it off again.
The receiver needs no coordination: every frame carries MODE.FEC.

mode: "auto"  adaptive (default)
      "on"    FEC always on for every peer (useful to test the FEC path)
      "off"   FEC never used
The current decision is re-sent every few seconds, so the scheduler is right even if it
started later than this block.

Parameters: mode, window, on_pct, off_pct, min_dwell, verbose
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
    global PROJECT_DIR, adaptive, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import adaptive
        from pdu_util import parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


class blk(gr.basic_block):

    def __init__(self, mode="auto", window=8, on_pct=30.0, off_pct=10.0, min_dwell=10.0,
                 verbose=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Link Adapter (adaptive FEC)', in_sig=None, out_sig=None)
            for _p in ('frames', 'sched'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('fec', 'status'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Link Adapter (adaptive FEC)')
            return
        gr.basic_block.__init__(self, name="Link Adapter (adaptive FEC)", in_sig=None, out_sig=None)
        self.mode = str(mode).lower()
        if self.mode not in ("auto", "on", "off"):
            raise ValueError("mode must be 'auto', 'on' or 'off'")
        self.verbose = bool(verbose)
        self.ctl = adaptive.FecController(adaptive.AdaptCfg(
            window=int(window), on_pct=float(on_pct), off_pct=float(off_pct),
            min_dwell=float(min_dwell)))
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread = None
        self.message_port_register_in(pmt.intern("frames"))
        self.set_msg_handler(pmt.intern("frames"), self._on_frames)
        self.message_port_register_in(pmt.intern("sched"))
        self.set_msg_handler(pmt.intern("sched"), self._on_sched)
        self.message_port_register_out(pmt.intern("fec"))
        self.message_port_register_out(pmt.intern("status"))

    def start(self):
        self._stop_evt.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print(f"[LINK] adaptive FEC started, mode '{self.mode}' "
              f"(on >= {self.ctl.cfg.on_pct:.0f}%, off <= {self.ctl.cfg.off_pct:.0f}%, "
              f"window {self.ctl.cfg.window})")
        return True

    def stop(self):
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        return True

    # ------------------------------------------------------------ frames
    def _on_frames(self, msg):
        if self.mode != "auto":
            return
        try:
            meta, data = parse_pdu(msg)
            typ, src, qual = int(meta["typ"]), int(meta["src"]), int(meta.get("qual", 0))
        except (KeyError, ValueError) as exc:
            print(f"[LINK] bad frame PDU: {exc}")
            return
        with self._lock:
            changes = self.ctl.feed_frame(src, typ, data, qual, time.monotonic())
        for peer, on in changes:
            self._publish(peer, on)
            with self._lock:
                rep = self.ctl.report(peer)
            if self.verbose:
                dmg = rep["damage"]
                print(f"[LINK] peer {peer:02d}: FEC {'ON' if on else 'off'} "
                      f"(recent damage {'%.0f%%' % dmg if dmg is not None else 'n/a'})")
            self._status(peer)

    def _on_sched(self, msg):
        if self.mode != "auto":
            return
        d = pmt.to_python(msg)
        if not isinstance(d, dict) or d.get("event") != "sent":
            return
        try:
            peer, key = int(d["peer"]), (int(d["typ"]), int(d["seq"]))
        except (KeyError, ValueError):
            return
        if peer == 255 or peer == 0:
            return
        with self._lock:
            changes = self.ctl.on_sent(peer, key, time.monotonic())
        for pr, on in changes:
            self._publish(pr, on)
            if self.verbose:
                print(f"[LINK] peer {pr:02d}: FEC ON (frame sent {self.ctl.cfg.timeout_tries} "
                      f"times, nothing heard back - probing)")
            self._status(pr)

    def _publish(self, peer, on):
        self.message_port_pub(pmt.intern("fec"), pmt.to_pmt({"peer": int(peer), "on": bool(on)}))

    def _status(self, peer):
        with self._lock:
            rep = self.ctl.report(peer)
        rep["mode"] = self.mode
        if rep["damage"] is None:
            rep["damage"] = -1.0
        self.message_port_pub(pmt.intern("status"), pmt.to_pmt(rep))

    # ------------------------------------------------------------ periodic refresh
    def _loop(self):
        n = 0
        while not self._stop_evt.is_set():
            try:
                if self.mode in ("on", "off"):
                    self._publish(0, self.mode == "on")
                    time.sleep(1.0)
                else:
                    if n % 5 == 0:                                     # every ~5 s
                        with self._lock:
                            peers = list(self.ctl.peers)
                        for peer in peers:
                            self._publish(peer, self.ctl.state(peer))
                            self._status(peer)
                    n += 1
                    time.sleep(1.0)
            except Exception as exc:
                print(f"[LINK] ERROR in worker: {exc!r}")
                time.sleep(1.0)
