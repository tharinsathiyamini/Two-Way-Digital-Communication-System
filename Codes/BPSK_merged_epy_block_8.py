"""
TX Scheduler   (GNU Radio Embedded Python Block)  -  the ONLY gate to the radio

Ports
-----
  in  msg 'sealed'    <- Frame Builder 'sealed'   (PDU: meta mode/typ/dst/seq/arq, INNER)
  in  msg 'cs'        <- Channel Sensor 'cs'      ({"busy": bool, "db": float})
  in  msg 'ctrl'      <- Text MAC 'ctrl'          ({"type": "acked", "peer", "seq", "qual"})
  in  msg 'fec'       <- Link Adapter 'fec'       ({"peer": id, "on": bool}); peer 0 = default for
                                                  every peer without its own setting (Stage 6)
  out msg 'pdus'      -> PDU to Tagged Stream     (on-air bytes: 7E ... 7E)
  out msg 'tx_active' -> Channel Sensor 'tx_active' ({"duration": seconds})
  out msg 'status'    -> Text MAC / File MAC 'status'  ({"event": "delivered"|"failed"|"sent", ...})
  out msg 'stats'     -> Dashboard 'sched'        JSON PDU once a second: queue depths per class, tx /
                                                 retx / delivered / failed / deferred counters, srtt, rto

Behaviour (all logic is in txsched.py)
  * priority classes: ACK (fast path, no carrier sensing, SIFS delay) > high (text,
    hello) > low (file chunks)
  * non-persistent CSMA/CA: random back-off, ONE channel sense at the end of it,
    busy -> new (larger) back-off
  * stop-and-wait retransmission for frames submitted with arq=1 (stored bytes are
    re-sent unchanged), RTO from measured round-trip time
  * to-air step (FEC + byte stuffing + flags) is done here at every transmit: if FEC is on for
    the frame's peer, the STORED sealed INNER is encoded with fec.encode and MODE.FEC is set,
    so a retransmission picks up the CURRENT FEC state without being re-encrypted
  * tells the Channel Sensor how long our own transmission lasts

Parameters (GRC variables are fine: samp_rate, sps, tx_buffer ...)
  slot_time, sifs               seconds (slot >= 10 ms because of Pluto latency)
  cw_high_min/max, cw_low_min/max   back-off window in slots
  low_gap                       s of guaranteed idle air after every LOW (file) burst before
                                the next LOW frame may start contending (Stage 5); HIGH frames
                                (text, hello) are never held back by it
  ack_timeout                   initial RTO (s); min_rto / max_rto clamp the estimate
  max_retries                   retransmissions before "failed"
  max_defer                     s of deferring before sending anyway
  samp_rate, sps, buffer_size   must match the radio chain; buffer_size must equal
                                the PlutoSDR Sink buffer AND the Burst Padder buffer
  preamble_bytes, postamble_bytes   sizes used by the Stream-to-Tagged-Stream blocks
  fec_enable                    False = never use FEC even if the Link Adapter asks for it
  tx_margin                     extra seconds of hardware latency after the burst
  verbose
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
    global PROJECT_DIR, adaptive, fec_mod, P, S, make_json, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import adaptive
        import fec as fec_mod
        import frame as P
        import txsched as S
        from pdu_util import make_json, make_pdu, parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


class blk(gr.basic_block):

    def __init__(self, slot_time=0.010, sifs=0.005,
                 cw_high_min=2, cw_high_max=8, cw_low_min=16, cw_low_max=64, low_gap=0.05,
                 ack_timeout=0.8, min_rto=0.3, max_rto=3.0, max_retries=8, max_defer=5.0,
                 samp_rate=1200000, sps=4, buffer_size=4096,
                 preamble_bytes=48, postamble_bytes=16, tx_margin=0.03, verbose=True,
                 fec_enable=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='TX Scheduler (CSMA/CA)', in_sig=None, out_sig=None)
            for _p in ('sealed', 'cs', 'ctrl', 'fec'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('pdus', 'tx_active', 'status', 'stats'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'TX Scheduler (CSMA/CA)')
            return
        gr.basic_block.__init__(self, name="TX Scheduler (CSMA/CA)", in_sig=None, out_sig=None)
        self.verbose = bool(verbose)
        self.cfg = S.SchedConfig(
            slot_time=float(slot_time), sifs=float(sifs),
            cw_high=(int(cw_high_min), int(cw_high_max)),
            cw_low=(int(cw_low_min), int(cw_low_max)), low_gap=float(low_gap),
            init_rto=float(ack_timeout), min_rto=float(min_rto), max_rto=float(max_rto),
            max_retries=int(max_retries), max_defer=float(max_defer),
            samp_rate=float(samp_rate), sps=int(sps), buffer_size=int(buffer_size),
            preamble_bytes=int(preamble_bytes), postamble_bytes=int(postamble_bytes),
            tx_margin=float(tx_margin))
        self.policy = adaptive.FecPolicy()
        self.sch = S.Scheduler(self.cfg,
                               fec_policy=self.policy if fec_enable else None,
                               fec_encode=fec_mod.encode if fec_enable else None)
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread = None

        for p, h in (("sealed", self._on_sealed), ("cs", self._on_cs), ("ctrl", self._on_ctrl),
                     ("fec", self._on_fec)):
            self.message_port_register_in(pmt.intern(p))
            self.set_msg_handler(pmt.intern(p), h)
        for p in ("pdus", "tx_active", "status", "stats"):
            self.message_port_register_out(pmt.intern(p))

    # ------------------------------------------------------------ lifecycle
    def start(self):
        self._stop.clear()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        print(f"[SCHED] started (slot {self.cfg.slot_time*1000:.0f} ms, "
              f"buffer {self.cfg.buffer_size} samples)")
        return True

    def stop(self):
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        return True

    # ------------------------------------------------------------ handlers
    def _on_sealed(self, msg):
        try:
            meta, inner = parse_pdu(msg)
            with self._lock:
                self.sch.submit(meta, inner, time.monotonic())
        except (KeyError, ValueError) as exc:
            print(f"[SCHED] bad sealed frame: {exc}")

    def _on_cs(self, msg):
        d = pmt.to_python(msg)
        if isinstance(d, dict):
            with self._lock:
                self.sch.set_channel(bool(d.get("busy", False)), time.monotonic())

    def _on_ctrl(self, msg):
        d = pmt.to_python(msg)
        if isinstance(d, dict) and d.get("type") == "acked":
            with self._lock:
                self.sch.on_ack(int(d["peer"]), int(d["seq"]), time.monotonic(), d.get("qual"))

    def _on_fec(self, msg):
        d = pmt.to_python(msg)
        if not isinstance(d, dict) or "peer" not in d or "on" not in d:
            return
        peer, on = int(d["peer"]), bool(d["on"])
        with self._lock:
            before = self.policy.default if peer == 0 else self.policy(peer)
            if peer == 0:
                self.policy.set_default(on)
            else:
                self.policy.set(peer, on)
        if on != before and self.verbose:
            print(f"[SCHED] FEC {'ON' if on else 'off'} for "
                  f"{'all peers (default)' if peer == 0 else f'peer {peer:02d}'}")

    # ------------------------------------------------------------ worker
    def _loop(self):
        last_stats = 0.0
        while not self._stop.is_set():
            now = time.monotonic()
            with self._lock:
                events = self.sch.tick(now)
                snap = self.sch.snapshot() if now - last_stats >= 1.0 else None
            if snap is not None:
                last_stats = now
                self.message_port_pub(pmt.intern("stats"), make_json(snap))
            for ev in events:
                try:
                    self._emit(ev)
                except Exception as exc:                  # never kill the scheduler thread
                    print(f"[SCHED] ERROR emitting {ev.kind}: {exc!r}")
            time.sleep(0.002)

    def _emit(self, ev):
        d = ev.data
        if ev.kind == "tx":
            # tell the sensor first, then hand the frame to the radio chain
            self.message_port_pub(pmt.intern("tx_active"), pmt.to_pmt({"duration": d["duration"]}))
            self.message_port_pub(pmt.intern("pdus"), make_pdu({}, d["air"]))
            if self.verbose:
                print(f"[SCHED] TX {P.TYPE_NAMES[d['typ']]} ->{d['peer']:02x} seq={d['seq']} "
                      f"try={d['try']} cls={d['cls']} fec={int(d['fec'])} "
                      f"air={len(d['air'])}B busy-for={d['duration']*1000:.1f}ms")
        elif ev.kind == "status":
            self.message_port_pub(pmt.intern("status"), pmt.to_pmt(dict(d)))
            if self.verbose and d["event"] in ("delivered", "failed"):
                print(f"[SCHED] {d['event'].upper()} peer {d['peer']:02d} seq {d['seq']} "
                      f"tries={d['tries']}" + (f" rtt={d['rtt']*1000:.0f}ms" if d['rtt'] >= 0 else ""))
        elif ev.kind == "log" and self.verbose:
            print(f"[SCHED] {d}")
