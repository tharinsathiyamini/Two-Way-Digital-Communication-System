"""
Deframer - RX pipeline   (GNU Radio Embedded Python Block)

Ports
-----
  in  msg 'pdus'   <- Tagged Stream to PDU 'pdus'   (frame = 7E ... 7E, from the chain)
  out msg 'stats'  -> Dashboard 'rx'            JSON PDU, at most once a second while frames arrive:
                                                 {"counts": {status: n}, "qual": %}
  out msg 'frames' -> RX handlers (Stage 3+)
        PDU: meta {"typ","src","dst","seq","boot","ctr","mode","qual"}, data = DATA
        (decrypted application bytes). Only frames for this node (or broadcast)
        that passed every check are published.

Pipeline (one log line per dropped/accepted frame when verbose)
  flags + destuff -> MODE vote -> [FEC decode, Stage 6] -> CRC-32 -> drop own
  frames -> address filter -> TYPE/ENC consistency -> AES-GCM decrypt

Drop statuses: drop_flags, drop_mode, drop_fec, drop_fec_decode, drop_crc,
drop_self, drop_addr, drop_hdr, drop_auth.
'qual' = percent of damaged frames (flags/MODE/FEC/CRC failures) among the last
`window` frames heard; used for adaptive FEC. A summary of all counters is
printed every `stats_interval` seconds.

FEC (Stage 6): frames with MODE.FEC set are decoded with fec.decode_ex (rate-1/2 K=7
Viterbi) before the CRC check; a frame in which bits had to be corrected still counts as
"damaged" in `qual`, so qual is the raw channel damage with FEC on and off.

Parameters: own_id, key_file (same file as the Frame Builder), verbose,
            stats_interval (s, 0 = off), window (frames), fec (False = drop FEC frames).
"""

import os
import sys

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
    global PROJECT_DIR, crypto, fec_mod, P, link, make_json, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import crypto
        import fec as fec_mod
        import frame as P
        import link
        from pdu_util import make_json, make_pdu, parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


def _find(path):
    path = os.path.expanduser(path)
    if os.path.isabs(path) or os.path.exists(path):
        return path
    return os.path.join(PROJECT_DIR, path)


class blk(gr.basic_block):

    def __init__(self, own_id=1, key_file="node.key", verbose=True,
                 stats_interval=10.0, window=20, fec=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Deframer (RX pipeline)', in_sig=None, out_sig=None)
            for _p in ('pdus',):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('frames', 'stats'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Deframer (RX pipeline)')
            return
        gr.basic_block.__init__(self, name="Deframer (RX pipeline)", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.key_file = str(key_file)
        self.verbose = bool(verbose)
        self.stats_interval = float(stats_interval)
        self.window = int(window)
        self.fec = bool(fec)
        self.pipe = None
        self._last_stats = time.time()
        self._last_pub = 0.0
        self.message_port_register_in(pmt.intern("pdus"))
        self.set_msg_handler(pmt.intern("pdus"), self._on_pdu)
        self.message_port_register_out(pmt.intern("frames"))
        self.message_port_register_out(pmt.intern("stats"))

    def start(self):
        key = crypto.load_key(_find(self.key_file))
        self.pipe = link.RxPipeline(self.own_id, crypto.FrameCipher(key, self.own_id),
                                    fec_decode=fec_mod.decode_ex if self.fec else None,
                                    window=self.window)
        print(f"[DEFRAME] node {self.own_id:02d} started")
        return True

    def _on_pdu(self, msg):
        if self.pipe is None:
            return
        try:
            _, air = parse_pdu(msg)
        except ValueError as exc:
            print(f"[DEFRAME] bad PDU: {exc}")
            return
        r = self.pipe.process(air)
        if r.status == "ok":
            h = r.header
            if self.verbose:
                fixed = f" fec-corrected={r.fec_errors}bit" if r.fec_errors else ""
                print(f"[DEFRAME] ok {P.TYPE_NAMES[h.typ]} {h.src:02d}->{h.dst:02x} "
                      f"seq={h.seq} len={len(r.data)}B qual={r.qual}%{fixed}")
            self.message_port_pub(pmt.intern("frames"), make_pdu(
                {"typ": h.typ, "src": h.src, "dst": h.dst, "seq": h.seq,
                 "boot": h.boot, "ctr": h.ctr, "mode": r.mode, "qual": r.qual}, r.data))
        elif self.verbose:
            print(f"[DEFRAME] {r.status} ({r.detail}) air={len(air)}B qual={r.qual}%")
        now = time.time()
        if now - self._last_pub >= 1.0:
            self._last_pub = now
            self.message_port_pub(pmt.intern("stats"), make_json(
                {"counts": dict(self.pipe.counts), "qual": self.pipe.quality()}))
        if self.stats_interval > 0 and now - self._last_stats >= self.stats_interval:
            self._last_stats = now
            print("[DEFRAME] stats " + " ".join(f"{k}={v}" for k, v in sorted(self.pipe.counts.items())))
