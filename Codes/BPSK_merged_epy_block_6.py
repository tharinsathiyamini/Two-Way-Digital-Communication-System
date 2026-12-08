"""
Frame Builder - SEAL step   (GNU Radio Embedded Python Block)

Ports
-----
  in  msg 'req'    <- any handler / Message Strobe (test)
        PDU: meta {"typ": int, "dst": int, "seq": int, "arq": 0|1, "report": 0|1 (both optional)},
        data = application bytes. arq=1 asks the TX Scheduler to retransmit the
        frame until an ACK arrives (stop-and-wait); report=1 makes it announce
        {"event": "sent"} on its 'status' port when the frame is really on the air.
        typ: 1 TEXT, 2 FILE_START, 3 FILE_CHUNK, 4 ACK, 5 HELLO, 6 HELLO_REPLY
  out msg 'sealed' -> TX Scheduler 'sealed' (Stage 3) / Air Wrapper 'sealed' (Stage 2 test)
        PDU: meta {"mode","typ","dst","seq","ctr","boot","arq","report"}, data = INNER
        (HEADER | BODY | CRC-32). INNER is final: it is stored by the scheduler
        and re-sent unchanged on retransmission (never sealed twice).

Parameters
----------
  own_id     : this node (1..99)
  key_file   : 16-byte pre-shared AES-128 key (32 hex chars). Relative paths are
               looked up in the current folder, then in PROJECT_DIR.
  min_frame  : minimum INNER length in bytes (padding is added up to this)
  max_frame  : maximum INNER length in bytes
  verbose    : one log line per frame

Encrypts TEXT / FILE_START / FILE_CHUNK with AES-128-GCM (header = AAD).
ACK / HELLO / HELLO_REPLY are CRC-protected but not encrypted.
The key is loaded when the flowgraph STARTS, not when GRC loads the block.
"""

import os
import sys

import pmt
from gnuradio import gr


def _load_project(project_dir):
    """Put the project folder on sys.path and import the project modules.

    Called from __init__, not at the top of the file: GRC reads this code before any
    parameter exists, so a top-level import of a project module fails with
    "Can't interpret source code: No module named ..." when the folder isn't on the path.
    An empty project_dir falls back to $SDR_PROJECT, then ~/sdr_project.
    """
    global PROJECT_DIR, crypto, P, link, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import crypto
        import frame as P
        import link
        from pdu_util import make_pdu, parse_pdu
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

    def __init__(self, own_id=1, key_file="node.key", min_frame=64, max_frame=256,
                 verbose=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Frame Builder (seal)', in_sig=None, out_sig=None)
            for _p in ('req',):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('sealed',):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Frame Builder (seal)')
            return
        gr.basic_block.__init__(self, name="Frame Builder (seal)", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.key_file = str(key_file)
        self.min_frame = int(min_frame)
        self.max_frame = int(max_frame)
        self.verbose = bool(verbose)
        self.builder = None
        self.message_port_register_in(pmt.intern("req"))
        self.set_msg_handler(pmt.intern("req"), self._on_req)
        self.message_port_register_out(pmt.intern("sealed"))

    def start(self):
        key = crypto.load_key(_find(self.key_file))
        cipher = crypto.FrameCipher(key, self.own_id)
        self.builder = link.TxBuilder(self.own_id, cipher, self.min_frame, self.max_frame)
        print(f"[BUILD] node {self.own_id:02d} started, boot id {self.builder.boot:08x}, "
              f"crypto backend {crypto.BACKEND}")
        return True

    def _on_req(self, msg):
        if self.builder is None:
            print("[BUILD] request before start - ignored")
            return
        try:
            meta, data = parse_pdu(msg)
            typ, dst, seq = int(meta["typ"]), int(meta["dst"]), int(meta.get("seq", 0))
            arq = int(meta.get("arq", 0))
            report = int(meta.get("report", 0))
            s = self.builder.build(typ, dst, seq, data)
        except (KeyError, ValueError, P.FrameError) as exc:
            print(f"[BUILD] ERROR: {exc}")
            return
        if self.verbose:
            print(f"[BUILD] {P.TYPE_NAMES[typ]} {self.own_id:02d}->{dst:02x} seq={s.seq} "
                  f"ctr={s.ctr} data={len(data)}B inner={len(s.inner)}B mode=0x{s.mode:02x}")
        self.message_port_pub(pmt.intern("sealed"), make_pdu(
            {"mode": s.mode, "typ": s.typ, "dst": s.dst, "seq": s.seq,
             "ctr": s.ctr, "boot": s.boot, "arq": arq, "report": report}, s.inner))
