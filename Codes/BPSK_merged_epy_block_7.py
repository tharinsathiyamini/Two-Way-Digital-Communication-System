"""
Text MAC - text send/receive + ACK handling   (GNU Radio Embedded Python Block)
(merges the "Text RX / stop-and-wait" and "ACK handler" blocks: they share the same
per-peer state and are tiny)

Ports
-----
  in  msg 'frames'  <- Deframer 'frames'      (PDU: meta typ/src/dst/seq/boot/ctr/mode/qual, DATA)
  in  msg 'status'  <- TX Scheduler 'status'  ({"event": "delivered"|"failed", "peer", "seq", ...})
  in  msg 'tx'      <- optional, for tests / other blocks: PDU meta {"dst": id}, data = UTF-8 text
  out msg 'req'     -> Frame Builder 'req'    (typ/dst/seq/arq + data)
  out msg 'ctrl'    -> TX Scheduler 'ctrl'    ({"type": "acked", "peer", "seq", "qual"})
  out msg 'rx_text' -> (Stage 7 dashboard)    PDU meta {"src", "seq"}, data = text
  out msg 'result'  -> Peer Manager 'result'  {"kind": "text", "event": "delivered"|"failed"|
                                               "rejected", "peer", "seq", "tries", "rtt", "reason"}
  out msg 'log'     -> Peer Manager 'log'     text line (used instead of the own console
                                               when console=False)

What it does
  * send: per-peer queue, ONE message in flight per peer (stop-and-wait), sequence
    numbers 1,2,3... per peer. Frames are sent with arq=1, so the scheduler retransmits
    until the ACK arrives or max_retries is reached.
  * texts of ANY length: a text longer than one frame is split into numbered fragments
    (header MSG_ID | INDEX | COUNT, see arq.py), each sent as its own TEXT frame with its own
    SEQ, ACK and retransmissions, one after the other. ONE result per message. The receiver
    reassembles them and shows the text once, complete. Short texts are sent as before.
  * receive TEXT: show it unless it is a duplicate (same SEQ, same sender BOOT); ALWAYS
    answer with an ACK frame (TYPE 4, KIND 0, SEQ = acknowledged seq, QUAL = how many of
    the last frames this node heard were damaged).
  * receive ACK: tell the scheduler to stop retransmitting.
  * other types (file, hello) are ignored here (added in later stages).

Console (console=True): a terminal window opens when the flowgraph starts.
    type:  <2-digit receiver id> <message>      e.g.   02 hello there
Received messages, delivery results and errors are printed in the same window.
With the Peer Manager (Stage 5) run this block with console=False: the Peer Manager sends
text through the 'tx' port, reads 'result' (one item per peer in flight, so every result
belongs to the item it just sent) and shows everything that this block says via 'log'.
A message that cannot be queued (too long, bad id) is answered with event "rejected".
Restarted peers: TextRx resets by itself when it sees a new BOOT. TextTx is NOT reset: a
text in flight is retransmitted unchanged by the scheduler and the restarted peer accepts it.

Parameters: own_id, max_frame (must equal the Frame Builder), console, verbose
"""

import os
import sys

import queue
import secrets
import shutil
import subprocess
import tempfile
import threading
import time
from multiprocessing.connection import Listener

import pmt
from gnuradio import gr


def _load_project(project_dir):
    """Put the project folder on sys.path and import the project modules.

    Called from __init__, not at the top of the file: GRC reads this code before any
    parameter exists, so a top-level import of a project module fails with
    "Can't interpret source code: No module named ..." when the folder isn't on the path.
    An empty project_dir falls back to $SDR_PROJECT, then ~/sdr_project.
    """
    global PROJECT_DIR, arq, P, make_pdu, parse_pdu
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import arq
        import frame as P
        from pdu_util import make_pdu, parse_pdu
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


_HELPER = r'''
import os, sys, threading
from multiprocessing.connection import Client
addr, key = sys.argv[1], bytes.fromhex(sys.argv[2])
try:
    conn = Client(addr, family="AF_UNIX", authkey=key)
except Exception as exc:
    print("Could not connect to flowgraph:", exc); input("Press Enter to close"); sys.exit(1)
info = conn.recv()
print("==== TEXT console - node %02d ====" % info["own"])
print("type:  <2-digit receiver id> <message>    e.g.  02 hello there")
print("any length: texts longer than %d bytes are sent in numbered parts\n" % info["max_text"])
def printer():
    while True:
        try:
            line = conn.recv()
        except (EOFError, OSError):
            print("\n[flowgraph stopped]"); os._exit(0)
        print("\r" + line + "\n> ", end="", flush=True)
threading.Thread(target=printer, daemon=True).start()
while True:
    try:
        s = input("> ").strip()
    except (EOFError, KeyboardInterrupt):
        break
    if not s:
        continue
    parts = s.split(None, 1)
    if len(parts) < 2 or not parts[0].isdigit():
        print("usage: <receiver id> <message>"); continue
    try:
        conn.send({"dst": int(parts[0]), "msg": parts[1]})
    except (EOFError, OSError):
        print("[flowgraph stopped]"); break
'''

_TERMINALS = [
    lambda cmd: ["gnome-terminal", "--"] + cmd,
    lambda cmd: ["konsole", "-e"] + cmd,
    lambda cmd: ["xfce4-terminal", "--command", " ".join(cmd)],
    lambda cmd: ["lxterminal", "-e"] + cmd,
    lambda cmd: ["mate-terminal", "-e", " ".join(cmd)],
    lambda cmd: ["xterm", "-e"] + cmd,
    lambda cmd: ["x-terminal-emulator", "-e"] + cmd,
]


def spawn_terminal(cmd, tag):
    for build in _TERMINALS:
        full = build(cmd)
        if shutil.which(full[0]) is None:
            continue
        try:
            proc = subprocess.Popen(full)
            print(f"[{tag}] opened terminal using '{full[0]}'")
            return proc
        except Exception:
            continue
    print(f"[{tag}] WARNING: no terminal emulator found. Run manually:\n    " + " ".join(cmd))
    return None


class blk(gr.basic_block):

    def __init__(self, own_id=1, max_frame=256, console=True, verbose=True, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Text MAC (stop-and-wait)', in_sig=None, out_sig=None)
            for _p in ('frames', 'status', 'tx'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('req', 'ctrl', 'rx_text', 'result', 'log'):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Text MAC (stop-and-wait)')
            return
        gr.basic_block.__init__(self, name="Text MAC (stop-and-wait)", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.max_text = P.max_text_bytes(int(max_frame))
        self.console = bool(console)
        self.verbose = bool(verbose)
        self.tx = arq.TextTx(self.own_id, self.max_text)
        self.rx = arq.TextRx()
        self.reasm = arq.Reassembler()
        self._lock = threading.Lock()
        self._out = queue.Queue()
        self._stop_evt = threading.Event()
        self._listener = None
        self._term = None
        self._tmp = None

        for p, h in (("frames", self._on_frames), ("status", self._on_status), ("tx", self._on_tx)):
            self.message_port_register_in(pmt.intern(p))
            self.set_msg_handler(pmt.intern(p), h)
        for p in ("req", "ctrl", "rx_text", "result", "log"):
            self.message_port_register_out(pmt.intern(p))

    # ------------------------------------------------------------ lifecycle / console
    def start(self):
        self._stop_evt.clear()
        if self.console:
            self._tmp = tempfile.mkdtemp(prefix="text_mac_")
            sock = os.path.join(self._tmp, "c.sock")
            helper = os.path.join(self._tmp, "console.py")
            with open(helper, "w") as f:
                f.write(_HELPER)
            key = secrets.token_bytes(16)
            self._listener = Listener(sock, family="AF_UNIX", authkey=key)
            threading.Thread(target=self._serve, daemon=True).start()
            self._term = spawn_terminal([sys.executable, helper, sock, key.hex()], "TEXT MAC")
        print(f"[TEXT] node {self.own_id:02d} started ({self.max_text} bytes per frame, "
              f"longer texts are split into numbered parts)")
        return True

    def stop(self):
        self._stop_evt.set()
        try:
            if self._listener:
                self._listener.close()
        except Exception:
            pass
        if self._term is not None:
            try:
                self._term.terminate()
            except Exception:
                pass
        if self._tmp:
            shutil.rmtree(self._tmp, ignore_errors=True)
        return True

    def _serve(self):
        while not self._stop_evt.is_set():
            try:
                conn = self._listener.accept()
            except Exception:
                return
            dead = threading.Event()
            try:
                conn.send({"own": self.own_id, "max_text": self.max_text})
                threading.Thread(target=self._reader, args=(conn, dead), daemon=True).start()
                while not self._stop_evt.is_set() and not dead.is_set():
                    try:
                        line = self._out.get(timeout=0.2)
                    except queue.Empty:
                        continue
                    try:
                        conn.send(line)
                    except (EOFError, OSError):
                        self._out.put(line)
                        break
            except (EOFError, OSError):
                pass

    def _reader(self, conn, dead):
        while not self._stop_evt.is_set():
            try:
                req = conn.recv()
            except (EOFError, OSError):
                break
            try:
                self.send_text(int(req["dst"]), str(req["msg"]))
            except Exception as exc:
                self._show(f"ERROR: {exc}")
        dead.set()

    def _show(self, text):
        line = f"[{time.strftime('%H:%M:%S')}] {text}"
        print(f"[TEXT] {line}")
        if self.console:
            self._out.put(line)                       # own terminal window
        else:
            self.message_port_pub(pmt.intern("log"), pmt.intern(text))   # Peer Manager console

    def _result(self, event, peer, **kw):
        d = {"kind": "text", "event": event, "peer": int(peer)}
        d.update(kw)
        self.message_port_pub(pmt.intern("result"), pmt.to_pmt(d))

    # ------------------------------------------------------------ sending
    def send_text(self, peer, text):
        """Queue a message (called from the console thread or the 'tx' port)."""
        with self._lock:
            err = self.tx.enqueue(peer, text.encode("utf-8"))
        if err:
            self._show(f"not sent: {err}")
            self._result("rejected", peer, reason=err)
            return
        self._pump()

    def _on_tx(self, msg):
        try:
            meta, data = parse_pdu(msg)
            self.send_text(int(meta["dst"]), data.decode("utf-8", "replace"))
        except (KeyError, ValueError) as exc:
            print(f"[TEXT] bad tx request: {exc}")

    def _pump(self):
        with self._lock:
            ready = [(peer, seq, data, self.tx.fragments(peer)) for peer, seq, data
                     in self.tx.take_ready()]
        for peer, seq, data, frag in ready:
            self.message_port_pub(pmt.intern("req"), make_pdu(
                {"typ": P.TYPE_TEXT, "dst": peer, "seq": seq, "arq": 1, "report": 1}, data))
            if self.verbose:
                part = f" part {frag[0] + 1}/{frag[1]}" if frag and frag[1] > 1 else ""
                print(f"[TEXT] sending to {peer:02d} seq={seq}{part} ({len(data)} bytes)")

    def _on_status(self, msg):
        d = pmt.to_python(msg)
        if not isinstance(d, dict):
            return
        if d.get("event") not in ("delivered", "failed") or int(d.get("typ", 0)) != P.TYPE_TEXT:
            return                                   # file frames / "sent" reports are not ours
        peer, seq = int(d["peer"]), int(d["seq"])
        with self._lock:
            cur = self.tx.inflight.get(peer)
            ours = cur is not None and cur[0] == seq
            frag = self.tx.fragments(peer)
            matched = self.tx.on_status(peer, seq, d["event"])
        if ours and not matched:                     # a part of a long text arrived: next part
            self._pump()
            return
        if matched:
            if frag and frag[1] > 1 and d["event"] == "failed":
                self._show(f"-> {peer:02d}: long text FAILED at part {frag[0] + 1}/{frag[1]}")
            self._result(d["event"], peer, seq=seq, tries=int(d["tries"]),
                         rtt=float(d.get("rtt", -1.0)))
            if d["event"] == "delivered":
                rtt = f", {d['rtt']*1000:.0f} ms" if d.get("rtt", -1) >= 0 else ""
                self._show(f"-> {peer:02d}: delivered (try {d['tries']}{rtt})")
            else:
                self._show(f"-> {peer:02d}: FAILED after {d['tries']} tries - no ACK")
            self._pump()

    # ------------------------------------------------------------ receiving
    def _on_frames(self, msg):
        try:
            meta, data = parse_pdu(msg)
            typ, src = int(meta["typ"]), int(meta["src"])
            seq, boot, qual = int(meta["seq"]), int(meta["boot"]), int(meta.get("qual", 0))
        except (KeyError, ValueError) as exc:
            print(f"[TEXT] bad frame PDU: {exc}")
            return

        if typ == P.TYPE_TEXT:
            with self._lock:
                new = self.rx.on_text(src, boot, seq)
            full = data
            if new and arq.is_fragment(data):          # part of a long text
                with self._lock:
                    full = self.reasm.add(src, boot, data, time.monotonic())
                    got, count = self.reasm.progress(src, boot, data)
                if full is None and self.verbose:
                    print(f"[TEXT] from {src:02d}: part {got}/{count} of a long text")
            if new and full is not None:
                text = full.decode("utf-8", "replace")
                self._show(f"from {src:02d}: {text}")
                self.message_port_pub(pmt.intern("rx_text"),
                                      make_pdu({"src": src, "seq": seq}, full))
            elif self.verbose:
                print(f"[TEXT] duplicate from {src:02d} seq={seq} - not shown, re-ACKing")
            self.message_port_pub(pmt.intern("req"), make_pdu(
                {"typ": P.TYPE_ACK, "dst": src, "seq": seq, "arq": 0},
                P.pack_ack(P.ACK_TEXT, 0, 0, 0, qual)))
        elif typ == P.TYPE_ACK:
            try:
                kind, _, _, _, peer_qual = P.unpack_ack(data)
            except P.FrameError:
                return
            if kind == P.ACK_TEXT:
                self.message_port_pub(pmt.intern("ctrl"), pmt.to_pmt(
                    {"type": "acked", "peer": src, "seq": seq, "qual": peer_qual}))

