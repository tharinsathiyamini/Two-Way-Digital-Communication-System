"""
Dashboard   (GNU Radio Embedded Python Block)  -  chat-style view of the whole node

Browser page (http://127.0.0.1:<web_port>/) that looks like a messaging app:
  left   peer list: name (or "Node 05"), online / offline / not heard yet, last message, unread
  right  one conversation per peer: received messages left, sent messages right with ticks
         (clock = waiting in the buffer, one tick = sent, two blue ticks = delivered,
         red cross = failed + reason + a Retry button), files as bubbles (progress bar while sending /
         receiving, a picture preview, Open and Save buttons), timestamps; a text box, and a
         paperclip that opens the file browser (or drop files on the chat) to send files.
         Picked files are copied to <project_dir>/dashboard_outbox/ and sent from there.
  bottom collapsible "Link stats" panel: peer table (FEC, damage, peer-reported damage),
         transfers, TX scheduler, receiver, channel, event log
The terminal view (terminal=True) shows the same data as text.
Every input is optional: connect what you have, the rest shows "no data".

Ports
  in  'rx_text' <- Text MAC 'rx_text'        PDU meta {"src","seq"}, data = text
  in  'rx_file' <- File MAC 'rx_file'        JSON PDU {"src","name","size","secs","path"}
  in  'sent'    <- Peer Manager 'text' AND Peer Manager 'file'   (taps: what is handed to the
                                             MACs - gives the sent bubbles their text and ticks)
  in  'info'    <- File MAC 'info'           JSON PDU {"transfers": [...]}
  in  'peers'   <- Peer Manager 'status'     JSON PDU {"peers": [...], "buffered", "inflight", "stats"}
  in  'link'    <- Link Adapter 'status'     dict {"peer","fec","damage","samples","mode"}
  in  'sched'   <- TX Scheduler 'stats'      JSON PDU (queue depths and counters)
  in  'rx'      <- Deframer 'stats'          JSON PDU {"counts": {...}, "qual": %}
  in  'cs'      <- Channel Sensor 'cs'       dict {"busy","db","masked"}
  in  'result'  <- Text MAC 'result' AND File MAC 'result'   (delivered / failed / rejected)
  in  'log'     <- Text MAC 'log' AND File MAC 'log'          text lines
  out 'cmd'     -> Peer Manager 'user'       dict {"line": "5 hello"} / {"line": "f 5 /path"}
                                             (what is typed in the browser; leave it
                                             unconnected and set allow_send=False to disable)

Parameters
  own_id       this node
  terminal     True = open a terminal window that redraws every `refresh` seconds
  web_port     browser dashboard at http://<web_host>:<web_port>/  (0 = off)
  web_host     127.0.0.1 = this computer only (default). The page has NO password: only change it
               on a network you trust.
  (names)      display names are set in the page (pencil buttons) and kept in names.json in the
               project folder - no parameter needed. Over the air only the node ID is used.
  allow_send   True = the page can send texts / files (through 'cmd' -> Peer Manager 'user')
  max_frame    same value as the Frame Builder / Peer Manager (no longer limits text length:
               the Text MAC splits long texts into numbered parts)
  refresh      seconds between terminal redraws
  max_events   length of the event log
  verbose
Received texts and file names come from other nodes: the page shows them as plain text only.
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
    global PROJECT_DIR, console_util, DB, parse_json, parse_pdu, _P
    PROJECT_DIR = os.path.abspath(os.path.expanduser(
        str(project_dir) or os.environ.get("SDR_PROJECT", "~/sdr_project")))
    for _p in (os.getcwd(), PROJECT_DIR):
        if _p not in sys.path:
            sys.path.insert(0, _p)
    try:
        import console_util
        import dashboard as DB
        from pdu_util import parse_json, parse_pdu
        try:
            import frame as _P
        except ImportError:                                  # frame.py not found: no length check
            _P = None
    except ImportError as e:
        if str(project_dir):
            raise ImportError("%s  (is project_dir = %r the folder with the project .py files?)"
                              % (e, PROJECT_DIR)) from e
        return False        # no folder given and none found: see the note in __init__
    return True


# Display names (node ID -> name), set from the page with the pencil buttons. Only the page shows
# them: the numeric node ID is still what is sent over the air. Copy the file to the other
# computers to get the same names there.
NAMES_FILE = None   # None = <project_dir>/names.json (set in __init__)


class blk(gr.basic_block):

    def __init__(self, own_id=1, terminal=True, web_port=8080, web_host="127.0.0.1",
                 allow_send=True, max_frame=256, refresh=1.0, max_events=200, verbose=False, project_dir=""):
        if not _load_project(project_dir):
            # GRC builds the block once with default parameters just to read its ports.
            # Without the project folder, give it the ports only (the block does nothing).
            gr.basic_block.__init__(self, name='Dashboard', in_sig=None, out_sig=None)
            for _p in ('rx_text', 'rx_file', 'sent', 'info', 'peers', 'sched', 'rx', 'link', 'cs', 'result', 'log'):
                self.message_port_register_in(pmt.intern(_p))
            for _p in ('cmd',):
                self.message_port_register_out(pmt.intern(_p))
            print("[%s] project modules not found: set project_dir" % 'Dashboard')
            return
        gr.basic_block.__init__(self, name="Dashboard", in_sig=None, out_sig=None)
        self.own_id = int(own_id)
        self.use_terminal = bool(terminal)
        self.web_port = int(web_port)
        self.web_host = str(web_host)
        self.allow_send = bool(allow_send)
        self.refresh = max(0.2, float(refresh))
        self.verbose = bool(verbose)
        # texts of any length: the Text MAC splits long ones into numbered parts, so the
        # page does not limit the length
        max_text = None
        self.state = DB.DashState(self.own_id, max_events=int(max_events), max_text=max_text,
                                  names_path=NAMES_FILE or os.path.join(PROJECT_DIR, "names.json"))
        self.state.can_send = self.allow_send
        self._lock = threading.Lock()
        self._stop_evt = threading.Event()
        self._thread = None
        self._screen = None
        self._web = None
        self.url = None

        self.message_port_register_out(pmt.intern("cmd"))
        # GNU Radio 3.10 finds a Python message handler by its __name__ on the block, so every
        # handler is stored as a uniquely named attribute (_h_<port>) before it is registered.
        for name, handler in (("rx_text", self._rx_text), ("rx_file", self._json("on_rx_file")),
                              ("sent", self._sent),
                              ("info", self._json("on_info")), ("peers", self._json("on_peers")),
                              ("sched", self._json("on_sched")), ("rx", self._json("on_rx")),
                              ("link", self._dict("on_link")), ("cs", self._dict("on_cs")),
                              ("result", self._dict("on_result")), ("log", self._log)):
            hname = f"_h_{name}"

            def bound(msg, _h=handler):
                _h(msg)
            bound.__name__ = bound.__qualname__ = hname
            setattr(self, hname, bound)
            self.message_port_register_in(pmt.intern(name))
            self.set_msg_handler(pmt.intern(name), getattr(self, hname))

    # ------------------------------------------------------------ handlers
    def _guard(self, what, fn):
        try:
            with self._lock:
                fn()
        except Exception as exc:                    # a bad message must never stop the flowgraph
            print(f"[DASH] ignored bad '{what}' message: {exc!r}")

    def _json(self, method):
        def handler(msg):
            self._guard(method, lambda: getattr(self.state, method)(parse_json(msg), time.monotonic()))
        return handler

    def _dict(self, method):
        def handler(msg):
            def go():
                d = pmt.to_python(msg)
                if isinstance(d, dict):
                    getattr(self.state, method)(d, time.monotonic())
            self._guard(method, go)
        return handler

    def _rx_text(self, msg):
        def go():
            meta, data = parse_pdu(msg)
            self.state.on_rx_text(int(meta.get("src", 0)), int(meta.get("seq", 0)),
                                  data.decode("utf-8", "replace"))
        self._guard("rx_text", go)

    def _sent(self, msg):
        """Tap on Peer Manager 'text' (PDU meta {"dst"}, data = text) and 'file'
        (dict {"dst","path"}; {"cmd": "reset", ...} is ignored)."""
        def go():
            if pmt.is_pair(msg):
                meta, data = parse_pdu(msg)
                self.state.on_sent("text", int(meta["dst"]), data.decode("utf-8", "replace"),
                                   time.monotonic())
                return
            d = pmt.to_python(msg)
            if isinstance(d, dict) and "path" in d and "dst" in d:
                self.state.on_sent("file", int(d["dst"]), str(d["path"]), time.monotonic())
        self._guard("sent", go)

    def _log(self, msg):
        def go():
            text = pmt.to_python(msg)
            if isinstance(text, str) and text:
                self.state.on_log(text)
        self._guard("log", go)

    # ------------------------------------------------------------ sending from the page
    def send_from_web(self, kind, peer, payload, retry_of=None):
        """Called by the web server thread. -> None or an error text for the page.
        retry_of: id of the failed bubble whose Retry button was pressed."""
        with self._lock:
            line, err = self.state.submit(kind, peer, payload, time.monotonic(), retry_of)
        if err:
            return err
        self.message_port_pub(pmt.intern("cmd"), pmt.to_pmt({"line": line}))
        if self.verbose:
            print(f"[DASH] from the browser: {line}")
        return None

    def file_for_web(self, mid):
        """Path of the file of chat bubble `mid` (for the page's Open button) or None."""
        with self._lock:
            return self.state.file_path(mid)

    def name_from_web(self, peer, name):
        with self._lock:
            return self.state.set_name(peer, name)

    # ------------------------------------------------------------ views
    def snapshot(self):
        with self._lock:
            return self.state.snapshot(time.monotonic())

    def start(self):
        self._stop_evt.clear()
        if self.web_port > 0:
            try:
                # long texts are allowed: let the browser POST up to ~4 MB to /send
                DB.WebDash.MAX_BODY = max(DB.WebDash.MAX_BODY, 4_000_000)
                self._web = DB.WebDash(self.snapshot, self.web_host, self.web_port,
                                       on_send=self.send_from_web if self.allow_send else None,
                                       on_name=self.name_from_web, get_file=self.file_for_web,
                                       upload_dir=os.path.join(PROJECT_DIR, "dashboard_outbox"))
                port = self._web.start()
                self.url = f"http://{self.web_host}:{port}/"
                print(f"[DASH] chat dashboard: {self.url}")
                if self.web_host not in ("127.0.0.1", "localhost"):
                    print("[DASH] WARNING: the dashboard has no password and is reachable from "
                          "the network")
            except OSError as exc:
                self._web = None
                print(f"[DASH] web dashboard not started (port {self.web_port}): {exc}")
        if self.use_terminal:
            self._screen = console_util.Screen("DASHBOARD")
            self._screen.start()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()
        return True

    def stop(self):
        self._stop_evt.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
        if self._web is not None:
            self._web.stop()
        if self._screen is not None:
            self._screen.stop()
        return True

    def _loop(self):
        while not self._stop_evt.is_set():
            if self._screen is not None:
                try:
                    self._screen.update(DB.render_text(self.snapshot()))
                except Exception as exc:
                    print(f"[DASH] ERROR drawing the terminal view: {exc!r}")
            self._stop_evt.wait(self.refresh)

