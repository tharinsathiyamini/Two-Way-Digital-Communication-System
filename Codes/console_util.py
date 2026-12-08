"""
console_util.py - a terminal window connected to a GNU Radio block (plain Python).

    c = Console("FILE console", "type:  <receiver id> <path of file>", on_line)
    c.start()        # opens a terminal; every line typed there calls on_line(str)
    c.show("text")   # prints a time-stamped line in that terminal (and on stdout)
    c.stop()

Uses a private UNIX socket (random auth key) between the flowgraph and the terminal
process, so it also works when the flowgraph itself has no terminal. If no terminal
emulator is found the command to run by hand is printed.
"""

import os
import queue
import secrets
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from multiprocessing.connection import Listener

_HELPER = r'''
import os, sys, threading
from multiprocessing.connection import Client
addr, key = sys.argv[1], bytes.fromhex(sys.argv[2])
try:
    conn = Client(addr, family="AF_UNIX", authkey=key)
except Exception as exc:
    print("Could not connect to flowgraph:", exc); input("Press Enter to close"); sys.exit(1)
info = conn.recv()
print("====", info["title"], "====")
print(info["hint"], "\n")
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
    try:
        conn.send(s)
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


class Console:
    def __init__(self, title, hint, on_line, tag="CONSOLE"):
        self.title, self.hint, self.on_line, self.tag = title, hint, on_line, tag
        self._out = queue.Queue()
        self._stop = threading.Event()
        self._listener = self._term = self._tmp = None

    def start(self):
        self._stop.clear()
        self._tmp = tempfile.mkdtemp(prefix="sdr_console_")
        sock = os.path.join(self._tmp, "c.sock")
        helper = os.path.join(self._tmp, "console.py")
        with open(helper, "w") as f:
            f.write(_HELPER)
        key = secrets.token_bytes(16)
        self._listener = Listener(sock, family="AF_UNIX", authkey=key)
        threading.Thread(target=self._serve, daemon=True).start()
        self._term = spawn_terminal([sys.executable, helper, sock, key.hex()], self.tag)

    def stop(self):
        self._stop.set()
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

    def show(self, text):
        line = f"[{time.strftime('%H:%M:%S')}] {text}"
        print(f"[{self.tag}] {line}")
        self._out.put(line)

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn = self._listener.accept()
            except Exception:
                return
            dead = threading.Event()
            try:
                conn.send({"title": self.title, "hint": self.hint})
                threading.Thread(target=self._reader, args=(conn, dead), daemon=True).start()
                while not self._stop.is_set() and not dead.is_set():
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
        while not self._stop.is_set():
            try:
                line = conn.recv()
            except (EOFError, OSError):
                break
            try:
                self.on_line(line)
            except Exception as exc:
                self.show(f"ERROR: {exc}")
        dead.set()


_SCREEN_HELPER = r'''
import os, sys
from multiprocessing.connection import Client
addr, key = sys.argv[1], bytes.fromhex(sys.argv[2])
try:
    conn = Client(addr, family="AF_UNIX", authkey=key)
except Exception as exc:
    print("Could not connect to flowgraph:", exc); input("Press Enter to close"); sys.exit(1)
while True:
    try:
        frame = conn.recv()
    except (EOFError, OSError):
        print("\n[flowgraph stopped]"); os._exit(0)
    sys.stdout.write("\033[H\033[2J" + frame + "\n")
    sys.stdout.flush()
'''


class Screen:
    """A read-only terminal that always shows the latest text (full redraw per update).
        s = Screen("DASHBOARD"); s.start(); s.update("..."); s.stop()
    update() keeps only the newest frame, so a slow terminal never builds a backlog."""

    def __init__(self, tag="SCREEN"):
        self.tag = tag
        self._latest = None
        self._new = threading.Event()
        self._stop = threading.Event()
        self._listener = self._term = self._tmp = None

    def start(self):
        self._stop.clear()
        self._tmp = tempfile.mkdtemp(prefix="sdr_screen_")
        sock = os.path.join(self._tmp, "s.sock")
        helper = os.path.join(self._tmp, "screen.py")
        with open(helper, "w") as f:
            f.write(_SCREEN_HELPER)
        key = secrets.token_bytes(16)
        self._listener = Listener(sock, family="AF_UNIX", authkey=key)
        threading.Thread(target=self._serve, daemon=True).start()
        self._term = spawn_terminal([sys.executable, helper, sock, key.hex()], self.tag)

    def stop(self):
        self._stop.set()
        self._new.set()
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

    def update(self, text):
        self._latest = text
        self._new.set()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn = self._listener.accept()
            except Exception:
                return
            self._new.set()                                   # draw at once on connect
            try:
                while not self._stop.is_set():
                    if not self._new.wait(0.2):
                        continue
                    self._new.clear()
                    if self._latest is not None:
                        conn.send(self._latest)
            except (EOFError, OSError):
                pass
