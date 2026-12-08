"""
Channel Sensor with TX gating   (GNU Radio Embedded Python Block)  - replaces the old sensor

Ports
-----
  in  stream (complex) <- PlutoSDR Source output
  in  msg 'tx_active'  <- TX Scheduler 'tx_active'   ({"duration": seconds})
  out msg 'cs'         -> TX Scheduler 'cs'          ({"busy": bool, "db": float, "masked": bool})

Measures received power (dB re full scale) per chunk of samples. While our own
transmission is on the air (a tx_active message arrived less than `duration`
seconds ago) the node would hear itself, so the sensor reports idle ("masked").

CALIBRATE threshold_db (the old values 0 / -1 dB never triggered):
  1. print_level=True. Start the flowgraph on a node with every other node silent.
     Note the printed level (the noise floor, e.g. -45 dB).
  2. Make another node transmit (or send a long file) and note the level (e.g. -25 dB).
  3. Set threshold_db about halfway between the two, hysteresis_db 3.
  4. Set print_level=False.
Parameters: threshold_db, hysteresis_db, print_level, pub_interval (s)
"""

import time
import numpy as np
import pmt
from gnuradio import gr


class blk(gr.sync_block):

    def __init__(self, threshold_db=-35.0, hysteresis_db=3.0, print_level=True,
                 pub_interval=0.02):
        gr.sync_block.__init__(self, name="Channel Sensor (CSMA, TX-gated)",
                               in_sig=[np.complex64], out_sig=None)
        self.threshold_db = float(threshold_db)
        self.hysteresis_db = float(hysteresis_db)
        self.print_level = bool(print_level)
        self.pub_interval = float(pub_interval)
        self._busy = False
        self._mask_until = 0.0
        self._last_pub = 0.0
        self._last_print = 0.0
        self.message_port_register_out(pmt.intern("cs"))
        self.message_port_register_in(pmt.intern("tx_active"))
        self.set_msg_handler(pmt.intern("tx_active"), self._on_tx_active)

    def _on_tx_active(self, msg):
        d = pmt.to_python(msg)
        if isinstance(d, dict) and "duration" in d:
            self._mask_until = max(self._mask_until, time.time() + float(d["duration"]))

    def work(self, input_items, output_items):
        x = input_items[0]
        n = len(x)
        if n == 0:
            return 0
        power = float(np.mean(x.real * x.real + x.imag * x.imag))
        db = float(10.0 * np.log10(power + 1e-20))
        now = time.time()
        masked = now < self._mask_until

        limit = self.threshold_db - (self.hysteresis_db if self._busy else 0.0)
        busy = bool(db > limit) and not masked
        if busy != self._busy or now - self._last_pub >= self.pub_interval:
            self._busy = busy
            self._last_pub = now
            self.message_port_pub(pmt.intern("cs"),
                                  pmt.to_pmt({"busy": busy, "db": db, "masked": masked}))
        if self.print_level and now - self._last_print > 1.0:
            self._last_print = now
            state = "MASKED (own TX)" if masked else ("BUSY" if busy else "idle")
            print(f"[CS] level {db:6.1f} dB  threshold {self.threshold_db:.1f} dB  -> {state}")
        return n
