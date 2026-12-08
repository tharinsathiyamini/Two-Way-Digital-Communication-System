"""
Burst Padder   (GNU Radio Embedded Python Block)

Ports
-----
  in  stream (complex) <- Constellation Modulator output
  out stream (complex) -> PlutoSDR Sink

WHY THIS BLOCK EXISTS
---------------------
The PlutoSDR Sink only transmits in whole buffers of `buffer_size` samples.
If a packet does not fill its last buffer exactly, the leftover samples wait
inside the sink until the NEXT packet fills that buffer - so the end of every
packet (its CRC) is delayed until something else is transmitted. With
variable-length packets no fixed buffer size can match every packet, and the
sink's "Packet Length Tag Key" option does not help (it requires every packet
to be exactly one buffer long).

This block passes each packet through unchanged and then appends zero
samples (silence) so that the packet ends exactly on a buffer boundary.
Every packet is then pushed to the radio immediately, whatever its length.
Zero samples carry no energy, so other nodes' CSMA still sees an idle channel.

How it finds packet boundaries: the Tagged Stream Mux puts a 'packet_len'
tag (length in BYTES) at the start of every packet; GNU Radio carries that
tag through the modulator to the first sample of the packet. One byte
becomes 8 bits * sps samples for BPSK (samples_per_byte = 8 * sps).

GRC parameters
--------------
  buffer_size      : MUST equal the PlutoSDR Sink "Buffer size"
  samples_per_byte : 8 * sps / bits_per_symbol  (BPSK, sps=4 -> 32)
  len_tag_key      : 'packet_len'
"""

import numpy as np
import pmt
from gnuradio import gr


class blk(gr.basic_block):

    def __init__(self, buffer_size=4096, samples_per_byte=32, len_tag_key="packet_len"):
        gr.basic_block.__init__(self, name="Burst Padder",
                                in_sig=[np.complex64], out_sig=[np.complex64])
        self.buffer_size = int(buffer_size)
        self.samples_per_byte = int(samples_per_byte)
        self.key = pmt.intern(len_tag_key)
        self._left = 0       # samples of the current packet still to copy
        self._pad = 0        # zero samples still to emit after it
        self.set_tag_propagation_policy(gr.TPP_DONT)

    def forecast(self, noutput_items, ninputs):
        idle_pad = self._pad > 0 and self._left == 0
        return [0] * ninputs if idle_pad else [1] * ninputs

    def _next_tag(self, start, end):
        tags = self.get_tags_in_range(0, start, end, self.key)
        return min(tags, key=lambda t: t.offset) if tags else None

    def general_work(self, input_items, output_items):
        inp, out = input_items[0], output_items[0]
        n_in, n_out = len(inp), len(out)
        produced = consumed = 0
        base = self.nitems_read(0)

        while produced < n_out:
            if self._pad > 0 and self._left == 0:              # silence after a packet
                k = min(self._pad, n_out - produced)
                out[produced:produced + k] = 0
                produced += k
                self._pad -= k
                continue

            if consumed >= n_in:
                break

            if self._left == 0:
                tag = self._next_tag(base + consumed, base + n_in)
                if tag is not None and tag.offset == base + consumed:
                    self._left = int(pmt.to_long(tag.value)) * self.samples_per_byte
                    self._pad = (-self._left) % self.buffer_size
                    if self._left == 0:
                        continue
                else:
                    # untagged samples (should not occur): pass them through
                    stop = (tag.offset - base) if tag is not None else n_in
                    k = min(stop - consumed, n_out - produced)
                    out[produced:produced + k] = inp[consumed:consumed + k]
                    produced += k
                    consumed += k
                    continue

            k = min(self._left, n_in - consumed, n_out - produced)
            out[produced:produced + k] = inp[consumed:consumed + k]
            produced += k
            consumed += k
            self._left -= k
            if self._left > 0:
                break

        self.consume(0, consumed)
        return produced
