#!/usr/bin/env python3
# -*- coding: utf-8 -*-

#
# SPDX-License-Identifier: GPL-3.0
#
# GNU Radio Python Flow Graph
# Title: BPSK_merged
# Author: tharinsa
# GNU Radio version: 3.10.12.0

from PyQt5 import Qt
from gnuradio import qtgui
from gnuradio import blocks
from gnuradio import digital
from gnuradio import filter
from gnuradio.filter import firdes
from gnuradio import gr, pdu
from gnuradio import iio
import BPSK_merged_epy_block_10 as epy_block_10  # embedded python block
import BPSK_merged_epy_block_11 as epy_block_11  # embedded python block
import BPSK_merged_epy_block_12 as epy_block_12  # embedded python block
import BPSK_merged_epy_block_13 as epy_block_13  # embedded python block
import BPSK_merged_epy_block_3 as epy_block_3  # embedded python block
import BPSK_merged_epy_block_5 as epy_block_5  # embedded python block
import BPSK_merged_epy_block_6 as epy_block_6  # embedded python block
import BPSK_merged_epy_block_7 as epy_block_7  # embedded python block
import BPSK_merged_epy_block_8 as epy_block_8  # embedded python block
import BPSK_merged_epy_block_9 as epy_block_9  # embedded python block
import sip
import threading
from gnuradio import gr
from gnuradio.filter import firdes
from gnuradio.fft import window
import sys
import signal
from argparse import ArgumentParser
from gnuradio.eng_arg import eng_float, intx
from gnuradio import eng_notation




class BPSK_merged(gr.top_block, Qt.QWidget):

    def __init__(self):
        gr.top_block.__init__(self, "BPSK_merged", catch_exceptions=True)
        Qt.QWidget.__init__(self)
        self.setWindowTitle("BPSK_merged")
        qtgui.util.check_set_qss()
        try:
            self.setWindowIcon(Qt.QIcon.fromTheme('gnuradio-grc'))
        except BaseException as exc:
            print(f"Qt GUI: Could not set Icon: {str(exc)}", file=sys.stderr)
        self.top_scroll_layout = Qt.QVBoxLayout()
        self.setLayout(self.top_scroll_layout)
        self.top_scroll = Qt.QScrollArea()
        self.top_scroll.setFrameStyle(Qt.QFrame.NoFrame)
        self.top_scroll_layout.addWidget(self.top_scroll)
        self.top_scroll.setWidgetResizable(True)
        self.top_widget = Qt.QWidget()
        self.top_scroll.setWidget(self.top_widget)
        self.top_layout = Qt.QVBoxLayout(self.top_widget)
        self.top_grid_layout = Qt.QGridLayout()
        self.top_layout.addLayout(self.top_grid_layout)

        self.settings = Qt.QSettings("gnuradio/flowgraphs", "BPSK_merged")

        try:
            geometry = self.settings.value("geometry")
            if geometry:
                self.restoreGeometry(geometry)
        except BaseException as exc:
            print(f"Qt GUI: Could not restore geometry: {str(exc)}", file=sys.stderr)
        self.flowgraph_started = threading.Event()

        ##################################################
        # Variables
        ##################################################
        self.tx_buffer = tx_buffer = 32768
        self.sps = sps = 4
        self.samp_rate = samp_rate = 1200000
        self.project_dir = project_dir = "/run/media/tharinsa/New Volume/CDP_Merged_new (Copy 2)"
        self.preamble_size = preamble_size = 48
        self.postamble_size = postamble_size = 16
        self.own_id = own_id = 6
        self.min_payload = min_payload = 64
        self.max_payload = max_payload = 256
        self.hdr = hdr = digital.header_format_default(digital.packet_utils.default_access_code, 0)
        self.constel = constel = digital.constellation_bpsk().base()
        self.constel.set_npwr(1.0)

        ##################################################
        # Blocks
        ##################################################

        self.qtgui_time_sink_x_1_0 = qtgui.time_sink_c(
            256, #size
            samp_rate/sps, #samp_rate
            'Recovered Symbols', #name
            1, #number of inputs
            None # parent
        )
        self.qtgui_time_sink_x_1_0.set_update_time(0.1)
        self.qtgui_time_sink_x_1_0.set_y_axis(-1.0, 1.0)

        self.qtgui_time_sink_x_1_0.set_y_label('Amplitude', "")

        self.qtgui_time_sink_x_1_0.enable_tags(True)
        self.qtgui_time_sink_x_1_0.set_trigger_mode(qtgui.TRIG_MODE_FREE, qtgui.TRIG_SLOPE_POS, 0.01, 0.0, 0, "")
        self.qtgui_time_sink_x_1_0.enable_autoscale(False)
        self.qtgui_time_sink_x_1_0.enable_grid(True)
        self.qtgui_time_sink_x_1_0.enable_axis_labels(True)
        self.qtgui_time_sink_x_1_0.enable_control_panel(False)
        self.qtgui_time_sink_x_1_0.enable_stem_plot(False)


        labels = ['Real', 'Imag', 'Signal 3', 'Signal 4', 'Signal 5',
            'Signal 6', 'Signal 7', 'Signal 8', 'Signal 9', 'Signal 10']
        widths = [1, 1, 1, 1, 1,
            1, 1, 1, 1, 1]
        colors = ['blue', 'red', 'green', 'black', 'cyan',
            'magenta', 'yellow', 'dark red', 'dark green', 'dark blue']
        alphas = [1.0, 1.0, 1.0, 1.0, 1.0,
            1.0, 1.0, 1.0, 1.0, 1.0]
        styles = [1, 3, 1, 3, 1,
            1, 1, 1, 1, 1]
        markers = [-1, -1, -1, -1, -1,
            -1, -1, -1, -1, -1]


        for i in range(2):
            if len(labels[i]) == 0:
                if (i % 2 == 0):
                    self.qtgui_time_sink_x_1_0.set_line_label(i, "Re{{Data {0}}}".format(i/2))
                else:
                    self.qtgui_time_sink_x_1_0.set_line_label(i, "Im{{Data {0}}}".format(i/2))
            else:
                self.qtgui_time_sink_x_1_0.set_line_label(i, labels[i])
            self.qtgui_time_sink_x_1_0.set_line_width(i, widths[i])
            self.qtgui_time_sink_x_1_0.set_line_color(i, colors[i])
            self.qtgui_time_sink_x_1_0.set_line_style(i, styles[i])
            self.qtgui_time_sink_x_1_0.set_line_marker(i, markers[i])
            self.qtgui_time_sink_x_1_0.set_line_alpha(i, alphas[i])

        self._qtgui_time_sink_x_1_0_win = sip.wrapinstance(self.qtgui_time_sink_x_1_0.qwidget(), Qt.QWidget)
        self.top_grid_layout.addWidget(self._qtgui_time_sink_x_1_0_win, 5, 0, 4, 3)
        for r in range(5, 9):
            self.top_grid_layout.setRowStretch(r, 1)
        for c in range(0, 3):
            self.top_grid_layout.setColumnStretch(c, 1)
        self.pdu_tagged_stream_to_pdu_0 = pdu.tagged_stream_to_pdu(gr.types.byte_t, 'packet_len')
        self.pdu_pdu_to_tagged_stream_0 = pdu.pdu_to_tagged_stream(gr.types.byte_t, 'packet_len')
        self.iio_pluto_source_0 = iio.fmcomms2_source_fc32('ip:192.168.1.10' if 'ip:192.168.1.10' else iio.get_pluto_uri(), [True, True], (10*(preamble_size + 12 + max_payload + 4 + postamble_size) * 8 * sps))
        self.iio_pluto_source_0.set_len_tag_key('')
        self.iio_pluto_source_0.set_frequency(868000000)
        self.iio_pluto_source_0.set_samplerate(samp_rate)
        self.iio_pluto_source_0.set_gain_mode(0, 'manual')
        self.iio_pluto_source_0.set_gain(0, 52)
        self.iio_pluto_source_0.set_quadrature(True)
        self.iio_pluto_source_0.set_rfdc(True)
        self.iio_pluto_source_0.set_bbdc(True)
        self.iio_pluto_source_0.set_filter_params('Auto', '', 0, 0)
        self.iio_pluto_sink_0 = iio.fmcomms2_sink_fc32('ip:192.168.1.10' if 'ip:192.168.1.10' else iio.get_pluto_uri(), [True, True], tx_buffer, False)
        self.iio_pluto_sink_0.set_len_tag_key('')
        self.iio_pluto_sink_0.set_bandwidth(2000000)
        self.iio_pluto_sink_0.set_frequency(868000000)
        self.iio_pluto_sink_0.set_samplerate(samp_rate)
        self.iio_pluto_sink_0.set_attenuation(0, 0)
        self.iio_pluto_sink_0.set_filter_params('Auto', '', 0, 0)
        self.filter_fft_rrc_filter_0 = filter.fft_filter_ccc(1, firdes.root_raised_cosine(1, samp_rate, (samp_rate/sps), 0.35, (11*sps)), 1)
        self.epy_block_9 = epy_block_9.blk(threshold_db=-10, hysteresis_db=3, print_level=True, pub_interval=0.02)
        self.epy_block_8 = epy_block_8.blk(slot_time=0.01, sifs=0.005, cw_high_min=2, cw_high_max=8, cw_low_min=1, cw_low_max=4, low_gap=0.005, ack_timeout=0.8, min_rto=0.3, max_rto=3.0, max_retries=8, max_defer=5.0, samp_rate=1200000, sps=4, buffer_size=tx_buffer, preamble_bytes=48, postamble_bytes=16, tx_margin=0.01, verbose=True, fec_enable=True, project_dir=project_dir)
        self.epy_block_7 = epy_block_7.blk(own_id=own_id, max_frame=256, console=True, verbose=True, project_dir=project_dir)
        self.epy_block_6 = epy_block_6.blk(own_id=own_id, key_file="node.key", min_frame=64, max_frame=256, verbose=True, project_dir=project_dir)
        self.epy_block_5 = epy_block_5.blk(own_id=own_id, key_file="node.key", verbose=True, stats_interval=10, window=20, fec=True, project_dir=project_dir)
        self.epy_block_3 = epy_block_3.blk(buffer_size=tx_buffer, samples_per_byte=8*sps, len_tag_key="packet_len")
        self.epy_block_13 = epy_block_13.blk(own_id=own_id, terminal=True, web_port=8080, web_host="127.0.0.1", allow_send=True, max_frame=256, refresh=1.0, max_events=200, verbose=True, project_dir=project_dir)
        self.epy_block_12 = epy_block_12.blk(mode='auto', window=8, on_pct=30.0, off_pct=10.0, min_dwell=10.0, verbose=True, project_dir=project_dir)
        self.epy_block_11 = epy_block_11.blk(own_id=own_id, max_frame=256, ttl_text=300.0, ttl_file=600.0, max_queue=50, hello_count=3, reply_jitter_max=0.5, beacon_min=10.0, beacon_max=15.0, probe_interval=5.0, console=True, verbose=True, project_dir=project_dir)
        self.epy_block_10 = epy_block_10.blk(own_id=own_id, max_frame=256, out_dir='~/received_files', window=8, min_chunk=23, retx_timeout=1.6, ack_every=8, ack_delay=0.2, max_image_px=0, max_file_bytes=5000000, console=True, verbose=True, project_dir=project_dir)
        self.digital_symbol_sync_xx_0 = digital.symbol_sync_cc(
            digital.TED_SIGNAL_TIMES_SLOPE_ML,
            sps,
            0.045,
            1.0,
            0.1,
            1.5,
            1,
            constel.base(),
            digital.IR_MMSE_8TAP,
            32,
            [])
        self.digital_protocol_formatter_bb_0 = digital.protocol_formatter_bb(hdr, 'packet_len')
        self.digital_diff_decoder_bb_0 = digital.diff_decoder_bb(len(constel.points()), digital.DIFF_DIFFERENTIAL)
        self.digital_costas_loop_cc_0 = digital.costas_loop_cc((2*3.14/100), len(constel.points()), False)
        self.digital_correlate_access_code_xx_ts_0 = digital.correlate_access_code_bb_ts(digital.packet_utils.default_access_code,
          0, 'packet_len')
        self.digital_constellation_modulator_0 = digital.generic_mod(
            constellation=constel,
            differential=True,
            samples_per_symbol=sps,
            pre_diff_code=True,
            excess_bw=0.35,
            verbose=False,
            log=False,
            truncate=False)
        self.digital_constellation_decoder_cb_1 = digital.constellation_decoder_cb(constel)
        self.blocks_vector_source_x_0_0 = blocks.vector_source_b([0xc0, 0xaf], True, 1, [])
        self.blocks_vector_source_x_0 = blocks.vector_source_b([0xc0, 0xaf], True, 1, [])
        self.blocks_tagged_stream_mux_0 = blocks.tagged_stream_mux(gr.sizeof_char*1, 'packet_len', 0)
        self.blocks_stream_to_tagged_stream_0_0_0_0_0 = blocks.stream_to_tagged_stream(gr.sizeof_char, 1, postamble_size, "packet_len")
        self.blocks_stream_to_tagged_stream_0_0_0_0 = blocks.stream_to_tagged_stream(gr.sizeof_char, 1, preamble_size, "packet_len")
        self.blocks_repack_bits_bb_1 = blocks.repack_bits_bb(1, 8, 'packet_len', True, gr.GR_MSB_FIRST)


        ##################################################
        # Connections
        ##################################################
        self.msg_connect((self.epy_block_10, 'log'), (self.epy_block_11, 'log'))
        self.msg_connect((self.epy_block_10, 'result'), (self.epy_block_11, 'result'))
        self.msg_connect((self.epy_block_10, 'log'), (self.epy_block_13, 'log'))
        self.msg_connect((self.epy_block_10, 'info'), (self.epy_block_13, 'info'))
        self.msg_connect((self.epy_block_10, 'rx_file'), (self.epy_block_13, 'rx_file'))
        self.msg_connect((self.epy_block_10, 'result'), (self.epy_block_13, 'result'))
        self.msg_connect((self.epy_block_10, 'req'), (self.epy_block_6, 'req'))
        self.msg_connect((self.epy_block_11, 'file'), (self.epy_block_10, 'send'))
        self.msg_connect((self.epy_block_11, 'text'), (self.epy_block_13, 'sent'))
        self.msg_connect((self.epy_block_11, 'file'), (self.epy_block_13, 'sent'))
        self.msg_connect((self.epy_block_11, 'status'), (self.epy_block_13, 'peers'))
        self.msg_connect((self.epy_block_11, 'req'), (self.epy_block_6, 'req'))
        self.msg_connect((self.epy_block_11, 'text'), (self.epy_block_7, 'tx'))
        self.msg_connect((self.epy_block_12, 'status'), (self.epy_block_13, 'link'))
        self.msg_connect((self.epy_block_12, 'fec'), (self.epy_block_8, 'fec'))
        self.msg_connect((self.epy_block_13, 'cmd'), (self.epy_block_11, 'user'))
        self.msg_connect((self.epy_block_5, 'frames'), (self.epy_block_10, 'frames'))
        self.msg_connect((self.epy_block_5, 'frames'), (self.epy_block_11, 'frames'))
        self.msg_connect((self.epy_block_5, 'frames'), (self.epy_block_12, 'frames'))
        self.msg_connect((self.epy_block_5, 'stats'), (self.epy_block_13, 'rx'))
        self.msg_connect((self.epy_block_5, 'frames'), (self.epy_block_7, 'frames'))
        self.msg_connect((self.epy_block_6, 'sealed'), (self.epy_block_8, 'sealed'))
        self.msg_connect((self.epy_block_7, 'log'), (self.epy_block_11, 'log'))
        self.msg_connect((self.epy_block_7, 'result'), (self.epy_block_11, 'result'))
        self.msg_connect((self.epy_block_7, 'log'), (self.epy_block_13, 'log'))
        self.msg_connect((self.epy_block_7, 'rx_text'), (self.epy_block_13, 'rx_text'))
        self.msg_connect((self.epy_block_7, 'result'), (self.epy_block_13, 'result'))
        self.msg_connect((self.epy_block_7, 'req'), (self.epy_block_6, 'req'))
        self.msg_connect((self.epy_block_7, 'ctrl'), (self.epy_block_8, 'ctrl'))
        self.msg_connect((self.epy_block_8, 'status'), (self.epy_block_10, 'status'))
        self.msg_connect((self.epy_block_8, 'status'), (self.epy_block_12, 'sched'))
        self.msg_connect((self.epy_block_8, 'stats'), (self.epy_block_13, 'sched'))
        self.msg_connect((self.epy_block_8, 'status'), (self.epy_block_7, 'status'))
        self.msg_connect((self.epy_block_8, 'tx_active'), (self.epy_block_9, 'tx_active'))
        self.msg_connect((self.epy_block_8, 'pdus'), (self.pdu_pdu_to_tagged_stream_0, 'pdus'))
        self.msg_connect((self.epy_block_9, 'cs'), (self.epy_block_13, 'cs'))
        self.msg_connect((self.epy_block_9, 'cs'), (self.epy_block_8, 'cs'))
        self.msg_connect((self.pdu_tagged_stream_to_pdu_0, 'pdus'), (self.epy_block_5, 'pdus'))
        self.connect((self.blocks_repack_bits_bb_1, 0), (self.pdu_tagged_stream_to_pdu_0, 0))
        self.connect((self.blocks_stream_to_tagged_stream_0_0_0_0, 0), (self.blocks_tagged_stream_mux_0, 0))
        self.connect((self.blocks_stream_to_tagged_stream_0_0_0_0_0, 0), (self.blocks_tagged_stream_mux_0, 3))
        self.connect((self.blocks_tagged_stream_mux_0, 0), (self.digital_constellation_modulator_0, 0))
        self.connect((self.blocks_vector_source_x_0, 0), (self.blocks_stream_to_tagged_stream_0_0_0_0, 0))
        self.connect((self.blocks_vector_source_x_0_0, 0), (self.blocks_stream_to_tagged_stream_0_0_0_0_0, 0))
        self.connect((self.digital_constellation_decoder_cb_1, 0), (self.digital_diff_decoder_bb_0, 0))
        self.connect((self.digital_constellation_modulator_0, 0), (self.epy_block_3, 0))
        self.connect((self.digital_correlate_access_code_xx_ts_0, 0), (self.blocks_repack_bits_bb_1, 0))
        self.connect((self.digital_costas_loop_cc_0, 0), (self.digital_constellation_decoder_cb_1, 0))
        self.connect((self.digital_costas_loop_cc_0, 0), (self.qtgui_time_sink_x_1_0, 0))
        self.connect((self.digital_diff_decoder_bb_0, 0), (self.digital_correlate_access_code_xx_ts_0, 0))
        self.connect((self.digital_protocol_formatter_bb_0, 0), (self.blocks_tagged_stream_mux_0, 1))
        self.connect((self.digital_symbol_sync_xx_0, 0), (self.digital_costas_loop_cc_0, 0))
        self.connect((self.epy_block_3, 0), (self.iio_pluto_sink_0, 0))
        self.connect((self.filter_fft_rrc_filter_0, 0), (self.digital_symbol_sync_xx_0, 0))
        self.connect((self.iio_pluto_source_0, 0), (self.epy_block_9, 0))
        self.connect((self.iio_pluto_source_0, 0), (self.filter_fft_rrc_filter_0, 0))
        self.connect((self.pdu_pdu_to_tagged_stream_0, 0), (self.blocks_tagged_stream_mux_0, 2))
        self.connect((self.pdu_pdu_to_tagged_stream_0, 0), (self.digital_protocol_formatter_bb_0, 0))


    def closeEvent(self, event):
        self.settings = Qt.QSettings("gnuradio/flowgraphs", "BPSK_merged")
        self.settings.setValue("geometry", self.saveGeometry())
        self.stop()
        self.wait()

        event.accept()

    def get_tx_buffer(self):
        return self.tx_buffer

    def set_tx_buffer(self, tx_buffer):
        self.tx_buffer = tx_buffer
        self.epy_block_3.buffer_size = self.tx_buffer

    def get_sps(self):
        return self.sps

    def set_sps(self, sps):
        self.sps = sps
        self.digital_symbol_sync_xx_0.set_sps(self.sps)
        self.epy_block_3.samples_per_byte = 8*self.sps
        self.filter_fft_rrc_filter_0.set_taps(firdes.root_raised_cosine(1, self.samp_rate, (self.samp_rate/self.sps), 0.35, (11*self.sps)))
        self.qtgui_time_sink_x_1_0.set_samp_rate(self.samp_rate/self.sps)

    def get_samp_rate(self):
        return self.samp_rate

    def set_samp_rate(self, samp_rate):
        self.samp_rate = samp_rate
        self.filter_fft_rrc_filter_0.set_taps(firdes.root_raised_cosine(1, self.samp_rate, (self.samp_rate/self.sps), 0.35, (11*self.sps)))
        self.iio_pluto_sink_0.set_samplerate(self.samp_rate)
        self.iio_pluto_source_0.set_samplerate(self.samp_rate)
        self.qtgui_time_sink_x_1_0.set_samp_rate(self.samp_rate/self.sps)

    def get_project_dir(self):
        return self.project_dir

    def set_project_dir(self, project_dir):
        self.project_dir = project_dir

    def get_preamble_size(self):
        return self.preamble_size

    def set_preamble_size(self, preamble_size):
        self.preamble_size = preamble_size
        self.blocks_stream_to_tagged_stream_0_0_0_0.set_packet_len(self.preamble_size)
        self.blocks_stream_to_tagged_stream_0_0_0_0.set_packet_len_pmt(self.preamble_size)

    def get_postamble_size(self):
        return self.postamble_size

    def set_postamble_size(self, postamble_size):
        self.postamble_size = postamble_size
        self.blocks_stream_to_tagged_stream_0_0_0_0_0.set_packet_len(self.postamble_size)
        self.blocks_stream_to_tagged_stream_0_0_0_0_0.set_packet_len_pmt(self.postamble_size)

    def get_own_id(self):
        return self.own_id

    def set_own_id(self, own_id):
        self.own_id = own_id

    def get_min_payload(self):
        return self.min_payload

    def set_min_payload(self, min_payload):
        self.min_payload = min_payload

    def get_max_payload(self):
        return self.max_payload

    def set_max_payload(self, max_payload):
        self.max_payload = max_payload

    def get_hdr(self):
        return self.hdr

    def set_hdr(self, hdr):
        self.hdr = hdr
        self.digital_protocol_formatter_bb_0.set_header_format(self.hdr)

    def get_constel(self):
        return self.constel

    def set_constel(self, constel):
        self.constel = constel
        self.digital_constellation_decoder_cb_1.set_constellation(self.constel)




def main(top_block_cls=BPSK_merged, options=None):

    qapp = Qt.QApplication(sys.argv)

    tb = top_block_cls()

    tb.start()
    tb.flowgraph_started.set()

    tb.show()

    def sig_handler(sig=None, frame=None):
        tb.stop()
        tb.wait()

        Qt.QApplication.quit()

    signal.signal(signal.SIGINT, sig_handler)
    signal.signal(signal.SIGTERM, sig_handler)

    timer = Qt.QTimer()
    timer.start(500)
    timer.timeout.connect(lambda: None)

    qapp.exec_()

if __name__ == '__main__':
    main()
