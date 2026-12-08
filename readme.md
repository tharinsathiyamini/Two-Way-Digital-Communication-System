# SDR Node Chat — Multi-Node 868 MHz BPSK Mesh Transceiver

![GNU Radio](https://img.shields.io/badge/GNU%20Radio-3.10%2B-orange)
![Python](https://img.shields.io/badge/Python-3.9%2B-blue)
![Frequency](https://img.shields.io/badge/RF-868%20MHz%20DBPSK-green)
![Encryption](https://img.shields.io/badge/Security-AES--128--GCM-red)

A custom off-grid, multi-node digital communication transceiver built with **GNU Radio** and **Python**, operating at **868 MHz (300 kbit/s differential BPSK)**. The system provides reliable multi-node text messaging, binary file transfers (images, audio, documents), automatic peer discovery, end-to-end **AES-128-GCM** authenticated encryption, **adaptive per-peer Forward Error Correction (FEC)**, and a local browser-based chat interface (`SDR Node Chat`).

---

## Table of Contents

- [Key Features](#key-features)
- [Repository Structure](#repository-structure)
- [System Architecture](#system-architecture)
- [Over-the-Air Frame Structure](#over-the-air-frame-structure)
- [Security: AES-128-GCM Encryption](#security-aes-128-gcm-encryption)
- [Adaptive Forward Error Correction (FEC)](#adaptive-forward-error-correction-fec)
- [MAC, ARQ & Link Adaptation](#mac-arq--link-adaptation)
- [RF & Link Specifications](#rf--link-specifications)
- [Web Interface (SDR Node Chat)](#web-interface-sdr-node-chat)
- [Getting Started](#getting-started)
- [Documentation](#documentation)

---

## Key Features

* **Multi-Node Mesh & Peer Discovery:** Supports node IDs `1–99` (plus `0xFF` broadcast) with periodic `HELLO` / `HELLO_REPLY` beacons, online presence tracking, and random 32-bit `BOOT` session IDs to automatically reset stale peer state after restarts.
* **End-to-End Authenticated Encryption (AES-128-GCM):** Encrypts all user payloads (`TEXT`, `FILE_START`, `FILE_CHUNK`) using a 16-byte pre-shared key (`node.key`) while authenticating plaintext headers as Additional Authenticated Data (AAD) and enforcing strict nonce uniqueness.
* **Adaptive Per-Peer FEC:** Dynamically toggles a **rate-1/2 convolutional code ($K = 7$, `171/133 oct`)** with **stride interleaving** and **Viterbi decoding** independently for each peer based on receiver-reported channel damage (`ACK.QUAL`).
* **Dual-Strategy ARQ & CSMA/CA:**
  * **Channel Access:** Carrier sensing (`CSMA/CA`) with priority queuing (`HIGH` for text/control frames, `LOW` for bulk file chunks).
  * **Text MAC:** Automatic multi-frame fragmentation (`0xFE` marker for messages > 221 B) with Stop-and-Wait ARQ.
  * **File MAC:** Selective Repeat ARQ with adaptive chunk sizing (`23–215 B`) and automatic stuck-chunk splitting.
* **Local Web Dashboard (`SDR Node Chat`):** Browser interface served at `http://127.0.0.1:8080` displaying live peer status, delivery ticks, inline image/audio/file transfers, idle channel noise floor (`dB idle`), and per-peer FEC/damage metrics.

---

## Repository Structure

```text
.
├── Codes/                  # GNU Radio flowgraphs (.grc), Python epy_blocks, protocol stack & web UI
├── Documents/              # Technical documentation, design reports, and presentation slides
├── Images/                 # Architecture diagram, frame structure diagram, and chat UI screenshot
│   ├── System_Architecture.png
│   ├── Packet_Structure.png
│   └── Chat_App.png
└── README.md
```

---

## System Architecture

The transceiver pairs a GNU Radio DBPSK physical-layer chain with modular Python Embedded Blocks (`epy_blocks`) implementing the full link, security, transport, and application layers.

![System Architecture](Images/System_Architecture.png)

### End-to-End Pipeline

* **Transmit Path:**
  `Dashboard` / `Peer Manager` → `Text MAC` / `File MAC` → `Frame Builder` *(AES-128-GCM + CRC-32)* → `TX Scheduler` *(CSMA/CA + Adaptive FEC + `3× MODE` + HDLC Byte-Stuffing)* → `Burst Padder` → GNU Radio DBPSK Modulator → SDR TX (868 MHz)
* **Receive Path:**
  SDR RX (868 MHz) → GNU Radio DBPSK Demodulator → `Deframer` *(Destuffing + `3× MODE` Majority Vote + De-interleaver & Viterbi + CRC-32 + AES-128-GCM Decrypt)* → `Text MAC` / `File MAC` / `Peer Manager` / `Link Adapter` → `Dashboard`

### Key Software Modules

| Module | Responsibility |
| :--- | :--- |
| **`Frame Builder`** | Packs the 13-byte big-endian header, pads payloads to the 64-byte minimum, seals user frames with AES-128-GCM, and appends CRC-32. |
| **`TX Scheduler`** | Runs CSMA/CA carrier sensing, priority scheduling, Stop-and-Wait ARQ (for text), per-peer FEC encoding/interleaving, `3× MODE` prepending, and HDLC byte-stuffing. |
| **`Deframer`** | Strips `0x7E` flags, destuffs bytes, majority-votes `MODE ×3`, de-interleaves and Viterbi-decodes FEC frames, verifies CRC-32, filters addresses, and decrypts/authenticates AES-GCM frames. |
| **`Text MAC`** | Handles UTF-8 text delivery, automatic fragmentation (`0xFE` marker) and reassembly for messages > 221 B, and duplicate suppression. |
| **`File MAC`** | Manages Selective Repeat file transfer (`FILE_START` / `FILE_CHUNK`), adaptive chunk sizing (`ChunkSizer`), stuck-chunk splitting, and byte-range reassembly (`IntervalSet`). |
| **`Peer Manager`** | Broadcasts/responds to `HELLO` & `HELLO_REPLY` beacons, tracks online peers, and detects peer `BOOT` changes to flush/reset sessions. |
| **`Link Adapter`** | Aggregates local CRC/Viterbi damage and peer-reported `ACK.QUAL` values to toggle FEC on or off per peer. |
| **`Dashboard`** | Hosts the local HTTP/WebSocket web UI (`SDR Node Chat`) on `127.0.0.1:8080`. |

---

## Over-the-Air Frame Structure

All multi-byte fields are **big-endian**. Encapsulation is strictly layered so receivers can filter addresses and reconstruct decryption nonces before decrypting, while allowing `TX Scheduler` to toggle FEC on retransmissions without invalidating the cryptographic tag.

![Over-the-Air Frame Structure](Images/Packet_Structure.png)

### Layer Breakdown

| Layer | Structure / Fields | Size | Purpose |
| :--- | :--- | :--- | :--- |
| **PHY Burst** | `Preamble (48 B)` \| `Access Code (8 B)` \| `LEN ×2 (4 B)` \| `Link Frame` \| `Postamble (16 B)` | Variable | Timing/phase lock (`C0 AF ...`), 64-bit sync word, frame length |
| **Link Frame** | `FLAG 0x7E (1 B)` \| `MODE ×3 (3 B)` \| `PAYLOAD` \| `FLAG 0x7E (1 B)` | `69–261 B` (raw)<br>`135–519 B` (FEC) | HDLC byte-stuffing (`0x7D → 7D 5D`, `0x7E → 7D 5E`) and majority-voted `MODE` |
| **INNER** | `HEADER (13 B)` \| `BODY` \| `CRC-32 (4 B)` | `64–256 B` | Outer RF error detection (`CRC-32`) checked before decryption |
| **HEADER** | `TYPE (1 B)` \| `DST (1 B)` \| `SRC (1 B)` \| `SEQ (2 B)` \| `BOOT (4 B)` \| `CTR (4 B)` | `13 B` | Routing, ARQ sequence tracking, restart detection, AES-GCM nonce & AAD |
| **BODY (Encrypted)** | `BLEN (2 B)` \| `DATA` \| `random pad` \| `GCM TAG (16 B)` | `47–239 B` | Encrypted user payloads (`TEXT`, `FILE_START`, `FILE_CHUNK`; max `221 B` data) |
| **BODY (Plain)** | `BLEN (2 B)` \| `DATA` \| `random pad` | `47–239 B` | Unencrypted control frames (`ACK`, `HELLO`, `HELLO_REPLY`; max `237 B` data) |

### 13-Byte Header Format (`>BBBHII`)

| Offset | Field | Size | Description |
| :--- | :--- | :--- | :--- |
| `0` | **`TYPE`** | 1 B | `0x01` `TEXT`, `0x02` `FILE_START`, `0x03` `FILE_CHUNK`, `0x04` `ACK`, `0x05` `HELLO`, `0x06` `HELLO_REPLY` |
| `1` | **`DST`** | 1 B | Destination node ID (`1–99`) or `0xFF` (broadcast) |
| `2` | **`SRC`** | 1 B | Source node ID (`1–99`); also used to drop self-echoes and build the GCM nonce |
| `3` | **`SEQ`** | 2 B | Per-peer message sequence number (`TEXT`), chunk number (`FILE_CHUNK`), or acknowledged sequence (`ACK`) |
| `5` | **`BOOT`** | 4 B | Random 32-bit ID generated once at startup (`os.urandom(4)`) for restart detection and nonce uniqueness |
| `9` | **`CTR`** | 4 B | Strictly monotonic encryption counter (`0, 1, 2...`) for encrypted frames; `0` for control frames |

### `MODE` Byte Bitfield (Sent 3×)

| Bit | Mask | Flag | Meaning |
| :--- | :--- | :--- | :--- |
| `0` | `0x01` | **`FEC`** | `1` = Rate-1/2 convolutional FEC + stride interleaving applied; `0` = raw `INNER` |
| `1` | `0x02` | **`ENC`** | `1` = `BODY` is AES-128-GCM encrypted; `0` = plaintext control frame |
| `2` | `0x04` | **`PRIO`** | `1` = High priority (small contention window: text/control); `0` = Low priority (files) |
| `3` | `0x08` | **`MORE`** | Indicates additional queued frames follow |
| `4–7` | `0xF0` | `res.` | Reserved (`0`) |

---

## Security: AES-128-GCM Encryption

* **AEAD Confidentiality & Integrity:** User data frames (`MODE.ENC = 1`) are encrypted in CTR mode (zero block-alignment padding) and authenticated with a **16-byte (128-bit) GHASH tag** using a shared 16-byte key (`node.key`). Control frames remain plaintext (CRC-32 protected) to keep discovery and ACKs lightweight.
* **Zero-Overhead Nonce Construction:** Both sender and receiver locally assemble the standard 12-byte (96-bit) nonce directly from header fields plus 3 zero-padding bytes:
  $$\text{Nonce (12 B)} = \text{SRC (1 B)} \mid \text{BOOT (4 B)} \mid \text{CTR (4 B)} \mid \texttt{00 00 00 (3 B)}$$
  Because `SRC` is unique per node, `BOOT` is freshly randomized per startup, and `CTR` increments monotonically (refusing to seal at $2^{32}-1$), a `(key, nonce)` pair is never reused.
* **Tamper-Proof Headers via AAD:** The plaintext header and mode flags are authenticated without encryption using:
  $$\text{AAD (14 B)} = (\texttt{MODE} \mathbin{\&} \texttt{0xFE}) \mid \texttt{HEADER (13 B)}$$
  Masking out bit 0 (`MODE.FEC`) allows `TX Scheduler` to flip FEC ON or OFF on retransmissions of an already-sealed `INNER` frame without re-encrypting, burning a new nonce, or breaking the GCM tag.
* **Separation of RF Noise vs. Authentication Failures:** `CRC-32` wraps `HEADER | BODY` outside encryption and is verified first in `Deframer`. Corrupted RF frames are discarded as `drop_crc` (driving adaptive FEC), while wrong keys or tampered packets fail GCM verification as `drop_auth`.

---

## Adaptive Forward Error Correction (FEC)

When a peer's RF link degrades, `Link Adapter` enables FEC for that specific peer in `TX Scheduler`:

1. **Convolutional Encoding ($K = 7$, Rate-1/2):** Appends **6 zero tail bits** to flush the 6-bit shift register, encodes each input bit into 2 coded bits (generator polynomials `171/133 oct`), and appends **4 zero pad bits** to byte-align the output. An $n$-byte `INNER` frame (`64–256 B`) expands to exactly $2n + 2$ bytes (`130–514 B`).
2. **Stride Interleaving:** Reorders the coded bits with a fixed stride $S$ so adjacent coded bits are separated in time on the air. On receive, de-interleaving breaks RF burst errors into isolated single-bit errors that the Viterbi decoder can correct.
3. **3× Majority-Voted `MODE` Byte:** Because the receiver must know whether FEC is active *before* running Viterbi decoding, `MODE` is repeated 3 times outside the convolutional code and recovered via bitwise majority vote: `(m0 & m1) | (m1 & m2) | (m0 & m2)`.
4. **Hard-Decision Viterbi Decoding:** Recovers the original bitstream from the 64-state trellis and reports corrected bit-error counts to the link-quality estimator (`qual`).

---

## MAC, ARQ & Link Adaptation

* **Text Fragmentation (`0xFE` Marker):** Messages larger than `221 B` are split by `Text MAC` into slices of up to `214 B` prefixed with a 7-byte header: `0xFE | MSG_ID (2 B) | INDEX (2 B) | COUNT (2 B)`. Because `0xFE` is never valid in UTF-8, the receiver unambiguously distinguishes fragments from single-frame messages.
* **Selective Repeat File Transfer:** `File MAC` tags `FILE_START` and `FILE_CHUNK` PDUs with internal metadata `arq=0` (disabling `TX Scheduler`'s stop-and-wait loop so retries re-seal with a fresh GCM `CTR`) and `report=1` (receiving exact air-time `tx_end` callbacks to start retransmission timers accurately after CSMA/CA queuing).
* **Adaptive Chunk Sizing (`ChunkSizer`):** Lazily sizes outgoing file chunks between **`23 B` and `215 B`**:
  * **Shrink (`× 0.75`, min `23 B`):** Triggered when `ACK.QUAL ≥ 30%`, after 3 consecutive timeouts without progress, or when a stuck chunk is split.
  * **Grow (`+16 B`, max `215 B`):** Triggered after 5 consecutive progressing ACKs with `ACK.QUAL ≤ 10%`.
  * **Hysteresis Hold:** Unchanged between `11%` and `29%` damage.
* **Stuck-Chunk Splitting:** If a chunk times out after `≥ 3` attempts, is larger than `23 B`, and the Selective Repeat window has bitmap headroom (`next_seq - base < 15`), `FileSender` halves it in place—the first half keeps the original `SEQ` and `OFFSET`, while the second half receives `next_seq` and `OFFSET + first_len`.

---

## RF & Link Specifications

| Parameter | Specification |
| :--- | :--- |
| **Center Frequency** | 868 MHz (ISM Band) |
| **Modulation** | Differential BPSK (DBPSK) |
| **Sample Rate / Bit Rate** | 1.2 Msps / 300 kbit/s |
| **Framing** | HDLC-style `0x7E` flags with `0x7D` byte-stuffing |
| **Encryption** | AES-128-GCM (16 B PSK, 12 B nonce, 16 B tag, 14 B AAD) |
| **Error Detection** | CRC-32 (`INNER` frame) + 128-bit GCM Tag (encrypted frames) |
| **Forward Error Correction** | Adaptive Rate-1/2 Convolutional ($K = 7$, `171/133 oct`), Stride Interleaver, Viterbi |
| **Airtime @ 300 kbit/s** *(incl. preamble/postamble, excl. stuffing)* | Min frame (`145 B`): **~3.9 ms** · Max raw (`337 B`): **~9.0 ms** · Max FEC (`595 B`): **~15.9 ms** |

---

## Web Interface (SDR Node Chat)

Each node runs a local web interface at `http://127.0.0.1:8080` for real-time chatting, file/image/audio transfer, and live link diagnostics (online peers, noise floor in `dB idle`, per-peer FEC state, channel damage percentage, and retransmission count).

![SDR Node Chat Interface](Images/Chat_App.png)

---

## Getting Started

### Prerequisites

* **Hardware:** Analog Devices ADALM-PLUTO (PlutoSDR) or compatible `gr-iio` SDR transceiver with 868 MHz antennas
* **Software:**
  * GNU Radio `3.10+` with `gr-iio`
  * Python `3.9+`
  * Python dependencies:
    ```bash
    pip install numpy cryptography
    ```
    *(Alternatively, `pycryptodome` is supported as a fallback for AES-GCM.)*

### Setup & Running a Node

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/](https://github.com/)<your-username>/<your-repo-name>.git
   cd <your-repo-name>/Codes
   ```
2. **Provision the pre-shared key:**
   Ensure every node in the mesh has the exact same 16-byte `node.key` file in the working directory.
3. **Configure node parameters:**
   Open the GNU Radio flowgraph (`.grc`) in GNU Radio Companion and configure:
   * `own_id`: Unique node ID (`1–99`)
   * Display name (e.g., `Node 06`)
   * SDR URI (e.g., `ip:192.168.2.1` or `usb:...`)
4. **Launch the transceiver:**
   Run the flowgraph directly from GNU Radio Companion (or execute the generated Python script).
5. **Open the chat interface:**
   Open a browser and navigate to:
   ```text
   [http://127.0.0.1:8080](http://127.0.0.1:8080)
   ```

---

## Documentation

Full technical reports, protocol specifications, and presentation materials are available in the [`Documents/`](Documents/) directory.