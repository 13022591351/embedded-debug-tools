# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Non-blocking background stream collectors for SEGGER RTT (over OpenOCD or J-Link TCP)
and ARM CoreSight SWO/ITM (over OpenOCD TPIU output file), backed by thread-safe
ring buffers with cursor-based incremental reading for LLM Agents.
"""

from __future__ import annotations
import codecs
import os
import re
import time
import socket
import tempfile
import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from ..serial.utils import ansi_escape

_MAX_PARTIAL_CHARS = 8192


@dataclass
class StreamChunk:
    seq: int
    timestamp: float
    text: str


class RingTextBuffer:
    """Thread-safe line/chunk ring buffer with monotonic sequence cursor."""

    def __init__(self, max_lines: int = 2500, log_file: Path | None = None):
        self._lock = threading.Lock()
        self._items: deque[StreamChunk] = deque(maxlen=max_lines)
        self._partial: str = ""
        self._partial_emitted_len: int = 0
        self._pending_cr: bool = False
        self._next_seq: int = 1
        self.total_bytes: int = 0
        self.log_file = log_file
        if log_file is not None:
            log_file.parent.mkdir(parents=True, exist_ok=True)
        self._fh = log_file.open("a", encoding="utf-8") if log_file else None

    def _emit_line_locked(self, line: str, now: float, strip_ansi: bool):
        clean = ansi_escape(line) if strip_ansi else line
        self._items.append(StreamChunk(seq=self._next_seq, timestamp=now, text=clean))
        self._next_seq += 1
        if self._fh:
            self._fh.write(clean + "\n")

    def append_text(self, text: str, strip_ansi: bool = True):
        if not text:
            return
        with self._lock:
            self.total_bytes += len(text.encode("utf-8", errors="ignore"))
            # Handle CRLF split across chunk boundaries cleanly without creating phantom empty lines
            if self._pending_cr:
                self._pending_cr = False
                if text.startswith("\n"):
                    text = text[1:]
                    if not text:
                        return
            if text.endswith("\r"):
                self._pending_cr = True
                text = text[:-1] + "\n"

            normalized = text.replace("\r\n", "\n").replace("\r", "\n")
            combined = self._partial + normalized
            *lines, rem = combined.split("\n")
            now = time.time()
            emitted_chunks = bool(lines)
            for line in lines:
                self._emit_line_locked(line, now, strip_ansi)

            # Cap unterminated partial line length in case of unframed/noisy streams
            while len(rem) > _MAX_PARTIAL_CHARS:
                self._emit_line_locked(rem[:_MAX_PARTIAL_CHARS], now, strip_ansi)
                rem = rem[_MAX_PARTIAL_CHARS:]
                emitted_chunks = True

            if emitted_chunks:
                self._partial_emitted_len = 0
            self._partial = rem
            if self._fh and emitted_chunks:
                self._fh.flush()

    def read(self, since_seq: int = 0, max_lines: int = 200,
             pattern: str | None = None, strip_ansi: bool = True,
             *, include_all_partial: bool = False) -> tuple[list[str], int]:
        try:
            regex = re.compile(pattern) if pattern else None
        except re.error as exc:
            raise ValueError(f"Invalid regex filter pattern {pattern!r}: {exc}") from exc

        with self._lock:
            matched = [
                item.text for item in self._items
                if item.seq > since_seq and (regex is None or regex.search(item.text))
            ]
            # Only surface trailing unterminated partial line if new partial characters arrived
            # (or caller explicitly requested a full from-beginning snapshot via `include_all_partial=True`)
            if self._partial and (include_all_partial or len(self._partial) > self._partial_emitted_len):
                partial_clean = ansi_escape(self._partial) if strip_ansi else self._partial
                if regex is None or regex.search(partial_clean):
                    matched = matched + [partial_clean]
                    self._partial_emitted_len = len(self._partial)
            cursor = self._next_seq - 1

        if max_lines > 0 and len(matched) > max_lines:
            matched = matched[-max_lines:]
        return matched, cursor

    def clear(self):
        with self._lock:
            self._items.clear()
            self._partial = ""
            self._partial_emitted_len = 0
            self._pending_cr = False

    def close(self):
        with self._lock:
            if self._fh:
                try:
                    self._fh.close()
                except OSError:
                    pass
                self._fh = None


class RttStreamCollector:
    """
    Background TCP client that streams SEGGER RTT output from OpenOCD (`rtt server start`)
    or J-Link (`localhost:19021`) into a `RingTextBuffer`, and supports sending input
    to the RTT down-channel.
    """

    def __init__(self, host: str, port: int, channel: int = 0,
                 max_lines: int = 2500, log_file: Path | None = None):
        self.host = host
        self.port = port
        self.channel = channel
        self.buffer = RingTextBuffer(max_lines=max_lines, log_file=log_file)
        self._stop_event = threading.Event()
        self._sock: socket.socket | None = None
        self._sock_lock = threading.Lock()
        self.connected = False
        self.last_error: str | None = None
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self, connect_timeout: float = 3.0):
        deadline = time.monotonic() + connect_timeout
        sock = None
        last_err = None
        while time.monotonic() < deadline:
            try:
                sock = socket.create_connection((self.host, self.port), timeout=0.5)
                sock.settimeout(0.2)
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.1)
        if sock is None:
            self.buffer.close()
            raise RuntimeError(f"Failed to connect to RTT TCP port {self.host}:{self.port}: {last_err}")

        self._sock = sock
        self.connected = True
        self._thread.start()

    def _run(self):
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        while not self._stop_event.is_set():
            with self._sock_lock:
                sock = self._sock
            if sock is None:
                break
            try:
                data = sock.recv(4096)
                if not data:
                    tail = decoder.decode(b"", final=True)
                    if tail:
                        self.buffer.append_text(tail)
                    self.connected = False
                    break
                # OpenOCD telnet/rtt greeting may contain NUL bytes; strip NULs cleanly
                cleaned = decoder.decode(data.replace(b"\x00", b""), final=False)
                if cleaned:
                    self.buffer.append_text(cleaned)
            except socket.timeout:
                continue
            except OSError as exc:
                self.last_error = str(exc)
                self.connected = False
                break

    def write(self, data: str) -> int:
        with self._sock_lock:
            if self._sock is None or not self.connected:
                raise RuntimeError("RTT stream is not connected.")
            payload = data.encode("utf-8")
            self._sock.sendall(payload)
            return len(payload)

    def stop(self):
        self._stop_event.set()
        with self._sock_lock:
            if self._sock is not None:
                try:
                    self._sock.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
                try:
                    self._sock.close()
                except OSError:
                    pass
                self._sock = None
        self.connected = False
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self.buffer.close()


def decode_itm_port_bytes(data: bytes, target_port: int = 0) -> tuple[bytes, bytes]:
    """
    ARM CoreSight ITM software stimulus packet decoder (`-formatter 0` raw stream).
    Extracts raw payload bytes sent to `target_port` (default stimulus port 0),
    returning `(payload_bytes, unconsumed_tail_bytes)`.
    """
    if not data:
        return b"", b""

    out = bytearray()
    idx = 0
    n = len(data)
    while idx < n:
        hdr = data[idx]
        # Sync packet: five or more 0x00 bytes terminated by 0x80
        if hdr == 0x00:
            scan = idx
            while scan < n and data[scan] == 0x00:
                scan += 1
            if scan >= n:
                # Cap held trailing 0x00 bytes at 6 so an idle-low SWO line cannot leak RAM
                idx = max(idx, n - 6)
                break
            if data[scan] == 0x80:
                idx = scan + 1
            else:
                idx = scan
            continue

        # Overflow packet: 0x70
        if hdr == 0x70:
            idx += 1
            continue

        low2 = hdr & 0x03
        if low2 == 0:
            # Protocol packet (timestamp / extension): at most 5 bytes per ARMv7-M ITM spec
            pkt_start = idx
            idx += 1
            steps = 0
            while idx < n and (data[idx - 1] & 0x80) and steps < 4:
                idx += 1
                steps += 1
            if idx == n and (data[n - 1] & 0x80) and (n - pkt_start) < 5:
                idx = pkt_start
                break
            continue

        # Source packet (Instrumentation bit2=0 or Hardware bit2=1)
        size = 1 if low2 == 1 else (2 if low2 == 2 else 4)
        if idx + 1 + size > n:
            break
        is_hw = bool(hdr & 0x04)
        port = (hdr >> 3) & 0x1F
        if not is_hw and port == target_port:
            out.extend(data[idx + 1 : idx + 1 + size])
        idx += 1 + size

    return bytes(out), data[idx:]


def decode_itm_port_stream(data: bytes, target_port: int = 0) -> tuple[str, bytes]:
    """
    Backwards-compatible text wrapper around `decode_itm_port_bytes`.
    """
    raw_bytes, tail = decode_itm_port_bytes(data, target_port=target_port)
    if not raw_bytes:
        return "", tail
    return raw_bytes.decode("utf-8", errors="replace"), tail


class SwoStreamCollector:
    """
    Background file-tailing collector for OpenOCD TPIU SWO output (`-output <tmpfile>`),
    automatically decoding ITM stimulus port packets into readable text lines.
    """

    def __init__(self, swo_file: Path | None = None, stimulus_port: int = 0,
                 max_lines: int = 2500, log_file: Path | None = None):
        if swo_file is None:
            fd, path = tempfile.mkstemp(prefix="emdbg_swo_", suffix=".bin")
            os.close(fd)
            self.swo_file = Path(path)
            self._owns_file = True
        else:
            self.swo_file = Path(swo_file)
            self._owns_file = False

        self.stimulus_port = stimulus_port
        self.buffer = RingTextBuffer(max_lines=max_lines, log_file=log_file)
        self._stop_event = threading.Event()
        self._tail_rem = b""
        self._thread = threading.Thread(target=self._run, daemon=True)

    def start(self):
        self._thread.start()

    def _run(self):
        offset = 0
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        while not self._stop_event.is_set():
            try:
                if self.swo_file.is_file():
                    with self.swo_file.open("rb") as fp:
                        fp.seek(offset)
                        chunk = fp.read(8192)
                        if chunk:
                            offset += len(chunk)
                            payload_bytes, self._tail_rem = decode_itm_port_bytes(
                                self._tail_rem + chunk, target_port=self.stimulus_port
                            )
                            if payload_bytes:
                                text = decoder.decode(payload_bytes, final=False)
                                if text:
                                    self.buffer.append_text(text)
                            continue
            except OSError:
                pass
            time.sleep(0.05)
        tail_txt = decoder.decode(b"", final=True)
        if tail_txt:
            self.buffer.append_text(tail_txt)

    def stop(self):
        self._stop_event.set()
        if self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self.buffer.close()
        if self._owns_file:
            try:
                self.swo_file.unlink(missing_ok=True)
            except OSError:
                pass
