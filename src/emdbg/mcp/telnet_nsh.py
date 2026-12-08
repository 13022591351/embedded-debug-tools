# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Native TCP / Telnet NuttX Shell (`nsh>`) client for PX4 boards with Ethernet `telnetd`
(e.g. `192.168.1.100`, `192.168.1.100:23`, `telnet://192.168.1.100`).

Handles:
- NuttX `telnetd` `\n\r` (LF+CR) as well as `\r\n` (CR+LF) line endings.
- RFC 854 Telnet IAC (`0xFF`) option negotiation stripping/refusal.
- Transparent TCP auto-reconnection after MCU `target_reset` / `target_flash` / `reboot`.
- Graceful `exit` command on session teardown so NuttX frees the `telnetd` child task.
"""

from __future__ import annotations
import codecs
import re
import socket
import threading
import time
from urllib.parse import urlparse

from ..serial.utils import ansi_escape

_IAC = 255
_DONT = 254
_DO = 253
_WONT = 252
_WILL = 251
_SB = 250
_SE = 240


def parse_telnet_endpoint(spec: str) -> tuple[str, int] | None:
    """
    If `spec` represents a network Telnet/TCP NSH endpoint (rather than a local
    `/dev/tty*` device or USB serial number), returns `(host, port)`.
    Accepted formats:
    - `telnet://192.168.1.100` / `telnet://192.168.1.100:23`
    - `tcp://192.168.1.100:23`
    - `192.168.1.100` / `192.168.1.100:23`
    """
    if not spec:
        return None
    s = spec.strip()
    if s.startswith(("/dev/", "COM", "com")):
        return None

    if s.startswith(("telnet://", "tcp://", "socket://")):
        parsed = urlparse(s)
        if not parsed.hostname:
            raise ValueError(f"Invalid NSH network endpoint: {spec!r}")
        return parsed.hostname, parsed.port or 23

    # Bare IPv4 or IPv4:port
    if m_ip := re.fullmatch(r"(\d{1,3}(?:\.\d{1,3}){3})(?::(\d{1,5}))?", s):
        return m_ip.group(1), int(m_ip.group(2) or 23)

    # host:port (excluding single-token hex USB serial numbers without dots/colons)
    if m_hp := re.fullmatch(r"([A-Za-z0-9._-]+):(\d{1,5})", s):
        return m_hp.group(1), int(m_hp.group(2))

    return None


def _strip_telnet_iac_stateful(data: bytes) -> tuple[bytes, bytes, bytes]:
    """
    Strips Telnet IAC sequences from `data`, returning `(clean_payload, reply_bytes, incomplete_tail)`.
    Preserves any trailing incomplete IAC / option / `SB..SE` subnegotiation sequence across TCP `recv()`
    packet boundaries so split negotiations are never dropped or leaked into NSH text.
    """
    if _IAC not in data:
        return data, b"", b""

    out = bytearray()
    replies = bytearray()
    incomplete = b""
    i = 0
    n = len(data)
    while i < n:
        b = data[i]
        if b != _IAC:
            out.append(b)
            i += 1
            continue
        if i + 1 >= n:
            incomplete = data[i:]
            break
        cmd = data[i + 1]
        if cmd == _IAC:
            out.append(_IAC)
            i += 2
        elif cmd in (_DO, _DONT, _WILL, _WONT):
            if i + 2 >= n:
                incomplete = data[i:]
                break
            opt = data[i + 2]
            if cmd == _DO:
                replies.extend((_IAC, _WONT, opt))
            elif cmd == _WILL:
                replies.extend((_IAC, _DONT, opt))
            i += 3
        elif cmd == _SB:
            # Scan for unescaped `IAC SE` (skipping doubled `IAC IAC` inside subnegotiation)
            j = i + 2
            found_se = -1
            while j < n:
                if data[j] == _IAC:
                    if j + 1 >= n:
                        break
                    if data[j + 1] == _IAC:
                        j += 2
                        continue
                    if data[j + 1] == _SE:
                        found_se = j
                        break
                j += 1
            if found_se != -1:
                i = found_se + 2
            else:
                # Cap held subnegotiation buffer at 1024 bytes against malformed streams
                incomplete = data[i:] if (n - i) <= 1024 else b""
                break
        else:
            i += 2
    return bytes(out), bytes(replies), incomplete


def _strip_telnet_iac(data: bytes) -> tuple[bytes, bytes]:
    """Stateless wrapper returning `(clean_payload, reply_bytes)`."""
    payload, replies, _ = _strip_telnet_iac_stateful(data)
    return payload, replies


class TelnetNshClient:
    """
    Drop-in compatible with `emdbg.serial.protocol.CommandPrompt` (`command`,
    `command_nowait`, `read_lines`, `wait_for`, `wait_for_prompt`, `clear`, `close`).
    """

    def __init__(self, host: str, port: int = 23, prompt: str = "nsh> ",
                 connect_timeout: float = 4.0, connect_immediately: bool = True):
        self.host = host
        self.port = port
        self._prompt = prompt
        self._connect_timeout = connect_timeout
        self._sock: socket.socket | None = None
        self._sock_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._stream: str = ""
        self._pending_lf_or_cr: str = ""
        self._pending_iac: bytes = b""
        self._stop_event = threading.Event()
        self._reader_thread: threading.Thread | None = None
        self.connected = False
        self.prompt_seen: bool = False
        self.last_partial_output: str = ""
        if connect_immediately:
            self.connect(timeout=connect_timeout)

    def connect(self, timeout: float | None = None):
        wait_s = timeout if timeout is not None else self._connect_timeout
        self._close_socket(graceful_exit=False)
        deadline = time.monotonic() + max(0.5, wait_s)
        sock = None
        last_err = None
        while time.monotonic() < deadline:
            try:
                sock = socket.create_connection((self.host, self.port), timeout=min(1.5, max(0.3, deadline - time.monotonic())))
                sock.settimeout(0.15)
                break
            except OSError as exc:
                last_err = exc
                time.sleep(0.2)
        if sock is None:
            raise RuntimeError(f"Unable to connect to NuttX Telnet NSH at {self.host}:{self.port}: {last_err}")

        with self._buf_lock:
            self._stream = ""
            self._pending_lf_or_cr = ""
            self._pending_iac = b""
        self.prompt_seen = False

        self._stop_event.clear()
        with self._sock_lock:
            self._sock = sock
            self.connected = True

        self._reader_thread = threading.Thread(target=self._reader_loop, daemon=True)
        self._reader_thread.start()

        # Drain initial NuttX banner (`NuttShell (NSH) ... nsh> `)
        self.wait_for_prompt(timeout=1.5)

    def _normalize_newlines(self, chunk: str) -> str:
        """Normalizes both `\r\n` (UART/standard) and `\n\r` (NuttX telnetd) to `\n`."""
        text = self._pending_lf_or_cr + chunk
        self._pending_lf_or_cr = ""
        if text.endswith(("\r", "\n")):
            # Hold trailing CR or LF only if it might pair with the opposite char in next packet
            if len(text) >= 2 and text[-2:] in ("\r\n", "\n\r"):
                pass
            else:
                self._pending_lf_or_cr = text[-1]
                text = text[:-1]
        text = text.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
        return text

    def _reader_loop(self):
        decoder = codecs.getincrementaldecoder("utf-8")(errors="replace")
        while not self._stop_event.is_set():
            with self._sock_lock:
                sock = self._sock
            if sock is None:
                break
            try:
                raw = sock.recv(4096)
                if not raw:
                    with self._sock_lock:
                        self.connected = False
                    break
                combined_raw = self._pending_iac + raw
                payload, iac_reply, self._pending_iac = _strip_telnet_iac_stateful(combined_raw)
                if iac_reply:
                    with self._sock_lock:
                        if self._sock is not None:
                            try:
                                self._sock.sendall(iac_reply)
                            except OSError:
                                pass
                decoded = decoder.decode(payload.replace(b"\x00", b""), final=False)
                if decoded:
                    with self._buf_lock:
                        self._stream += self._normalize_newlines(decoded)
            except socket.timeout:
                # Flush held single trailing \n or \r if idle for 150ms
                with self._buf_lock:
                    if self._pending_lf_or_cr:
                        self._stream += "\n"
                        self._pending_lf_or_cr = ""
                continue
            except OSError:
                with self._sock_lock:
                    self.connected = False
                break

    def _ensure_connected(self, timeout: float = 4.0):
        if self.connected and self._sock is not None:
            return
        self.connect(timeout=timeout)

    def _write_line(self, line: str, reconnect_timeout: float = 4.0):
        self._ensure_connected(timeout=reconnect_timeout)
        payload = (line + "\r\n").encode("utf-8")
        try:
            with self._sock_lock:
                if self._sock is None:
                    raise OSError("Telnet socket closed")
                self._sock.sendall(payload)
        except OSError:
            # Target may have rebooted / flashed; reconnect once transparently
            self.connect(timeout=reconnect_timeout)
            with self._sock_lock:
                if self._sock is None:
                    raise RuntimeError(f"Telnet NSH connection to {self.host}:{self.port} lost.")
                self._sock.sendall(payload)

    def clear(self):
        with self._buf_lock:
            self._stream = ""
            self._pending_lf_or_cr = ""
            self._pending_iac = b""
        self.prompt_seen = False

    def _drain_stream(self) -> str:
        with self._buf_lock:
            if self._pending_lf_or_cr:
                self._stream += "\n"
                self._pending_lf_or_cr = ""
            data = self._stream
            self._stream = ""
        return ansi_escape(data)

    def read_lines(self, timeout: float = 1.5) -> str | None:
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            with self._buf_lock:
                has_line = "\n" in self._stream or (timeout == 0 and bool(self._stream))
                if has_line:
                    if "\n" in self._stream:
                        *lines, self._stream = self._stream.split("\n")
                        return "\n".join(ansi_escape(ln) for ln in lines)
                    out = ansi_escape(self._stream)
                    self._stream = ""
                    return out
            if time.monotonic() >= deadline:
                break
            time.sleep(0.03)
        # Return any residual partial data on timeout
        rem = self._drain_stream().strip()
        return rem or None

    def wait_for_prompt(self, timeout: float = 4.0) -> str | None:
        deadline = time.monotonic() + max(0.05, timeout)
        while time.monotonic() < deadline:
            with self._buf_lock:
                idx = self._stream.find(self._prompt)
                if idx != -1:
                    self.prompt_seen = True
                    before = self._stream[:idx]
                    self._stream = self._stream[idx + len(self._prompt):]
                    lines = [ansi_escape(ln) for ln in before.split("\n")]
                    return "\n".join(lines).strip("\n")
            if not self.connected:
                break
            time.sleep(0.02)
        return None

    def wait_for(self, pattern: str, timeout: float = 4.0) -> str | None:
        rx = re.compile(pattern)
        collected = ""
        self.last_partial_output = ""
        deadline = time.monotonic() + max(0.05, timeout)
        while time.monotonic() < deadline:
            chunk = self.read_lines(timeout=0.05)
            if chunk:
                collected = f"{collected}\n{chunk}" if collected else chunk
                if rx.search(chunk):
                    return collected
            if not self.connected:
                break
            time.sleep(0.02)
        self.last_partial_output = collected
        return None

    def send_without_clear(self, command: str, reconnect_timeout: float = 4.0) -> str:
        """
        Drains and returns any unread buffered output instead of discarding it,
        then sends `command` over Telnet.
        """
        unread = self._drain_stream().strip("\n")
        self._write_line(command, reconnect_timeout=reconnect_timeout)
        return unread

    def poll_until_prompt(self, timeout: float = 4.0) -> tuple[str, bool]:
        """
        Waits up to `timeout` seconds for `'nsh> '` prompt.
        - If prompt arrives: consumes through prompt and returns `(output, True)`.
        - If timeout expires (command still running): drains and returns all complete
          lines produced so far (preserving any trailing partial prompt prefix in `_stream`)
          with `(partial_output, False)` so zero output is ever lost!
        """
        deadline = time.monotonic() + max(0.0, timeout)
        while True:
            with self._buf_lock:
                idx = self._stream.find(self._prompt)
                if idx != -1:
                    self.prompt_seen = True
                    before = self._stream[:idx]
                    self._stream = self._stream[idx + len(self._prompt):]
                    lines = [ansi_escape(ln) for ln in before.split("\n")]
                    return "\n".join(lines).strip("\n"), True
            if time.monotonic() >= deadline or not self.connected:
                break
            time.sleep(0.02)

        # Drain complete lines received so far without losing a partial trailing `nsh>` prefix
        with self._buf_lock:
            if self._pending_lf_or_cr:
                self._stream += "\n"
                self._pending_lf_or_cr = ""
            if "\n" in self._stream:
                head, tail = self._stream.rsplit("\n", 1)
                # Keep `tail` in buffer in case it is an incomplete line or partial `nsh>` prefix
                self._stream = tail
                lines = [ansi_escape(ln) for ln in head.split("\n")]
                return "\n".join(lines).strip("\n"), False
            if not self.connected and self._stream:
                raw = self._stream
                self._stream = ""
                return ansi_escape(raw).strip("\n"), False
        return "", False

    def command_preserving_partial(
        self,
        command: str,
        timeout: float = 4.0,
        *,
        allow_reconnect_resend: bool = True,
    ) -> tuple[str, bool, str]:
        """
        Executes `command` up to `timeout` seconds with half-open socket recovery,
        preserving unread pre-command output AND partial output on timeout.
        Set `allow_reconnect_resend=False` for target reset/reboot commands so a
        deliberate TCP teardown by NuttX `reboot` neither throws a reconnect error
        nor re-issues the reboot command after the board boots!
        Returns `(output, completed, previous_unread_output)`.
        """
        had_existing_sock = self.connected and self._sock is not None
        total_budget = max(0.2, timeout)
        deadline = time.monotonic() + total_budget
        prev_unread = self.send_without_clear(command, reconnect_timeout=max(2.0, total_budget))
        t_sent = time.monotonic()
        out, completed = self.poll_until_prompt(timeout=max(0.05, deadline - t_sent))
        # Only auto-reconnect & resend if the pre-existing TCP socket dropped immediately (<0.25s)
        # with zero output (classic half-open stale socket RST) AND `allow_reconnect_resend` is True!
        if (
            allow_reconnect_resend
            and not completed
            and not out
            and had_existing_sock
            and not self.connected
            and (time.monotonic() - t_sent) < 0.25
        ):
            rem = deadline - time.monotonic()
            if rem > 0.3:
                self.connect(timeout=rem)
                self._write_line(command, reconnect_timeout=max(0.5, deadline - time.monotonic()))
                out, completed = self.poll_until_prompt(timeout=max(0.2, deadline - time.monotonic()))
        return out, completed, prev_unread

    def command(self, command: str, timeout: float | None = 4.0) -> str | None:
        had_existing_sock = self.connected and self._sock is not None
        total_budget = max(2.0, timeout if timeout is not None else 4.0)
        deadline = time.monotonic() + total_budget
        self.clear()
        self._write_line(command, reconnect_timeout=total_budget)
        if timeout is None:
            return None
        out = self.wait_for_prompt(timeout=max(0.1, deadline - time.monotonic()))
        if out is None and had_existing_sock and not self.connected:
            # Previously open TCP socket turned out to be half-open (target rebooted and sent RST);
            # transparently reconnect once and resend within remaining budget!
            rem = deadline - time.monotonic()
            if rem > 0.3:
                self.connect(timeout=rem)
                self.clear()
                self._write_line(command, reconnect_timeout=max(0.5, deadline - time.monotonic()))
                out = self.wait_for_prompt(timeout=max(0.5, deadline - time.monotonic()))
        return out

    def command_nowait(self, command: str):
        self.command(command, timeout=None)

    def _close_socket(self, graceful_exit: bool = True):
        self._stop_event.set()
        with self._sock_lock:
            sock = self._sock
            self._sock = None
            was_connected = self.connected
            self.connected = False
        if sock is not None:
            if graceful_exit and was_connected:
                try:
                    sock.settimeout(0.2)
                    sock.sendall(b"exit\r\n")
                except OSError:
                    pass
            try:
                sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                sock.close()
            except OSError:
                pass
        if self._reader_thread and self._reader_thread.is_alive():
            self._reader_thread.join(timeout=0.5)
        self._reader_thread = None
        self.clear()

    def close(self, graceful_exit: bool = True):
        self._close_socket(graceful_exit=graceful_exit)
