# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
import os
import re
import time
import logging
import threading
from contextlib import contextmanager
from pathlib import Path
from serial import Serial
from serial.threaded import ReaderThread, Protocol
from .utils import find_serial_port, ansi_escape
from ..utils import add_datetime as add_dt

_LOGGER = logging.getLogger("serial:nsh")


class _CmdReader(Protocol):
    def __init__(self, device: Serial):
        super().__init__()
        self.stream = ""
        self.device = device
        self._lock = threading.Lock()
        self._data_received = lambda _: None

    def data_received(self, data: bytes):
        new_stream = data.decode("utf-8", errors="replace")
        self._data_received(new_stream)
        with self._lock:
            self.stream += new_stream

    def read_packets(self, separator: str) -> list[str]:
        with self._lock:
            if separator not in self.stream:
                return []
            *packets, self.stream = self.stream.split(separator)
            return packets

    def clear_input(self):
        if self.device and getattr(self.device, "is_open", False):
            try:
                self.device.reset_input_buffer()
            except OSError:
                pass
        with self._lock:
            self.stream = ""

    def clear_output(self):
        if self.device and getattr(self.device, "is_open", False):
            try:
                self.device.reset_output_buffer()
            except OSError:
                pass

    def clear(self):
        self.clear_output()
        self.clear_input()

    def connection_lost(self, exc):
        if exc is not None:
            _LOGGER.debug(f"Serial connection closed/disconnected: {exc}")


class CommandPrompt:
    """
    Manages a command prompt, in particular, receiving data in the background
    and logging it out to the DEBUG logger.
    Several convenience methods allow you to send a command and receive its
    response, or wait for a certain pattern to arrive in the stream.
    """
    _TIMEOUT = 3

    def __init__(self, reader_thread: ReaderThread, protocol: _CmdReader,
                 prompt: str = None, newline: str = None):
        """
        Use the `nsh` context manager to build this class correctly.

        :param reader_thread: The background reader thread.
        :param protocol: The command prompt protocol.
        :param prompt: Optional prefix of the command prompt (default empty string).
        :param newline: The newline characters used in the prompt (default `\\r\\n`).
        """
        self._serial = protocol
        self._reader_thread = reader_thread
        self._serial._data_received = self._print
        self._print_data = ""
        self._prompt = "" if prompt is None else prompt
        self._newline = "\r\n" if newline is None else newline
        self.filter_ansi_escapes = True
        """Filter ANSI escape codes from the output."""
        self._logfile = None
        self._log_lock = threading.Lock()
        self.last_partial_output: str = ""
        self._prompt_synced: bool = False
        self._last_cmd_delivered: bool = False
        self.clear()

    @property
    def last_command_delivered(self) -> bool:
        return self._last_cmd_delivered

    @property
    def prompt_seen(self) -> bool:
        return self._prompt_synced

    @property
    def connected(self) -> bool:
        dev = getattr(self._serial, "device", None)
        port = getattr(dev, "port", None)
        if not (self._reader_thread and self._reader_thread.alive and dev and dev.is_open):
            return False
        if isinstance(port, str) and port.startswith("/dev/") and not os.path.exists(port):
            return False
        return True

    def sync_prompt(self, timeout: float = 0.75) -> bool:
        """
        Synchronizes with NuttX `readline` on a newly opened serial/USB CDC-ACM port:
        1. Waits briefly for DTR-triggered `NuttShell (NSH)` banner or `ModemManager` probe echoes.
        2. Sends `" \\n"` (space clears any pending VT100 `ESC` state in NuttX `readline_common.c`
           without triggering tab completion; `\\n` flushes any partial garbage in the target's
           input buffer and elicits a fresh `'nsh> '` prompt).
        3. Drains everything up to and including the latest `'nsh> '` prompt.
        Returns `True` if `'nsh> '` was observed, `False` if the port did not respond within `timeout`.
        """
        if not self._prompt or not self.connected:
            return False
        time.sleep(0.03)
        self.clear()
        try:
            self._reader_thread.write(b" \n")
        except Exception:
            return False

        deadline = time.monotonic() + max(0.05, timeout)
        while time.monotonic() < deadline:
            with self._serial._lock:
                idx_found = self._prompt in self._serial.stream
            if idx_found:
                time.sleep(0.02)
                with self._serial._lock:
                    last_idx = self._serial.stream.rfind(self._prompt)
                    if last_idx != -1:
                        self._serial.stream = self._serial.stream[last_idx + len(self._prompt):]
                self._print_data = ""
                self._prompt_synced = True
                return True
            if not self.connected:
                break
            time.sleep(0.02)

        # Port did not emit `'nsh> '` (e.g. MCU halted or `nshterm` not running yet): clear probe echo
        with self._serial._lock:
            self._serial.stream = ""
        self._print_data = ""
        self._prompt_synced = False
        return False

    def _write_line(self, line):
        self._last_cmd_delivered = False
        self._reader_thread.write((line + "\n").encode("utf-8"))
        self._last_cmd_delivered = True

    def _print(self, data: str):
        self._print_data += data
        if self._newline in self._print_data:
            *lines, self._print_data = self._print_data.split(self._newline)
            for line in self._filter(lines):
                _LOGGER.debug(line)
                with self._log_lock:
                    if self._logfile is not None:
                        self._logfile.write(line + "\n")

    def _filter(self, lines):
        if self.filter_ansi_escapes:
            lines = list(map(ansi_escape, lines))
        return lines

    def _read_packets(self, separator: str, timeout: float = _TIMEOUT) -> list[str]:
        start = time.time()
        while True:
            if packets := self._serial.read_packets(separator):
                return packets
            if time.time() - start > timeout:
                break
            time.sleep(0.1)
        return []

    def _join(self, lines: list[str]) -> str | None:
        return self._newline.join(lines) if lines else None

    def clear(self):
        """Clear the receive and transmit buffers."""
        self._serial.clear()
        self._print_data = ""

    def log_to_file(self, filename: Path | str, add_datetime: bool = False) -> Path:
        """
        Log the received data to `filename` or close the log file.

        :param filename: file to log into. If `None`, the file is closed and
                         logging is disabled.
        :param add_datetime: appends the date and time to the filename.
                             See `emdbg.utils.add_datetime`

        :return: the actual filename with date and time (if selected).
        """
        new_file = None
        out_path = None
        if filename is not None:
            out_path = add_dt(filename) if add_datetime else Path(filename)
            new_file = out_path.open("wt", encoding="utf-8")

        with self._log_lock:
            old_file = self._logfile
            self._logfile = new_file

        if old_file is not None:
            try:
                old_file.close()
            except OSError:
                pass
        return out_path

    def read_lines(self, timeout: float = _TIMEOUT) -> str | None:
        """
        Return any lines received within `timeout`.
        Note that any ANSI escape codes (for color or cursor position) are
        filtered out.

        :param timeout: seconds to wait until new lines arrive.

        :return: received lines or None on timeout
        """
        lines = self._filter(self._read_packets(self._newline, timeout))
        return self._join(lines)

    def wait_for(self, pattern: str, timeout: float = _TIMEOUT) -> str | None:
        """
        Waits for a regex pattern to appear in a line in the stream.
        This function reads any new received lines and searches for `pattern` in
        every line. If the line matches, all lines are returned.
        Note that any ANSI escape codes (for color or cursor position) are
        filtered out.

        :param pattern: regex pattern to search for via `re.search`. To match
                        line beginnings and ends you must use `^pattern$`.
        :param timeout: seconds to wait until new lines arrive.

        :return: received lines until matched pattern or None on timeout
        """
        lines = ""
        self.last_partial_output = ""
        start = time.time()
        while True:
            if time.time() - start > timeout:
                break
            if (new_lines := self.read_lines(0)) is not None:
                lines = f"{lines}\n{new_lines}" if lines else new_lines
                if re.search(pattern, new_lines):
                    return lines
            time.sleep(0.1)
        self.last_partial_output = lines
        _LOGGER.warning(f"Waiting for '{pattern}' timed out after {timeout:.1f}s!")
        return None

    def send_without_clear(self, command: str, reconnect_timeout: float = 4.0) -> str:
        """
        Synchronizes prompt on first command if needed, drains any unread buffered lines
        instead of discarding them, then sends `command`.
        """
        if self._prompt and not self._prompt_synced:
            self.sync_prompt(timeout=min(0.65, max(0.15, reconnect_timeout * 0.25)))
        with self._serial._lock:
            raw_unread = self._serial.stream
            self._serial.stream = ""
        unread = ""
        if raw_unread:
            norm = raw_unread.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
            unread = "\n".join(self._filter(norm.split("\n"))).strip("\n")
        self._write_line(command)
        return unread

    def poll_until_prompt(self, timeout: float = _TIMEOUT) -> tuple[str, bool]:
        """
        Waits up to `timeout` seconds for the prompt (`nsh> `) without prepending `'nsh> '`
        to the echoed command line and without losing partial output on timeout.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        if self._prompt:
            while True:
                with self._serial._lock:
                    idx = self._serial.stream.find(self._prompt)
                    if idx != -1:
                        before = self._serial.stream[:idx]
                        self._serial.stream = self._serial.stream[idx + len(self._prompt):]
                        self._prompt_synced = True
                        norm = before.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
                        lines = self._filter(norm.split("\n"))
                        return "\n".join(lines).strip("\n"), True
                if time.monotonic() >= deadline or not self.connected:
                    break
                time.sleep(0.02)

            # Command still running or transport dropped: drain complete lines without dropping partial `'nsh>'`
            with self._serial._lock:
                if "\n" in self._serial.stream:
                    head, tail = self._serial.stream.rsplit("\n", 1)
                    self._serial.stream = tail
                    norm = head.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
                    lines = self._filter(norm.split("\n"))
                    return "\n".join(lines).strip("\n"), False
                if self._serial.stream and (
                    not self.connected
                    or "\ufffd" in self._serial.stream
                    or any(ord(c) < 32 and c not in "\r\n\t\x1b" for c in self._serial.stream)
                ):
                    raw = self._serial.stream
                    self._serial.stream = ""
                    norm = raw.replace("\r\n", "\n").replace("\n\r", "\n").replace("\r", "\n")
                    return "\n".join(self._filter(norm.split("\n"))).strip("\n"), False
            return "", False

        while True:
            if packets := self._serial.read_packets(self._newline):
                cleaned = self._join(self._filter(packets)) or ""
                return cleaned.strip("\r\n"), True
            if time.monotonic() >= deadline or not self.connected:
                break
            time.sleep(0.02)
        partial = self.read_lines(0) or ""
        return partial.strip("\r\n"), False

    def command_preserving_partial(self, command: str, timeout: float = _TIMEOUT) -> tuple[str, bool, str]:
        prev_unread = self.send_without_clear(command)
        out, completed = self.poll_until_prompt(timeout=timeout)
        return out, completed, prev_unread

    def wait_for_prompt(self, timeout: float = _TIMEOUT) -> str | None:
        """
        Waits to the prompt to arrive in the stream.
        Note that any ANSI escape codes (for color or cursor position) are
        filtered out.

        :param timeout: seconds to wait until the prompt arrives.

        :return: all lines until the prompt arrives.
        """
        if prompts := self._read_packets(self._newline + self._prompt, timeout):
            prompt = self._prompt + self._prompt.join(prompts)
            return self._join(self._filter(prompt.split(self._newline)))
        _LOGGER.warning(f"Waiting for '{self._prompt}' prompt timed out after {timeout:.1f}s!")
        return None

    def command(self, command: str, timeout: float = _TIMEOUT) -> str | None:
        """
        Send a command and return all lines until the next prompt.
        If the command is asynchronous, you need to poll for new lines separately.
        Note that any ANSI escape codes (for color or cursor position) are
        filtered out.

        :param command: command string to send to the command prompt.
        :param timeout: seconds to wait until the prompt arrives.

        :return: all lines from the command issue until the next prompt arrives.
        """
        self._serial.clear()
        self._write_line(command)
        if timeout is not None:
            return self.wait_for_prompt(timeout)

    def command_nowait(self, command: str):
        """
        Send a command to the command prompt without waiting for a response.

        :param command: command string to send to the command prompt.
        """
        self.command(command, None)

    def reboot(self, timeout: int = 15) -> str | None:
        """
        Send the reboot command and wait for the reboot to be completed.

        :param timeout: seconds to wait until the prompt arrives.

        :return: all lines from reboot until the next prompt.
        """
        return self.command("reboot", timeout)

    def is_alive(self, timeout: float = _TIMEOUT, attempts: int = 4) -> bool:
        """
        Check if the command prompt is responding to newline inputs with a prompt.
        The total timeout is `attempts * timeout`!

        :param timeout: seconds to wait until the prompt arrives.
        :param attempts: number of times to send a newline and wait.
        :return: `True` is command prompt responds, `False` otherwise
        """
        self._serial.clear()
        attempt = 0
        timeout = timeout / attempts
        while attempt < attempts:
            self._write_line("")
            if self.wait_for_prompt(timeout) is not None:
                return True
            attempt += 1
        return False


# -----------------------------------------------------------------------------
@contextmanager
def cmd(serial_or_port: str, baudrate: int = 115200, prompt: str = None, newline: str = None):
    """
    Opens a serial port with the `serial` number or filepath and closes it again.

    :param serial_or_port: the serial number or the filepath of the port to
                           connect to.
    :param baudrate: the baudrate to use.
    :param prompt: Optional prefix of the command prompt.
    :param newline: The newline characters used in the prompt.

    :raises `SerialException`: if serial port is not found.

    :return: yields an initialized `CommandPrompt` object.
    """
    cmd_prompt = None
    device = None
    if serial_or_port and ("/" in str(serial_or_port) or os.path.exists(str(serial_or_port))):
        ttyDevice = str(serial_or_port)
    else:
        ttyDevice = find_serial_port(serial_or_port).device
    try:
        _LOGGER.info(f"Starting on port '{serial_or_port}'..."
                     if serial_or_port else "Starting...")
        device = Serial(ttyDevice, baudrate=baudrate, write_timeout=1.5)
        reader_thread = ReaderThread(device, lambda: _CmdReader(device))
        with reader_thread as reader:
            cmd_prompt = CommandPrompt(reader_thread, reader, prompt, newline)
            yield cmd_prompt
    finally:
        if cmd_prompt is not None:
            cmd_prompt.log_to_file(None)
        if device is not None and getattr(device, "is_open", False):
            try:
                device.close()
            except OSError:
                pass
        _LOGGER.debug("Stopping.")


@contextmanager
def nsh(serial_or_port: str, baudrate: int = 57600, sync_on_open: bool = True):
    """
    Same as `cmd()` but with a `nsh> ` prompt for use with PX4.
    When `sync_on_open=True`, flushes any USB CDC startup banner / ModemManager probe
    bytes so the very first command succeeds reliably.
    """
    with cmd(serial_or_port, baudrate, "nsh> ") as nsh_prompt:
        if sync_on_open:
            nsh_prompt.sync_prompt(timeout=0.75)
        yield nsh_prompt


# -----------------------------------------------------------------------------
# We need to monkey patch the ReaderThread.run() function to prevent a transient
# "device not ready" error from aborting the reader thread, while immediately
# releasing the underlying `/dev/ttyACMx` fd on genuine USB CDC disconnect so
# Linux `cdc_acm` does not bump `/dev/ttyACM1` -> `/dev/ttyACM2` on re-enumeration!
def _patched_run(self):
    from serial import SerialException
    self.serial.timeout = 0.1
    self.protocol = self.protocol_factory()
    try:
        self.protocol.connection_made(self)
    except Exception as e:
        self.alive = False
        self.protocol.connection_lost(e)
        self._connection_made.set()
        return
    error = None
    readiness_streak = 0
    self._connection_made.set()
    while self.alive and self.serial.is_open:
        try:
            data = self.serial.read(self.serial.in_waiting or 1)
        except (SerialException, OSError) as e:
            port_path = getattr(self.serial, "port", None)
            dev_gone = isinstance(port_path, str) and port_path.startswith("/dev/") and not os.path.exists(port_path)
            if self.alive and not dev_gone and "readiness" in str(e) and readiness_streak < 3:
                readiness_streak += 1
                time.sleep(0.02)
                continue
            error = e
            break
        else:
            readiness_streak = 0
            if data:
                try:
                    self.protocol.data_received(data)
                except Exception as e:
                    error = e
                    break
    self.alive = False
    if error is not None:
        try:
            self.serial.close()
        except Exception:
            pass
    self.protocol.connection_lost(error)
    self.protocol = None

ReaderThread.run = _patched_run
