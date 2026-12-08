# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
import re
import subprocess
import time
import threading
import logging
from .gdb import Interface
LOGGER = logging.getLogger(__name__)
from ...logger import VERBOSITY


def _escape_mi_c_string(text: str) -> str:
    return (
        text.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("\r", "\\r")
        .replace("\n", "\\n")
        .replace("\t", "\\t")
    )


def _auto_close_gdb_blocks(cmd: str) -> str:
    """
    Detects unclosed interactive GDB CLI blocks (`python`, `python-interactive`, `pi`,
    `define`, `document`, `commands`, `if`, `while`) that would otherwise trap GDB in
    the secondary `>` continuation prompt and swallow subsequent MI commands (`continue&`).
    Automatically appends the required trailing `end` lines.
    """
    depth = 0
    in_verbatim = False
    for raw_line in cmd.splitlines():
        st = raw_line.strip()
        if not st or (not in_verbatim and st.startswith("#")):
            continue
        if in_verbatim:
            if st == "end":
                in_verbatim = False
                depth = max(0, depth - 1)
        else:
            if re.match(r"^(?:(?:python|python-interactive|pi)(?:\s*#.*)?|document\s+\S+)$", st):
                in_verbatim = True
                depth += 1
            elif re.match(
                r"^(?:define\s+\S+|commands(?:\s+(?:[\d\s-]+|\$[A-Za-z_]\w*))?|(?:if|while)(?:\s+|\().+)$",
                st,
            ):
                depth += 1
            elif st == "end" and depth > 0:
                depth -= 1
    if depth > 0:
        return cmd + ("\nend" * depth)
    return cmd


_UTF8_CONT_PAT = rb"(?:[\x80-\xbf]|\\[2][0-3][0-7]|\\[2][4-7][0-7])"
_HYBRID_MI_UTF8_RE = re.compile(
    rb"((?:\\\\)+)|("
    rb"(?:[\xc2-\xdf]|\\3[0-3][0-7])" + _UTF8_CONT_PAT
    + rb"|(?:[\xe0-\xef]|\\3[4-5][0-7])" + _UTF8_CONT_PAT + rb"{2}"
    + rb"|(?:[\xf0-\xf4]|\\36[0-4])" + _UTF8_CONT_PAT + rb"{3}"
    + rb")"
)
_OCTAL_HIGH_BYTE_RE = re.compile(rb"\\([23][0-7]{2})")


def _repair_mi_hybrid_utf8_bytes(data: bytes) -> bytes:
    """
    Repairs GDB/MI mixed raw-UTF-8 + octal-escaped byte sequences per UTF-8 codepoint
    before pygdbmi decodes stdout with `errors='replace'`.

    GDB's single-byte `printchar` escapes C1 control bytes `0x80..0x9F` as 4-byte
    ASCII octal sequences (`\\200`..`\\237`) while emitting `0xA0..0xFF` raw. Matching
    each multi-byte UTF-8 sequence individually guarantees that even an adjacent raw
    non-UTF-8 byte (e.g. `0xff` in a ring buffer) cannot abort repair of valid UTF-8.
    """
    if b"\\" not in data or data.isascii():
        return data

    def _repl(m: re.Match[bytes]) -> bytes:
        if m.group(1) is not None:
            return m.group(1)
        span = m.group(2)
        if b"\\" not in span or span.isascii():
            return span
        candidate = _OCTAL_HIGH_BYTE_RE.sub(lambda om: bytes([int(om.group(1), 8)]), span)
        try:
            candidate.decode("utf-8")
            return candidate
        except UnicodeDecodeError:
            return span

    return _HYBRID_MI_UTF8_RE.sub(_repl, data)


def _decode_mi_mojibake(val):
    """
    Re-decodes UTF-8 strings that GDB/MI (or pygdbmi when GDB's host-charset
    defaults to ISO-8859-1) emitted byte-for-byte as Latin-1 codepoints
    (U+0080..U+00FF), such as non-ASCII source paths in `*stopped` `frame` dicts.
    Preserves strings that are already Unicode (> U+00FF) or legitimate Latin-1
    characters that are not valid multi-byte UTF-8 sequences (e.g. `µs`).
    """
    if isinstance(val, str):
        if any("\x80" <= ch <= "\xff" for ch in val) and all(ord(ch) <= 0xFF for ch in val):
            try:
                return val.encode("latin-1").decode("utf-8")
            except UnicodeDecodeError:
                return val
        return val
    if isinstance(val, dict):
        return {k: _decode_mi_mojibake(v) for k, v in val.items()}
    if isinstance(val, list):
        return [_decode_mi_mojibake(item) for item in val]
    return val


class Gdb(Interface):
    """
    Provides access to the GDB command prompt using the [GDB/MI protocol][gdbmi].

    Features:
    - Token-synchronized MI command execution (immune to late responses after timeouts).
    - Immediate `error` result handling without hanging until timeout.
    - Race-free `interrupted` / `_stop_event` transitions driven by GDB `running`/`stopped` notifications.
    - Drains GDB `stderr` pipe on Unix to prevent child-process pipe buffer deadlocks.

    [gdbmi]: https://sourceware.org/gdb/onlinedocs/gdb/GDB_002fMI.html
    """
    def __init__(self, backend: "emdbg.debug.ProbeBackend", mi: "pygdbmi.gdbcontroller.GdbController"):
        """
        :param backend: a debug backend implementation.
        :param mi: GdbController with the command args.
        """
        super().__init__(backend)
        self.mi = mi
        self.type = "mi"

        # Ensure pygdbmi drains stderr on Unix so child processes (e.g. CrashDebug) never block on full pipe,
        # and repair mixed raw-UTF-8 + C1 octal escapes on complete MI lines before pygdbmi's UTF-8 decode.
        io_mgr = getattr(self.mi, "io_manager", None)
        stderr_fd = getattr(io_mgr, "stderr_fileno", -1) if io_mgr is not None else -1
        if isinstance(stderr_fd, int) and stderr_fd >= 0 and hasattr(io_mgr, "read_list"):
            if stderr_fd not in io_mgr.read_list:
                io_mgr.read_list.append(stderr_fd)
        orig_get_resp_list = getattr(io_mgr, "_get_responses_list", None) if io_mgr is not None else None
        if callable(orig_get_resp_list) and not getattr(io_mgr, "_emdbg_utf8_patched", False):
            incomp_map = getattr(io_mgr, "_incomplete_output", None)

            def _patched_get_responses_list(raw_output: bytes, stream: str):
                if isinstance(raw_output, (bytes, bytearray)) and isinstance(incomp_map, dict):
                    prev = incomp_map.get(stream) or b""
                    combined = bytes(prev) + bytes(raw_output)
                    nl = combined.rfind(b"\n")
                    if nl >= 0 and b"\\" in combined[: nl + 1] and not combined[: nl + 1].isascii():
                        repaired = _repair_mi_hybrid_utf8_bytes(combined[: nl + 1]) + combined[nl + 1 :]
                        incomp_map[stream] = None
                        return orig_get_resp_list(repaired, stream)
                return orig_get_resp_list(raw_output, stream)

            io_mgr._get_responses_list = _patched_get_responses_list
            io_mgr._emdbg_utf8_patched = True

        self._lock = threading.RLock()
        self._state_lock = threading.Lock()
        self._buf_lock = threading.Lock()
        self._done_event = threading.Event()
        self._stop_event = threading.Event()
        self._resume_abort_event = threading.Event()
        self._run_thread = True
        self._stopped = False
        self._next_token = 100
        self._active_token: int | None = None
        self._last_run_token: int | None = None
        self._active_is_multiline: bool = False
        self.active_breakpoints: set[str] = set()
        self._payloads: list[str] = []
        self._log_payloads: list[str] = []
        self.last_error: str | None = None
        self.last_result: dict | None = None
        self.last_stop_event: dict | None = None
        self._response_thread = threading.Thread(target=self._handle_responses, daemon=True)
        self._response_thread.start()

    @staticmethod
    def _normalize_mi_text(raw: str) -> str:
        """
        `pygdbmi >= 0.11` already unescapes MI octal/UTF-8 and standard C escapes.
        Never post-replace `\\e` here, which would corrupt literal `\\e` in user
        output or Windows paths (e.g. `C:\\px4\\ekf2`) into raw ESC control bytes.
        """
        return raw or ""

    def _mark_running(self):
        with self._state_lock:
            self.interrupted = False
            self._stopped = False
            self._stop_event.clear()

    def _mark_stopped(self, payload):
        decoded = _decode_mi_mojibake(payload)
        with self._state_lock:
            self.last_stop_event = decoded if isinstance(decoded, dict) else {"raw": decoded}
            self._stopped = True
            self.interrupted = True
            self._stop_event.set()

    def _handle_responses(self):
        while self._run_thread:
            try:
                responses = self.mi.io_manager.get_gdb_response(timeout_sec=0, raise_error_on_timeout=False)
            except Exception as exc:
                if self._run_thread:
                    LOGGER.debug(f"GDB/MI reader stopped: {exc}")
                self._done_event.set()
                self._stop_event.set()
                break

            if not responses:
                proc = getattr(self.mi, "gdb_process", None)
                if proc is not None and proc.poll() is not None:
                    if not self.last_error:
                        self.last_error = f"GDB process terminated unexpectedly (exit code {proc.returncode})."
                    self._done_event.set()
                    self._stop_event.set()
                    break
                time.sleep(0.005)
                continue

            for response in responses:
                rtype = response.get("type")
                rmsg = response.get("message")
                payload = response.get("payload")
                if isinstance(payload, (dict, list)):
                    payload = _decode_mi_mojibake(payload)
                    response["payload"] = payload
                rtoken = response.get("token")

                if rtype == "result":
                    active = self._active_token
                    if active is None or rtoken != active:
                        # Late `<run_token>^error,msg="Command aborted."` after `<run_token>^running`:
                        # happens when hardware breakpoint/watchpoint insertion (`Z1`/`Z2`) fails on resume!
                        if rtoken is not None and rtoken == self._last_run_token and rmsg == "error":
                            err_msg = payload.get("msg", str(payload)) if isinstance(payload, dict) else str(payload)
                            self.last_error = err_msg
                            with self._buf_lock:
                                self._payloads.append(f"GDB Error: {err_msg}\n")
                            self._mark_stopped({"reason": "resume-aborted", "msg": err_msg})
                            self._resume_abort_event.set()
                        elif active is not None and rtoken is None and self._active_is_multiline and rmsg == "error":
                            err_msg = payload.get("msg", str(payload)) if isinstance(payload, dict) else str(payload)
                            self.last_error = err_msg
                            with self._buf_lock:
                                self._payloads.append(f"GDB Error: {err_msg}\n")
                        else:
                            LOGGER.debug(f"Ignoring non-matching MI result for token {rtoken} (active={active})")
                        continue
                    self.last_result = response
                    if rmsg in ("done", "running", "connected", "exit"):
                        if rmsg == "running":
                            self._last_run_token = rtoken
                            self._mark_running()
                        self._done_event.set()
                    elif rmsg == "error":
                        err_msg = payload.get("msg", str(payload)) if isinstance(payload, dict) else str(payload)
                        self.last_error = err_msg
                        with self._buf_lock:
                            self._payloads.append(f"GDB Error: {err_msg}\n")
                        self._done_event.set()

                elif rtype in ("console", "target"):
                    if isinstance(payload, str) and (text := self._normalize_mi_text(payload)):
                        with self._buf_lock:
                            self._payloads.append(text)
                        if "#" not in text or VERBOSITY >= 3:
                            LOGGER.debug(text)

                elif rtype in ("log", "output"):
                    if isinstance(payload, str) and (text := self._normalize_mi_text(payload)):
                        with self._buf_lock:
                            self._log_payloads.append(text)
                        if VERBOSITY >= 2:
                            LOGGER.debug(text)

                elif rtype == "notify":
                    if rmsg == "stopped":
                        self._last_run_token = None
                        self._mark_stopped(payload)
                    elif rmsg == "running":
                        self._mark_running()
                    elif rmsg in ("breakpoint-created", "breakpoint-modified") and isinstance(payload, dict):
                        bkpt = payload.get("bkpt")
                        bkpts = bkpt if isinstance(bkpt, list) else ([bkpt] if isinstance(bkpt, dict) else [])
                        for b in bkpts:
                            num = str(b.get("number", "")).split(".")[0]
                            if num:
                                if b.get("enabled", "y") == "n":
                                    self.active_breakpoints.discard(num)
                                else:
                                    self.active_breakpoints.add(num)
                    elif rmsg == "breakpoint-deleted" and isinstance(payload, dict):
                        bid = str(payload.get("id", "")).split(".")[0]
                        if bid:
                            self.active_breakpoints.discard(bid)

    def read(self, clear: bool = True) -> str:
        with self._buf_lock:
            out = "".join(self._payloads)
            if clear:
                self._payloads = []
        return out

    def read_logs(self, clear: bool = True) -> str:
        with self._buf_lock:
            out = "".join(self._log_payloads)
            if clear:
                self._log_payloads = []
        return out

    def interrupt_and_wait(self, timeout: float = 3.0) -> bool:
        """
        Interrupts a running target and waits until GDB confirms `*stopped` over MI.
        Returns `True` if this call halted a running target, `False` if already halted.
        """
        with self._lock:
            with self._state_lock:
                if self.interrupted:
                    return False
                self._stop_event.clear()

            self.execute("interrupt", timeout=timeout)
            if self._stop_event.wait(timeout=max(0.1, timeout)):
                return True
            if self.last_error and "not being run" in self.last_error.lower():
                with self._state_lock:
                    self.interrupted = True
                return False
            raise RuntimeError(f"Timed out waiting for target MCU to halt after {timeout:.1f}s.")

    def _check_alive_locked(self):
        proc = getattr(self.mi, "gdb_process", None)
        if proc is not None and proc.poll() is not None:
            if not self.last_error:
                self.last_error = f"GDB process terminated unexpectedly (exit code {proc.returncode})."
            return False
        if not self._response_thread.is_alive():
            if not self.last_error:
                self.last_error = "GDB/MI reader thread is no longer running."
            return False
        return True

    def continue_nowait(self) -> bool:
        """
        Resumes execution asynchronously (`continue&`) without overwriting `interrupted`
        if a breakpoint or fault hits immediately after resume, and catching deferred
        hardware breakpoint/watchpoint insertion aborts (`Z1`/`Z2` comparator exhaustion).
        """
        with self._lock:
            with self._state_lock:
                if not self.interrupted:
                    return False
                self.interrupted = False
                self._stopped = False
                self._stop_event.clear()
                self._resume_abort_event.clear()

            self.execute("continue&", timeout=3.0)
            # When breakpoints are armed, GDB sends `Z0`/`Z1`/`Z2` packets AFTER `^running`
            # and emits a second `<token>^error,msg="Command aborted."` on FPB/DWT exhaustion.
            if not self.last_error and self.active_breakpoints:
                self._resume_abort_event.wait(timeout=0.03)
            if self.last_error or self._resume_abort_event.is_set():
                with self._state_lock:
                    if not self._stopped:
                        self.interrupted = True
                return False
            return True

    def continue_wait(self, timeout: float = 1) -> bool:
        with self._lock:
            was_halted = self.interrupted
            if was_halted:
                if not self.continue_nowait():
                    return False
        return self._stop_event.wait(timeout=max(0.0, timeout))

    def wait_for_stop(self, timeout: float = 1) -> dict | None:
        if self._stop_event.wait(timeout=max(0.0, timeout)):
            return self.last_stop_event
        return None

    def wait_ready(self, timeout: float = 10.0) -> tuple[str, str]:
        """
        Synchronizes with GDB after initial spawn so all `-ex` startup scripts have
        finished executing, returning `(startup_console_output, startup_log_output)`.
        """
        with self._lock:
            if not self._check_alive_locked():
                console_out = self.read(clear=True)
                log_out = self.read_logs(clear=True)
                raise RuntimeError(
                    f"{self.last_error}\n{log_out}\n{console_out}".strip()
                )
            self._done_event.clear()
            self.last_error = None
            token = self._next_token
            self._next_token += 1
            self._active_is_multiline = True
            self._active_token = token
            try:
                self._write(f"{token}-gdb-version")
                finished = self._done_event.wait(timeout=max(0.5, timeout))
            finally:
                self._active_token = None
                self._active_is_multiline = False
            console_out = self.read(clear=True)
            log_out = self.read_logs(clear=True)
            if not finished:
                raise RuntimeError(
                    f"GDB failed to finish startup initialization within {timeout:.1f}s.\n"
                    f"{log_out}\n{console_out}".strip()
                )
            return console_out, log_out

    def _write(self, cmd: str):
        LOGGER.debug(f"(gdb) {cmd}")
        try:
            self.mi.write(cmd, timeout_sec=2.0, raise_error_on_timeout=False, read_response=False)
        except OSError as exc:
            self.last_error = f"Failed to write to GDB/MI stdin: {exc}"
            self._done_event.set()

    def execute(self, cmd: str, timeout: float = 5, to_string: bool = False) -> str | None:
        with self._lock:
            if not self._check_alive_locked():
                err_line = f"GDB Error: {self.last_error}\n"
                return err_line if to_string else None
            self._done_event.clear()
            self.last_error = None
            with self._buf_lock:
                self._payloads = []
                self._log_payloads = []

            cmd_norm = cmd.replace("\r\n", "\n").replace("\r", "\n").strip("\n")
            if not cmd_norm.strip():
                return "" if to_string else None

            cmd_stripped = _auto_close_gdb_blocks(cmd_norm)
            token = self._next_token
            self._next_token += 1
            self._active_token = token

            # Multi-line CLI blocks (e.g. `cmd1\ncmd2` or `python\n...\nend`) and raw `end`
            # cannot be wrapped in `-interpreter-exec console`, so append a silent tokenized
            # MI barrier (`{token}-gdb-show pagination`) to wait for all lines!
            if "\n" in cmd_stripped or cmd_stripped.strip() == "end":
                self._active_is_multiline = True
                sep = "\n\n" if cmd_stripped.endswith("\\") else "\n"
                wire_cmd = f"{cmd_stripped}{sep}{token}-gdb-show pagination"
            elif cmd_stripped.lstrip().startswith("-"):
                self._active_is_multiline = False
                wire_cmd = f"{token}{cmd_stripped.lstrip()}"
            else:
                self._active_is_multiline = False
                wire_cmd = f'{token}-interpreter-exec console "{_escape_mi_c_string(cmd_stripped)}"'

            self._write(wire_cmd)
            finished = self._done_event.wait(timeout=max(0.05, timeout))
            self._active_token = None
            self._active_is_multiline = False

            if not finished:
                # Self-heal ONLY if GDB actually emitted a standalone secondary `>` prompt
                with self._buf_lock:
                    combined_buf = "".join(self._payloads) + "".join(self._log_payloads)
                if re.search(r"(?:^|\n)>\s*$", combined_buf):
                    rec_token = self._next_token
                    self._next_token += 1
                    self._done_event.clear()
                    self._active_token = rec_token
                    self._active_is_multiline = True
                    self._write(f"end\n{rec_token}-gdb-show pagination")
                    self._done_event.wait(timeout=0.5)
                    self._active_token = None
                    self._active_is_multiline = False

                self.last_error = f"GDB command timed out after {timeout:.1f}s: {cmd}"
                with self._buf_lock:
                    self._payloads.append(f"GDB Error: {self.last_error}\n")

            if to_string:
                return self.read()
            return None

    def quit(self):
        self._run_thread = False
        self._response_thread.join(timeout=1.0)
        proc = getattr(self.mi, "gdb_process", None)
        if proc is not None:
            try:
                if proc.poll() is None:
                    proc.terminate()
                    proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except OSError:
                    pass
            except OSError:
                pass
            for pipe_attr in ("stdin", "stdout", "stderr"):
                stream = getattr(proc, pipe_attr, None)
                if stream is not None:
                    try:
                        stream.close()
                    except OSError:
                        pass
        else:
            try:
                self.mi.exit()
            except Exception:
                pass
