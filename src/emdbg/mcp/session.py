# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Stateful, thread-safe debug session manager for PX4/NuttX MCP debugging.

Coordinates:
- Probe backend lifecycle (`OpenOcdBackend`, `JLinkBackend`, `CrashProbeBackend`, remote)
- Persistent GDB/MI session (`emdbg.debug.gdb.start_mi`)
- Optional persistent PX4 NSH serial session (`emdbg.serial.nsh`)
- Optional non-blocking SEGGER RTT / SWO stream collectors
- Safe `auto_interrupt` execution scopes, atomic `px4_task_backtrace` restoration,
  Cortex-M SCB fault register decoding, and ANSI/length output sanitization.
"""

from __future__ import annotations
import atexit
import contextlib
from contextvars import ContextVar
import json
import logging
import re
import threading
import time
import weakref
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from pathlib import Path

from .. import serial as emdbg_serial
from ..debug import gdb as emdbg_gdb
from ..debug.openocd import _tcl_escape
from ..debug.remote.mi import _decode_mi_mojibake
from ..debug.presets import (
    ElfMetadata,
    McuProfile,
    build_probe_backend,
    detect_elf_metadata,
    find_free_tcp_port,
    resolve_mcu_profile,
)
from ..serial.utils import ansi_escape
from .discovery import (
    discover_probes_and_ports,
    inspect_serial_port_identity,
    resolve_reconnected_serial_port,
)
from .telnet_nsh import TelnetNshClient, parse_telnet_endpoint
from .toolchain import configure_toolchain_env
from .trace_stream import RttStreamCollector, SwoStreamCollector

LOGGER = logging.getLogger("emdbg:mcp:session")

# Per-MCP-client session isolation context (set per request by server middleware in SSE / HTTP / multi-client modes)
_CURRENT_MCP_CLIENT: ContextVar[str | None] = ContextVar("emdbg_mcp_client", default=None)


def gdb_quote_path(path: str | Path) -> str:
    """Quotes a file/directory path using GDB double-quote syntax (handles spaces & backslashes)."""
    s = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def _format_telnet_url(host: str, port: int) -> str:
    h = f"[{host}]" if (":" in host and not host.startswith("[")) else host
    return f"telnet://{h}:{port}"


def clean_output(text: str | None, max_lines: int = 250, max_chars: int = 16000) -> str:
    """Strips ANSI escape sequences and enforces line/character budgets for LLM context safety."""
    if not text:
        return ""
    stripped = ansi_escape(text).replace("\r\n", "\n")
    lines = [ln.rstrip() for ln in stripped.splitlines()]
    while lines and not lines[0]:
        lines.pop(0)
    while lines and not lines[-1]:
        lines.pop()

    total_lines = len(lines)
    truncated_reason = None
    if max_lines > 0 and total_lines > max_lines:
        lines = lines[:max_lines]
        truncated_reason = f"showing {max_lines} of {total_lines} lines"

    result = "\n".join(lines)
    if max_chars > 0 and len(result) > max_chars:
        result = result[:max_chars]
        truncated_reason = (truncated_reason or "") + f", clipped at {max_chars} chars"

    if truncated_reason:
        result += f"\n... [output truncated: {truncated_reason.lstrip(', ')}; use filter or increase max_lines]"
    return result


def decode_cortex_m_faults(
    cfsr: int | None,
    hfsr: int | None,
    dfsr: int | None,
    mmfar: int | None = None,
    bfar: int | None = None,
) -> dict:
    """
    Decodes ARMv7-M / ARMv8-M SCB CFSR, HFSR, DFSR fault bits into human/LLM-readable descriptions.
    Distinguishes unreadable/missing SCB registers (`None`, e.g. minimal stack-only hardfault logs)
    from registers confirmed to read `0x00000000`.
    """
    active_faults: list[str] = []
    missing_regs: list[str] = []
    mmar_valid = False
    bfar_valid = False

    if cfsr is None:
        missing_regs.append("CFSR")
    else:
        mmfsr = cfsr & 0xFF
        bfsr = (cfsr >> 8) & 0xFF
        ufsr = (cfsr >> 16) & 0xFFFF

        mm_bits = {
            0x01: "IACCVIOL (Instruction access violation / execute-never or MPU fault)",
            0x02: "DACCVIOL (Data access violation / invalid pointer or MPU fault)",
            0x08: "MUNSTKERR (MemManage fault on exception return unstacking)",
            0x10: "MSTKERR (MemManage fault on exception entry stacking - likely stack overflow)",
            0x20: "MLSPERR (MemManage fault during lazy FP state preservation)",
        }
        for mask, desc in mm_bits.items():
            if mmfsr & mask:
                active_faults.append(f"MemManage.{desc}")
        mmar_valid = bool(mmfsr & 0x80)

        bf_bits = {
            0x01: "IBUSERR (Instruction bus error - invalid function pointer / corrupt PC)",
            0x02: "PRECISERR (Precise data bus error - offending PC & BFAR are exact)",
            0x04: "IMPRECISERR (Imprecise data bus error - async write buffer fault)",
            0x08: "UNSTKERR (BusFault on exception return unstacking)",
            0x10: "STKERR (BusFault on exception entry stacking - stack pointer corrupt)",
            0x20: "LSPERR (BusFault during lazy FP state preservation)",
        }
        for mask, desc in bf_bits.items():
            if bfsr & mask:
                active_faults.append(f"BusFault.{desc}")
        bfar_valid = bool(bfsr & 0x80)

        uf_bits = {
            0x0001: "UNDEFINSTR (Undefined instruction - corrupt memory or wrong Thumb bit)",
            0x0002: "INVSTATE (Invalid EPSR state, e.g., BX/BLX to address with Thumb bit=0)",
            0x0004: "INVPC (Invalid EXC_RETURN value loaded into PC on exception exit)",
            0x0008: "NOCP (Coprocessor / FPU disabled or unavailable)",
            0x0010: "STKOF (Hardware stack limit overflow - ARMv8-M)",
            0x0100: "UNALIGNED (Unaligned memory access)",
            0x0200: "DIVBYZERO (Integer divide by zero)",
        }
        for mask, desc in uf_bits.items():
            if ufsr & mask:
                active_faults.append(f"UsageFault.{desc}")

    if hfsr is None:
        missing_regs.append("HFSR")
    else:
        hf_bits = {
            (1 << 1): "VECTTBL (BusFault while reading vector table during exception processing)",
            (1 << 30): "FORCED (Escalated configurable fault -> inspect CFSR bits above)",
            (1 << 31): "DEBUGEVT (Debug event fault)",
        }
        for mask, desc in hf_bits.items():
            if hfsr & mask:
                active_faults.append(f"HardFault.{desc}")

    if dfsr is None:
        missing_regs.append("DFSR")

    scb_any_readable = not (cfsr is None and hfsr is None and dfsr is None)
    if active_faults:
        has_fault: bool | None = True
        decoded_msgs = list(active_faults)
        if missing_regs:
            decoded_msgs.append(f"Note: {', '.join(missing_regs)} could not be read from target/dump.")
    elif not scb_any_readable:
        has_fault = None
        decoded_msgs = ["SCB fault registers (0xE000ED28..0xE000ED38) unavailable in this dump/target."]
    elif missing_regs:
        has_fault = None
        decoded_msgs = [
            f"No fault bits set in readable SCB registers, but {', '.join(missing_regs)} unavailable."
        ]
    else:
        has_fault = False
        decoded_msgs = ["No SCB hardware fault bits currently set."]

    def _fmt_addr_reg(val: int | None, valid_flag: bool, valid_name: str) -> str | None:
        if val is None:
            return None
        if cfsr is None:
            return f"{val:#010x} ({valid_name} unknown)"
        return f"{val:#010x}" if valid_flag else f"{val:#010x} ({valid_name}=0, stale)"

    return {
        "CFSR": f"{cfsr:#010x}" if cfsr is not None else None,
        "HFSR": f"{hfsr:#010x}" if hfsr is not None else None,
        "DFSR": f"{dfsr:#010x}" if dfsr is not None else None,
        "MMFAR": _fmt_addr_reg(mmfar, mmar_valid, "MMARVALID"),
        "BFAR": _fmt_addr_reg(bfar, bfar_valid, "BFARVALID"),
        "scb_available": scb_any_readable,
        "has_fault": has_fault,
        "decoded_faults": decoded_msgs,
    }


@dataclass
class DebugSession:
    session_id: str
    probe: str
    board_mode: str
    mcu_profile: McuProfile
    backend: "emdbg.debug.ProbeBackend"
    gdb: "emdbg.debug.remote.mi.Gdb"
    elf_path: Path | None = None
    elf_meta: ElfMetadata | None = None
    svd_path: Path | None = None
    px4_dir: Path | None = None
    is_offline: bool = False
    nsh_port: str | None = None
    nsh_pending_port: str | None = None
    nsh_last_error: str | None = None
    nsh_baudrate: int = 57600
    nsh_bg_command: str | None = None
    nsh_pending_chunks: list[str] = field(default_factory=list)
    nsh_port_identity: dict | None = field(default=None, repr=False)
    nsh: "emdbg_serial.protocol.CommandPrompt | TelnetNshClient | None" = None
    _telnet_nsh: TelnetNshClient | None = field(default=None, repr=False)
    last_reset_time: float = 0.0
    has_active_breakpoints: bool = False
    rtt_collector: RttStreamCollector | None = None
    rtt_cursor: int = 0
    swo_collector: SwoStreamCollector | None = None
    swo_cursor: int = 0
    swo_tpiu_name: str | None = None
    _exit_stack: ExitStack = field(default_factory=ExitStack, repr=False)
    _lock: threading.RLock = field(default_factory=threading.RLock, repr=False)
    _nsh_lock: threading.RLock = field(default_factory=threading.RLock, repr=False)

    @property
    def is_running(self) -> bool:
        if self.is_offline:
            return False
        return not self.gdb.interrupted

    @contextmanager
    def paused_scope(self, auto_interrupt: bool = True):
        """
        Ensures the target CPU is halted while executing an inspection operation.
        If the target was running and `auto_interrupt=True`, briefly halts and
        automatically resumes upon exit.
        """
        with self._lock:
            if self.is_offline or self.gdb.interrupted:
                yield
                return
            if not auto_interrupt:
                raise RuntimeError(
                    "Target MCU is currently running. Pass `auto_interrupt=True` for "
                    "non-intrusive halt-inspect-resume, or call `target_halt` first."
                )
            with self.gdb.interrupt_continue():
                yield

    def exec_gdb(self, command: str, timeout: float = 5.0,
                 max_lines: int = 250) -> dict:
        with self._lock:
            is_fg_step = bool(
                not self.is_offline
                and "&" not in command
                and re.match(r"^\s*(?:s|step|si|stepi|n|next|ni|nexti|fin|finish|u|until)\b", command)
            )
            if is_fg_step:
                self.gdb._stop_event.clear()

            raw = self.gdb.execute(command, timeout=timeout, to_string=True) or ""
            if is_fg_step and not self.gdb.last_error and (self.gdb.last_result or {}).get("message") == "running":
                self.gdb.wait_for_stop(timeout=max(0.5, timeout))
                post_step = self.gdb.read(clear=True)
                if post_step:
                    raw = f"{raw}\n{post_step}" if raw else post_step

            if re.search(r"(?<!Deleted\s)(?:breakpoint|watchpoint)\s+\d+\b", raw, re.IGNORECASE):
                self.has_active_breakpoints = True
            elif re.match(r"^\s*(?:delete(?:\s+breakpoints)?|d)\s*$", command):
                self.has_active_breakpoints = False
                if hasattr(self.gdb, "active_breakpoints"):
                    self.gdb.active_breakpoints.clear()
            elif hasattr(self.gdb, "active_breakpoints") and self.gdb.active_breakpoints:
                self.has_active_breakpoints = True

            if re.match(r"^\s*(?:px4_reset|mon(?:itor)?\s+reset)\b", command):
                self.gdb.last_stop_event = None

            logs = self.gdb.read_logs(clear=True)
            err = self.gdb.last_error
            text = clean_output(raw, max_lines=max_lines)
            result = {
                "command": command,
                "output": text,
                "target_state": "offline" if self.is_offline else ("halted" if self.gdb.interrupted else "running"),
            }
            if err:
                result["error"] = clean_output(err, max_lines=20)
            if logs and err:
                result["gdb_log"] = clean_output(logs, max_lines=30)
            return result

    def current_stop_summary(self) -> dict:
        """Captures concise current PC, frame, source line, and last stop reason when halted."""
        with self._lock:
            if self.is_running:
                return {"state": "running"}
            summary: dict = {
                "state": "offline" if self.is_offline else "halted",
            }
            if self.gdb.last_stop_event:
                ev = _decode_mi_mojibake(self.gdb.last_stop_event)
                for key in ("reason", "bkptno", "signal-name", "signal-meaning", "frame"):
                    if key in ev:
                        summary[key] = ev[key]
            frame_txt = self.gdb.execute("frame", timeout=2.0, to_string=True) or ""
            cleaned_frame = clean_output(frame_txt, max_lines=10)
            summary["frame_text"] = cleaned_frame
            if "frame" not in summary and cleaned_frame:
                first_ln = cleaned_frame.splitlines()[0].strip()
                m_f = re.match(r"^#\d+\s+(?:(0x[0-9a-fA-F]+)\s+in\s+)?([^\s(]+)", first_ln)
                if m_f:
                    addr_str, func_str = m_f.group(1), m_f.group(2)
                    if not addr_str:
                        pc_now = self._read_pc()
                        if pc_now is not None:
                            addr_str = f"{pc_now:#010x}"
                    frame_dict: dict[str, str] = {"func": func_str}
                    if addr_str:
                        frame_dict["addr"] = addr_str
                    summary["frame"] = frame_dict
            return summary

    def _close_nsh_locked(self):
        if self._telnet_nsh is not None:
            # Only send `exit\r\n` if MCU is not halted
            with contextlib.suppress(Exception):
                self._telnet_nsh.close(graceful_exit=self.is_running)
            self._telnet_nsh = None
        with contextlib.suppress(Exception):
            self._exit_stack.close()
        self._exit_stack = ExitStack()
        self.nsh = None
        self.nsh_port = None
        self.nsh_bg_command = None
        self.nsh_pending_chunks = []

    def _is_same_nsh_port(self, port: str) -> bool:
        """Returns True if `port` refers to the currently configured/pending NSH port rather than a new port."""
        known: set[str] = set()
        for val in (
            self.nsh_port,
            self.nsh_pending_port,
            (self.nsh_port_identity or {}).get("requested_port"),
            (self.nsh_port_identity or {}).get("resolved_device"),
            (self.nsh_port_identity or {}).get("by_id_path"),
        ):
            if val:
                known.add(str(val))
                if str(val).startswith("/dev/"):
                    with contextlib.suppress(OSError):
                        if Path(str(val)).exists():
                            known.add(str(Path(str(val)).resolve()))
        candidates = {port}
        if port.startswith("/dev/"):
            with contextlib.suppress(OSError):
                if Path(port).exists():
                    candidates.add(str(Path(port).resolve()))
        return bool(known & candidates)

    def connect_nsh(self, port: str, baudrate: int = 57600, _reuse_prev_identity: bool = False):
        with self._nsh_lock:
            telnet_ep = parse_telnet_endpoint(port)
            canonical_port = _format_telnet_url(telnet_ep[0], telnet_ep[1]) if telnet_ep else port
            nsh_alive = bool(self.nsh is not None and getattr(self.nsh, "connected", True))
            if (
                self.nsh is not None
                and self.nsh_port == canonical_port
                and (telnet_ep is not None or self.nsh_baudrate == baudrate)
            ):
                if nsh_alive or (self._telnet_nsh is not None and not self.is_running):
                    self.nsh_pending_port = None
                    self.nsh_last_error = None
                    return

            prev_identity = (
                self.nsh_port_identity
                if (_reuse_prev_identity or self._is_same_nsh_port(port))
                else None
            )
            self._close_nsh_locked()
            self.nsh_baudrate = baudrate
            if telnet_ep is not None:
                host, tcp_port = telnet_ep
                # Only open TCP socket immediately if target MCU is running; if halted, defer
                # TCP handshake until `target_continue` / `target_flash` resumes the MCU!
                client = TelnetNshClient(
                    host,
                    port=tcp_port,
                    connect_immediately=self.is_running,
                )
                self._telnet_nsh = client
                self.nsh = client
                self.nsh_port = canonical_port
                self.nsh_port_identity = None
            else:
                new_identity = inspect_serial_port_identity(port)
                if prev_identity and not new_identity.get("vid_pid"):
                    identity = dict(prev_identity)
                    identity["resolved_device"] = new_identity.get("resolved_device") or port
                    if new_identity.get("by_id_path"):
                        identity["by_id_path"] = new_identity["by_id_path"]
                else:
                    identity = new_identity
                actual_port = resolve_reconnected_serial_port(identity, fallback_port=port) or port
                nsh_obj = self._exit_stack.enter_context(
                    emdbg_serial.nsh(actual_port, baudrate=baudrate, sync_on_open=self.is_running)
                )
                # Refresh identity once open only if we didn't already have USB identity metadata
                if not identity.get("vid_pid"):
                    refreshed = inspect_serial_port_identity(actual_port)
                    if refreshed.get("vid_pid"):
                        refreshed["requested_port"] = identity.get("requested_port") or port
                        identity = refreshed
                identity["resolved_device"] = actual_port
                self.nsh = nsh_obj
                self.nsh_port = actual_port
                self.nsh_port_identity = identity
            self.nsh_pending_port = None
            self.nsh_last_error = None

    def release_target_usb_nsh_before_reset(self):
        """
        Closes any open target-MCU USB CDC-ACM file descriptor BEFORE resetting/flashing
        the MCU so Linux `cdc_acm` releases minor `N` (`/dev/ttyACMN`) cleanly instead of
        allocating `/dev/ttyACM(N+1)` upon USB re-enumeration.
        """
        with self._nsh_lock:
            self.nsh_bg_command = None
            self.nsh_pending_chunks = []
            if self._telnet_nsh is not None or self.nsh is None:
                return
            is_usb_cdc = bool((self.nsh_port_identity or {}).get("is_target_usb_cdc"))
            is_dead = not bool(getattr(self.nsh, "connected", True))
            if is_usb_cdc or is_dead:
                saved_id = self.nsh_port_identity
                pending = (saved_id or {}).get("by_id_path") or (saved_id or {}).get("requested_port") or self.nsh_port
                self._close_nsh_locked()
                self.nsh_port_identity = saved_id
                self.nsh_pending_port = pending

    def notify_target_rebooted(self):
        """
        Marks that a soft reboot command (`reboot` / `reboot -b`) reset the target MCU,
        immediately releasing stale Telnet or target USB CDC-ACM handles for clean reconnect.
        """
        with self._nsh_lock:
            self.last_reset_time = time.monotonic()
            self.nsh_bg_command = None
            self.nsh_pending_chunks = []
            if self._telnet_nsh is not None:
                with contextlib.suppress(Exception):
                    self._telnet_nsh.close(graceful_exit=False)
            elif self.nsh is not None:
                is_usb_cdc = bool((self.nsh_port_identity or {}).get("is_target_usb_cdc"))
                is_dead = not bool(getattr(self.nsh, "connected", True))
                if is_usb_cdc or is_dead:
                    saved_id = self.nsh_port_identity
                    pending = (saved_id or {}).get("by_id_path") or (saved_id or {}).get("requested_port") or self.nsh_port
                    self._close_nsh_locked()
                    self.nsh_port_identity = saved_id
                    self.nsh_pending_port = pending
                else:
                    with contextlib.suppress(Exception):
                        self.nsh.clear()
                    if hasattr(self.nsh, "_prompt_synced"):
                        self.nsh._prompt_synced = False

    def ensure_nsh_ready(self, port: str | None = None, baudrate: int = 57600, wait_budget: float = 4.0):
        """
        Ensures `self.nsh` is alive and connected, transparently waiting for post-reset /
        post-flash USB CDC-ACM re-enumeration (and udev permission settling) if needed.
        """
        with self._nsh_lock:
            # If caller explicitly passed a DIFFERENT port, switch directly without reusing old port's USB identity!
            explicit_port_switch = bool(port is not None and not self._is_same_nsh_port(port))
            if explicit_port_switch:
                self.nsh_port_identity = None
                self.nsh_pending_port = None

            # Detect dead serial ReaderThread (e.g. external board reset or USB unplug/replug)
            if self.nsh is not None and self._telnet_nsh is None and not getattr(self.nsh, "connected", True):
                saved_id = self.nsh_port_identity
                pending = (saved_id or {}).get("by_id_path") or (saved_id or {}).get("requested_port") or self.nsh_port
                self._close_nsh_locked()
                self.nsh_port_identity = saved_id
                self.nsh_pending_port = pending

            target_port = port or (self.nsh_pending_port if self.nsh is None else None)
            if (
                not target_port
                and self._telnet_nsh is not None
                and not self._telnet_nsh.connected
                and self.is_running
                and self.nsh_port
            ):
                target_port = self.nsh_port
            if not target_port:
                return

            use_baud = baudrate if port else self.nsh_baudrate
            if parse_telnet_endpoint(target_port) is not None:
                self.connect_nsh(target_port, baudrate=use_baud)
                return

            active_identity = None if explicit_port_switch else self.nsh_port_identity

            # Serial / USB CDC-ACM: if we recently reset/flashed/rebooted, wait briefly for Linux USB
            # hub disconnect teardown (~0.8s) before polling for the newly re-enumerated device node!
            retry_window = 0.0
            if not explicit_port_switch and self.last_reset_time > 0:
                since_rst = time.monotonic() - self.last_reset_time
                if (
                    since_rst < 0.8
                    and (active_identity or {}).get("is_target_usb_cdc")
                    and str(target_port).startswith(("/dev/ttyACM", "/dev/serial/"))
                ):
                    time.sleep(0.8 - since_rst)
                    since_rst = time.monotonic() - self.last_reset_time
                if since_rst < 15.0:
                    retry_window = max(wait_budget, (15.0 - since_rst) + 1.5)
            elif (active_identity or {}).get("is_target_usb_cdc"):
                retry_window = min(wait_budget, 2.0)

            deadline = time.monotonic() + max(0.0, retry_window)
            has_unique_usb_id = bool(
                active_identity
                and (active_identity.get("serial") or active_identity.get("by_id_path"))
            )
            has_vid_pid_only = bool(
                active_identity and not has_unique_usb_id and active_identity.get("vid_pid")
            )
            last_exc: Exception | None = None
            while True:
                at_deadline = time.monotonic() >= deadline
                resolved = resolve_reconnected_serial_port(
                    active_identity,
                    fallback_port=target_port,
                    allow_raw_fallback=(not has_unique_usb_id) and ((not has_vid_pid_only) or at_deadline),
                )
                if resolved is not None:
                    try:
                        self.connect_nsh(
                            resolved,
                            baudrate=use_baud,
                            _reuse_prev_identity=(not explicit_port_switch),
                        )
                        return
                    except Exception as exc:
                        last_exc = exc
                if at_deadline:
                    break
                time.sleep(0.25)

            if last_exc is not None:
                raise last_exc
            if has_unique_usb_id:
                desc_id = (active_identity or {}).get("by_id_path") or f"serial={(active_identity or {}).get('serial')}"
                raise RuntimeError(
                    f"Target USB serial device ({desc_id}) has not re-enumerated yet; "
                    "refusing to substitute another serial device."
                )
            self.connect_nsh(target_port, baudrate=use_baud)

    def ensure_plugins_loaded(self, svd: Path | None = None) -> list[str]:
        """
        Verifies that `cortex_m.gdb` (`px4_reset`) and `remote/px4.py` (`px4_tasks`)
        are registered in GDB, self-healing via explicit MI `source` if `-ex` startup
        chain skipped them for any reason.
        """
        import sys as _sys
        notes: list[str] = []
        debug_dir = Path(__file__).resolve().parents[1] / "debug"

        with self._lock:
            chk_reset = self.gdb.execute("help px4_reset", timeout=2.0, to_string=True) or ""
            if self.gdb.last_error or "Undefined command" in chk_reset:
                self.gdb.execute(f"source {debug_dir / 'data/orbuculum.gdb'}", timeout=3.0, to_string=True)
                self.gdb.execute(f"source {debug_dir / 'data/cortex_m.gdb'}", timeout=3.0, to_string=True)
                backend_gdb = debug_dir / f"data/{self.backend.name}.gdb"
                if backend_gdb.is_file():
                    self.gdb.execute(f"source {backend_gdb}", timeout=3.0, to_string=True)
                notes.append("Reloaded cortex_m.gdb macros via MI fallback.")

            chk_px4 = self.gdb.execute("help px4_tasks", timeout=2.0, to_string=True) or ""
            if self.gdb.last_error or "Undefined command" in chk_px4:
                self.gdb.execute(
                    f"python import sys; "
                    f"({json.dumps(str(debug_dir))} not in sys.path) and sys.path.append({json.dumps(str(debug_dir))})",
                    timeout=3.0, to_string=True,
                )
                for p in _sys.path:
                    if "-packages" in p:
                        self.gdb.execute(
                            f"python import sys; ({json.dumps(str(p))} not in sys.path) and sys.path.append({json.dumps(str(p))})",
                            timeout=2.0, to_string=True,
                        )
                if svd:
                    self.gdb.execute(
                        f"python import px4; px4._SVD_FILE={json.dumps(str(svd))}",
                        timeout=3.0, to_string=True,
                    )
                src_out = self.gdb.execute(f"source {debug_dir / 'remote/px4.py'}", timeout=5.0, to_string=True) or ""
                if src_out and ("Traceback" in src_out) or self.gdb.last_error:
                    notes.append(f"Warning loading px4.py: {self.gdb.last_error or clean_output(src_out, 15)}")
                else:
                    if self.board_mode == "generic":
                        self.gdb.execute(
                            f"python px4._IS_OFFLINE = {'True' if self.is_offline else 'False'}; "
                            "px4._TARGET = None; px4.data.set_custom_pinout(None)",
                            timeout=2.0, to_string=True,
                        )
                    else:
                        self.gdb.execute(
                            f"python px4._IS_OFFLINE = {'True' if self.is_offline else 'False'}; "
                            f"px4._TARGET = {json.dumps(self.board_mode)}",
                            timeout=2.0, to_string=True,
                        )
                    notes.append("Reloaded remote/px4.py plugins via MI fallback.")
        return notes

    def _read_pc(self) -> int | None:
        raw = self.gdb.execute("print/x $pc", timeout=2.0, to_string=True) or ""
        if m := re.search(r"=\s*(0x[0-9a-fA-F]+)", raw):
            return int(m.group(1), 16)
        return None

    def reset_target(self, halt: bool = True) -> str:
        """
        Reliably resets the target MCU, falling back to `monitor reset halt` / `monitor reset 2`
        if `px4_reset` fails, flushes GDB's register cache (`flushregs`), guards against
        GDB's `load` leaving `$pc` on an STM32 vector-table MSP slot (e.g. `0x08020000`),
        re-arms `DBGMCU` freeze & fault catch, and optionally resumes execution.
        """
        if self.is_offline:
            raise RuntimeError("Cannot reset an offline coredump session.")

        with self._lock:
            # Proactively release target-MCU USB CDC-ACM fd BEFORE hardware reset so Linux
            # `cdc_acm` frees `/dev/ttyACMN` instead of drifting to `/dev/ttyACM(N+1)`!
            self.release_target_usb_nsh_before_reset()
            self.gdb.interrupt_and_wait()
            out = self.gdb.execute("px4_reset", timeout=5.0, to_string=True) or ""
            px4_reset_failed = bool(
                self.gdb.last_error
                or "Undefined command" in out
                or "Error:" in out
            )

            if px4_reset_failed:
                # Explicit backend-level fallback
                if self.backend.name == "jlink":
                    fb1 = self.gdb.execute("monitor reset 2", timeout=5.0, to_string=True) or ""
                    fb2 = self.gdb.execute("monitor halt", timeout=3.0, to_string=True) or ""
                    out = f"{fb1}\n{fb2}".strip()
                else:
                    out = self.gdb.execute("monitor reset halt", timeout=5.0, to_string=True) or ""
                if self.gdb.last_error or "Error:" in out:
                    raise RuntimeError(
                        f"Hardware reset failed ({self.backend.name}): {self.gdb.last_error or clean_output(out, 20)}"
                    )
                # Arm Cortex-M DEMCR vector catch directly
                self.gdb.execute("set *(unsigned int *)0xE000EDFC |= 0x07f0", timeout=2.0, to_string=True)

            # Flush GDB client register cache and clear any pre-reset `*stopped` MI event so
            # `$pc`, `$msp`, and `current_stop_summary()` reflect post-reset silicon state!
            self.gdb.execute("flushregs", timeout=2.0, to_string=True)
            self.gdb.last_stop_event = None

            # Guard against GDB `load` setting `$pc` to ELF ENTRY(_vectors) (e.g. 0x08020000),
            # where word 0 is Initial MSP (`0x2000xxxx`/`0x2400xxxx`) rather than Thumb code!
            pc_val = self._read_pc()
            if pc_val is not None and 0x0800_0000 <= pc_val < 0x0840_0000 and (pc_val & 0x1FF) == 0:
                first_word = self._read_uint32(pc_val)
                if first_word is not None and 0x1000_0000 <= (first_word & 0xFFFF_FFF0) <= 0x3900_0000:
                    # `$pc` is pointing at a vector table MSP slot instead of Reset_Handler!
                    # Prefer Bootloader reset vector at 0x08000000 if valid, else current vector table.
                    boot_msp = self._read_uint32(0x0800_0000)
                    boot_rst = self._read_uint32(0x0800_0004)
                    if (
                        boot_msp is not None
                        and boot_rst is not None
                        and 0x1000_0000 <= (boot_msp & 0xFFFF_FFF0) <= 0x3900_0000
                        and 0x0800_0000 <= boot_rst < 0x0840_0000
                    ):
                        vec_msp, vec_rst = boot_msp, boot_rst
                    else:
                        vec_msp = first_word
                        vec_rst = self._read_uint32(pc_val + 4) or pc_val
                    self.gdb.execute(f"set $msp = {vec_msp:#x}", timeout=2.0, to_string=True)
                    self.gdb.execute(f"set $sp = {vec_msp:#x}", timeout=2.0, to_string=True)
                    self.gdb.execute(f"set $pc = {(vec_rst & ~1):#x}", timeout=2.0, to_string=True)
                    self.gdb.execute("set $xpsr = ($xpsr | 0x01000000)", timeout=2.0, to_string=True)

            for cmd in self.mcu_profile.dbgmcu_freeze_cmds:
                self.gdb.execute(cmd, timeout=2.0, to_string=True)

            self.last_reset_time = time.monotonic()
            with self._nsh_lock:
                self.nsh_bg_command = None
                self.nsh_pending_chunks = []
                if self._telnet_nsh is not None:
                    # Hardware reset wipes the MCU's lwIP/NuttX TCP stack without sending FIN/RST;
                    # drop the stale half-open socket now so the next `nsh_command` reconnects cleanly!
                    with contextlib.suppress(Exception):
                        self._telnet_nsh.close(graceful_exit=False)
                elif self.nsh is not None:
                    self.nsh.clear()
                    if hasattr(self.nsh, "_prompt_synced"):
                        self.nsh._prompt_synced = False

            if not halt:
                resumed = self.gdb.continue_nowait()
                if not resumed or self.gdb.last_error:
                    raise RuntimeError(
                        "Target reset succeeded, but GDB failed to resume execution: "
                        f"{self.gdb.last_error or 'target remained halted'}"
                    )

            return clean_output(out, max_lines=25)

    def _read_uint32(self, address: int) -> int | None:
        raw = self.gdb.execute(f"x/1wx {address:#x}", timeout=2.0, to_string=True) or ""
        if m := re.search(r":\s*(0x[0-9a-fA-F]+)", raw):
            return int(m.group(1), 16)
        return None

    def _read_reg_hex(self, reg_name: str) -> int | None:
        raw = self.gdb.execute(f"print/x ${reg_name}", timeout=2.0, to_string=True) or ""
        if m := re.search(r"=\s*(0x[0-9a-fA-F]+)", raw):
            return int(m.group(1), 16)
        return None

    def _detect_cpu_freq_hz_locked(self, explicit_hz: int | None = None) -> tuple[int, str]:
        if explicit_hz is not None:
            if explicit_hz <= 0:
                raise ValueError("`cpu_freq_hz` must be a positive frequency in Hz.")
            return int(explicit_hz), "explicit"
        for sym in ("SystemCoreClock", "g_system_core_clock"):
            out = self.gdb.execute(f"print/u {sym}", timeout=1.5, to_string=True) or ""
            if not self.gdb.last_error:
                if m := re.search(r"=\s*(\d+)", out):
                    hz = int(m.group(1))
                    if 1_000_000 <= hz <= 1_200_000_000:
                        return hz, sym
        return int(self.mcu_profile.default_fcpu_hz), f"mcu_profile({self.mcu_profile.name})"

    def _enable_dwt_cyccnt_locked(self) -> tuple[int, int]:
        """Enable `CoreDebug->DEMCR.TRCENA`, unlock `DWT->LAR`, and assert `DWT->CTRL.CYCCNTENA`."""
        dwt_ctrl = self._read_uint32(0xE000_1000)
        if dwt_ctrl is not None and (dwt_ctrl & (1 << 25)):
            raise RuntimeError("Target Cortex-M DWT reports NOCYCCNT=1 (hardware cycle counter not implemented).")
        self.gdb.execute("set *(unsigned int *)0xE000EDFC |= 0x01000000", timeout=2.0, to_string=True)
        # Unlock CoreSight DWT LAR on Cortex-M7 (harmless RAZ/WI on Cortex-M3/M4)
        self.gdb.execute("set *(unsigned int *)0xE0001FB0 = 0xC5ACCE55", timeout=2.0, to_string=True)
        self.gdb.execute("set *(unsigned int *)0xE0001000 |= 0x00000001", timeout=2.0, to_string=True)
        ctrl_after = self._read_uint32(0xE000_1000)
        cyccnt = self._read_uint32(0xE000_1004)
        if ctrl_after is None or (ctrl_after & 1) == 0 or cyccnt is None:
            raise RuntimeError("Failed to enable Cortex-M DWT->CTRL.CYCCNTENA (0xE0001000).")
        return ctrl_after, cyccnt

    def _resolve_primary_symbol_address_locked(self, spec: str, *, is_code: bool = True) -> int | None:
        """
        Resolves a symbol or `file:line` via GDB Python prioritizing the primary
        `symbol-file` (`self.elf_path` / `gdb.progspaces()[0].filename` / non-bootloader
        objfiles) over auxiliary `add-symbol-file` `bootloader.elf` symbol tables.
        """
        primary_hint = str(self.elf_path) if self.elf_path else None
        py_body = (
            "import gdb, os\n"
            f"_spec = {json.dumps(spec)}\n"
            f"_prim = {json.dumps(primary_hint)}\n"
            f"_is_code = {'True' if is_code else 'False'}\n"
            "_addr = None\n"
            "try:\n"
            "    import px4.utils as _pu\n"
            "    _addr = _pu.resolve_symbol_address(gdb, _spec, primary_elf=_prim, is_code=_is_code)\n"
            "except Exception:\n"
            "    try:\n"
            "        _ps = gdb.progspaces()[0] if gdb.progspaces() else None\n"
            "        _pf = _prim or (getattr(_ps, 'filename', None) or getattr(_ps, 'symbol_file', None) if _ps else None)\n"
            "        _pr = os.path.realpath(str(_pf)) if _pf else None\n"
            "        def _rk(_f):\n"
            "            if not _f: return 1\n"
            "            _fr = os.path.realpath(str(_f))\n"
            "            if _pr and _fr == _pr: return 0\n"
            "            return 2 if 'bootloader' in os.path.basename(_fr).lower() else 1\n"
            "        _objs = sorted(list(gdb.objfiles() or []), key=lambda o: _rk(getattr(o, 'filename', None)))\n"
            "        _q = _spec[:-2].strip() if _spec.endswith('()') else _spec\n"
            "        for _o in _objs:\n"
            "            for _nm in ((_spec, _q) if _q != _spec else (_spec,)):\n"
            "                for _at in ('lookup_global_symbol', 'lookup_static_symbol'):\n"
            "                    _fn = getattr(_o, _at, None)\n"
            "                    _sy = _fn(_nm) if callable(_fn) else None\n"
            "                    if _sy is not None:\n"
            "                        _v = _sy.value()\n"
            "                        _a = int(_v.address) if _v.address is not None else int(_v)\n"
            "                        if _a:\n"
            "                            _addr = (_a & ~1) if _is_code else _a\n"
            "                            break\n"
            "                if _addr is not None: break\n"
            "            if _addr is not None: break\n"
            "    except Exception:\n"
            "        _addr = None\n"
            "if _addr is not None:\n"
            "    print(f'__PRIMARY_ADDR__:0x{_addr:x}')\n"
        )
        out = self.gdb.execute(f"python exec({json.dumps(py_body)})", timeout=3.0, to_string=True) or ""
        if not self.gdb.last_error:
            if m := re.search(r"__PRIMARY_ADDR__:(0x[0-9a-fA-F]+)", out):
                return int(m.group(1), 16)
        return None

    def _resolve_code_address_locked(self, spec: str) -> int:
        """
        Resolve a C/C++ function, `file:line`, `*0x...`, or hex address to an instruction
        address (`& ~1`), prioritizing the primary firmware `symbol-file` over auxiliary
        `bootloader.elf` symbol tables when duplicate C symbols (`sched_lock`, `nxsem_post`,
        `irq_dispatch`, etc.) exist in both ELFs.
        """
        s = spec.strip()
        if s.startswith("*"):
            s = s[1:].strip()
        if re.fullmatch(r"0x[0-9a-fA-F]+", s):
            return int(s, 16) & ~1

        # 1. Primary-objfile-aware GDB Python lookup (resolves duplicate main-ELF vs
        #    `bootloader.elf` symbols AND `file:line` specs accurately even after
        #    `target_flash` or while halted inside bootloader Flash!).
        is_line_spec = bool(re.search(r":\d+$", s))
        if is_line_spec or re.fullmatch(r"[A-Za-z_~][\w:~<>(), *&]*", s):
            prim_addr = self._resolve_primary_symbol_address_locked(s, is_code=True)
            if prim_addr is not None:
                return prim_addr & ~1

        # 2. `file.cpp:123` line spec fallback (matching both normal statements
        #    `starts at address 0x...` and inlined calls `is at address 0x... but contains no code`).
        if is_line_spec:
            ln_out = self.gdb.execute(f"info line {s}", timeout=3.0, to_string=True) or ""
            if not self.gdb.last_error:
                if m_ln := re.search(r"(?:starts|is) at address\s+(0x[0-9a-fA-F]+)", ln_out):
                    return int(m_ln.group(1), 16) & ~1

        # 3. Prefer `info address` before `&(...)` so non-static C++ member functions
        #    (e.g. `px4::WorkQueue::Run`, where `&Class::method` is a pointer-to-member) resolve directly!
        for prefix in ("", "with language c++ -- "):
            info_out = self.gdb.execute(f"{prefix}info address {s}", timeout=3.0, to_string=True) or ""
            if not self.gdb.last_error:
                if m := re.search(r"at (?:address )?(0x[0-9a-fA-F]+)", info_out):
                    return int(m.group(1), 16) & ~1

        for prefix in ("", "with language c++ -- "):
            out = self.gdb.execute(f"{prefix}print/x &({s})", timeout=3.0, to_string=True) or ""
            if not self.gdb.last_error:
                if m := re.search(r"=\s*(0x[0-9a-fA-F]+)", out):
                    return int(m.group(1), 16) & ~1

        raise ValueError(f"Unable to resolve target code address for {spec!r}: {self.gdb.last_error or 'symbol not found'}")

    def _find_isr_epilogue_addresses_locked(self, entry_addr: int) -> list[int]:
        """Find return instructions (`bx lr` / `pop {..., pc}`) when profiling a direct `EXC_RETURN` ISR."""
        dis_out = self.gdb.execute(f"disassemble {entry_addr:#x}", timeout=3.0, to_string=True) or ""
        exits: list[int] = []
        for ln in dis_out.splitlines():
            if m := re.match(r"^\s*(?:=>\s*)?(0x[0-9a-fA-F]+)\s*<[^>]+>:\s*(.+)$", ln):
                addr = int(m.group(1), 16) & ~1
                insn = m.group(2).strip().lower()
                if re.match(r"^bx(?:\.[nw])?\s+lr\b", insn) or (
                    re.match(r"^(?:pop|ldm[a-z.]*)\b", insn) and re.search(r"\bpc\b", insn)
                ):
                    exits.append(addr)
        return exits[:3]

    def _insert_temp_addr_bp_locked(self, addr: int) -> int:
        """Insert a hardware (or fallback software) breakpoint at `*addr` and return its GDB breakpoint ID."""
        for kw in ("hbreak", "break"):
            out = self.gdb.execute(f"{kw} *{addr:#x}", timeout=3.0, to_string=True) or ""
            if not self.gdb.last_error:
                if m := re.search(r"(?<!Deleted\s)breakpoint\s+(\d+)\b", out, re.IGNORECASE):
                    self.has_active_breakpoints = True
                    return int(m.group(1))
        raise RuntimeError(
            f"Failed to insert hardware/software breakpoint at {addr:#010x}: "
            f"{self.gdb.last_error or 'no free FPB comparator'}"
        )

    def profile_dwt_cycles(
        self,
        action: str,
        target: str | None = None,
        end_target: str | None = None,
        cpu_freq_hz: int | None = None,
        window_ms: float | None = None,
        samples: int = 1,
        timeout: float = 5.0,
        auto_interrupt: bool = True,
    ) -> dict:
        """
        ARM Cortex-M `DWT->CYCCNT` single-cycle hardware profiler:
        - `dwt_enable`: Enable `DEMCR.TRCENA` + `DWT->CTRL.CYCCNTENA` and return current `CYCCNT`.
        - `dwt_read`: Non-intrusively read `DWT->CYCCNT` (or measure live cycles over `window_ms`).
        - `dwt_measure_function`: Measure exact CPU cycles & µs/ns from `target` entry to return (`$lr` or ISR epilogue).
        - `dwt_measure_between`: Measure exact CPU cycles & µs/ns between `target` and `end_target`.
        """
        if action not in ("dwt_enable", "dwt_read", "dwt_measure_function", "dwt_measure_between"):
            raise ValueError(f"Unsupported DWT action: {action!r}")

        if self.is_offline:
            if action != "dwt_read":
                raise RuntimeError(f"`{action}` requires a live hardware target (current session is offline coredump).")
            with self._lock:
                f_hz, f_src = self._detect_cpu_freq_hz_locked(cpu_freq_hz)
                ctrl = self._read_uint32(0xE000_1000)
                cyc = self._read_uint32(0xE000_1004)
                return {
                    "action": action,
                    "offline": True,
                    "cpu_freq_hz": f_hz,
                    "cpu_freq_source": f_src,
                    "ns_per_cycle": round(1e9 / f_hz, 4),
                    "dwt_ctrl": f"{ctrl:#010x}" if ctrl is not None else None,
                    "cyccnt": cyc,
                }

        if action in ("dwt_enable", "dwt_read"):
            if window_ms is not None and (window_ms <= 0 or window_ms > 30_000):
                raise ValueError("`window_ms` must be between 0 and 30000 ms.")
            with self._lock:
                with self.paused_scope(auto_interrupt=auto_interrupt):
                    f_hz, f_src = self._detect_cpu_freq_hz_locked(cpu_freq_hz)
                    ctrl, cyc0 = self._enable_dwt_cyccnt_locked()

                res: dict = {
                    "action": action,
                    "cyccnt_enabled": bool(ctrl & 1),
                    "dwt_ctrl": f"{ctrl:#010x}",
                    "cyccnt": cyc0,
                    "cpu_freq_hz": f_hz,
                    "cpu_freq_source": f_src,
                    "ns_per_cycle": round(1e9 / f_hz, 4),
                }
                if action == "dwt_read" and window_ms:
                    if not self.is_running:
                        raise RuntimeError(
                            "`window_ms` wall-clock sampling requires the target MCU to be running "
                            "(call `target_continue` first, or omit `window_ms` for an instant snapshot)."
                        )
                    t_host0 = time.monotonic()
                    time.sleep(window_ms / 1000.0)
                    with self.paused_scope(auto_interrupt=True):
                        cyc1 = self._read_uint32(0xE000_1004)
                    dt_host = max(1e-6, time.monotonic() - t_host0)
                    if cyc1 is not None:
                        delta = (cyc1 - cyc0) & 0xFFFF_FFFF
                        res["cyccnt_start"] = cyc0
                        res["cyccnt_end"] = cyc1
                        res["delta_cycles"] = delta
                        res["elapsed_us"] = round(delta * 1e6 / f_hz, 3)
                        res["observed_mhz_approx"] = round((delta / dt_host) / 1e6, 2)
                return res

        # Point-to-point cycle measurement (`dwt_measure_function` / `dwt_measure_between`)
        if not target:
            raise ValueError(f"`target` function/symbol/address is required for `{action}`.")
        if action == "dwt_measure_between" and not end_target:
            raise ValueError("`end_target` function/symbol/address is required for `dwt_measure_between`.")
        if samples < 1 or samples > 32:
            raise ValueError("`samples` must be between 1 and 32.")
        if timeout <= 0 or timeout > 60:
            raise ValueError("`timeout` must be between 0 and 60 seconds.")

        with self._lock:
            was_running = self.is_running
            if was_running:
                self.gdb.interrupt_and_wait()

            temp_bps: list[int] = []
            measurements: list[dict] = []
            unexpected_stop = False
            try:
                f_hz, f_src = self._detect_cpu_freq_hz_locked(cpu_freq_hz)
                self._enable_dwt_cyccnt_locked()
                start_addr = self._resolve_code_address_locked(target)
                fixed_end_addr = (
                    self._resolve_code_address_locked(end_target)
                    if (action == "dwt_measure_between" and end_target)
                    else None
                )
                if fixed_end_addr is not None and fixed_end_addr == start_addr:
                    raise ValueError(f"`target` and `end_target` resolved to the same address ({start_addr:#010x}).")

                for s_idx in range(samples):
                    pc_now = self._read_pc()
                    if pc_now is None or (pc_now & ~1) != start_addr or s_idx > 0:
                        start_bp = self._insert_temp_addr_bp_locked(start_addr)
                        temp_bps.append(start_bp)
                        self.gdb._stop_event.clear()
                        if not self.gdb.continue_nowait():
                            raise RuntimeError(
                                f"Failed to resume target while waiting for start point {start_addr:#010x}: "
                                f"{self.gdb.last_error or 'continue failed'}"
                            )
                        if not self.gdb.wait_for_stop(timeout=timeout):
                            self.gdb.interrupt_and_wait()
                            raise RuntimeError(
                                f"Timed out after {timeout:.1f}s waiting for start point {target!r} ({start_addr:#010x}) "
                                f"on sample #{s_idx + 1}."
                            )
                        self.gdb.execute(f"delete {start_bp}", timeout=2.0, to_string=True)
                        temp_bps.remove(start_bp)
                        hit_pc = self._read_pc()
                        stop_reason = (self.gdb.last_stop_event or {}).get("reason")
                        if stop_reason in ("signal-received", "resume-aborted") or (
                            hit_pc is not None and (hit_pc & ~1) != start_addr
                        ):
                            unexpected_stop = True
                            raise RuntimeError(
                                f"Target stopped unexpectedly before reaching start point {target!r} "
                                f"({start_addr:#010x}): {self.current_stop_summary()}"
                            )

                    # Determine exit address(es) BEFORE reading `c0` so GDB symbol/disassembly overhead is excluded!
                    if fixed_end_addr is not None:
                        exit_addrs = [fixed_end_addr]
                    else:
                        lr_val = self._read_reg_hex("lr")
                        if lr_val is None or lr_val == 0:
                            raise RuntimeError(f"Cannot determine return address (`$lr`={lr_val}) at {start_addr:#010x}.")
                        if (lr_val & 0xF000_0000) == 0xF000_0000:
                            # Direct hardware VTOR ISR (`$lr` is `EXC_RETURN` 0xFFFFFFxx)
                            exit_addrs = self._find_isr_epilogue_addresses_locked(start_addr)
                            if not exit_addrs:
                                raise RuntimeError(
                                    f"`$lr`={lr_val:#010x} is an ARM EXC_RETURN value and no `bx lr` / `pop {{.., pc}}` "
                                    f"epilogue was found in {target!r}; use `dwt_measure_between` with an explicit `end_target`."
                                )
                        else:
                            exit_addrs = [lr_val & ~1]

                    exit_bps: list[int] = []
                    for ea in exit_addrs:
                        ebp = self._insert_temp_addr_bp_locked(ea)
                        exit_bps.append(ebp)
                        temp_bps.append(ebp)

                    c0 = self._read_uint32(0xE000_1004)
                    if c0 is None:
                        raise RuntimeError("Failed to read DWT->CYCCNT at start point.")

                    self.gdb._stop_event.clear()
                    if not self.gdb.continue_nowait():
                        raise RuntimeError(
                            f"Failed to resume target toward end point {[hex(a) for a in exit_addrs]}: "
                            f"{self.gdb.last_error or 'continue failed'}"
                        )
                    if not self.gdb.wait_for_stop(timeout=timeout):
                        self.gdb.interrupt_and_wait()
                        raise RuntimeError(
                            f"Timed out after {timeout:.1f}s waiting for end point "
                            f"({end_target or 'function return'} @ {[hex(a) for a in exit_addrs]}) on sample #{s_idx + 1}."
                        )

                    c1 = self._read_uint32(0xE000_1004)
                    stop_pc = self._read_pc()
                    stop_reason = (self.gdb.last_stop_event or {}).get("reason")
                    for ebp in exit_bps:
                        self.gdb.execute(f"delete {ebp}", timeout=2.0, to_string=True)
                        if ebp in temp_bps:
                            temp_bps.remove(ebp)

                    if stop_reason in ("signal-received", "resume-aborted") or (
                        stop_pc is not None and (stop_pc & ~1) not in exit_addrs
                    ):
                        unexpected_stop = True
                        raise RuntimeError(
                            f"Target stopped unexpectedly before reaching end point "
                            f"{[hex(a) for a in exit_addrs]}: {self.current_stop_summary()}"
                        )

                    if c1 is None:
                        raise RuntimeError("Failed to read DWT->CYCCNT at end point.")
                    delta = (c1 - c0) & 0xFFFF_FFFF
                    measurements.append({
                        "sample": s_idx + 1,
                        "cycles": delta,
                        "duration_us": round(delta * 1e6 / f_hz, 4),
                        "duration_ns": round(delta * 1e9 / f_hz, 1),
                        "start_pc": f"{start_addr:#010x}",
                        "end_pc": f"{(stop_pc & ~1):#010x}" if stop_pc is not None else f"{exit_addrs[0]:#010x}",
                    })
            finally:
                for bp_id in list(temp_bps):
                    with contextlib.suppress(Exception):
                        self.gdb.execute(f"delete {bp_id}", timeout=2.0, to_string=True)
                bp_tbl = self.gdb.execute("info breakpoints", timeout=2.0, to_string=True) or ""
                self.has_active_breakpoints = bool(re.search(r"(?m)^\s*\d+\s+", bp_tbl))
                if was_running and not self.is_running and not unexpected_stop:
                    self.gdb.continue_nowait()

            cyc_list = [m["cycles"] for m in measurements]
            min_c = min(cyc_list)
            max_c = max(cyc_list)
            avg_c = sum(cyc_list) / len(cyc_list)
            return {
                "action": action,
                "target": target,
                "start_address": f"{start_addr:#010x}",
                "end_target": end_target if action == "dwt_measure_between" else "return ($lr / epilogue)",
                "cpu_freq_hz": f_hz,
                "cpu_freq_source": f_src,
                "ns_per_cycle": round(1e9 / f_hz, 4),
                "sample_count": len(measurements),
                "min_cycles": min_c,
                "avg_cycles": round(avg_c, 1),
                "max_cycles": max_c,
                "min_us": round(min_c * 1e6 / f_hz, 4),
                "avg_us": round(avg_c * 1e6 / f_hz, 4),
                "max_us": round(max_c * 1e6 / f_hz, 4),
                "samples": measurements,
                "target_state": "running" if self.is_running else "halted",
            }

    def analyze_fault_state(self, export_coredump: str | None = None) -> dict:
        with self.paused_scope(auto_interrupt=True):
            cfsr = self._read_uint32(0xE000_ED28)
            hfsr = self._read_uint32(0xE000_ED2C)
            dfsr = self._read_uint32(0xE000_ED30)
            mmfar = self._read_uint32(0xE000_ED34)
            bfar = self._read_uint32(0xE000_ED38)

            fault_info = decode_cortex_m_faults(cfsr, hfsr, dfsr, mmfar, bfar)
            bt = clean_output(
                (self.gdb.execute("px4_backtrace", timeout=5.0, to_string=True) if self.elf_path else "")
                or self.gdb.execute("backtrace", timeout=5.0, to_string=True),
                max_lines=60,
            )
            regs = clean_output(
                self.gdb.execute("px4_registers 1", timeout=5.0, to_string=True)
                or self.gdb.execute("info registers", timeout=5.0, to_string=True),
                max_lines=80,
            )

            res: dict = {
                "fault_registers": fault_info,
                "backtrace": bt,
                "registers": regs,
            }
            if export_coredump and not self.is_offline:
                cd_out = self.gdb.execute(
                    f"px4_coredump --file {gdb_quote_path(export_coredump)}",
                    timeout=30.0,
                    to_string=True,
                )
                res["coredump_export"] = clean_output(cd_out, max_lines=20)
            return res

    def task_backtrace_atomic(self, task: str | int, include_locals: bool = False) -> dict:
        """
        Atomically switches GDB register view to the specified NuttX task (by PID
        or name), collects its stack backtrace (and optional locals), and ALWAYS
        restores the original CPU register file (`px4_switch_task -1`).
        """
        if self.elf_path is None:
            raise RuntimeError("Firmware `elf` with NuttX symbols is required for `px4_task_backtrace`.")

        query_json = json.dumps(str(task).strip())
        inc_locals_literal = "True" if include_locals else "False"
        py_body = (
            "import px4, traceback\n"
            f"_q = {query_json}\n"
            f"_inc_locals = {inc_locals_literal}\n"
            "try:\n"
            "    _tasks = px4.all_tasks(gdb)\n"
            "except Exception:\n"
            "    print(traceback.format_exc())\n"
            "    _tasks = []\n"
            "_matched = None\n"
            "_ambiguous = False\n"
            "if _q.isdigit():\n"
            "    _pid = int(_q)\n"
            "    _matched = next((t for t in _tasks if int(t.pid) == _pid), None)\n"
            "else:\n"
            "    _exact = [t for t in _tasks if t.name == _q]\n"
            "    _sub = [t for t in _tasks if _q.lower() in t.name.lower()]\n"
            "    _cands = _exact or _sub\n"
            "    if len(_cands) == 1:\n"
            "        _matched = _cands[0]\n"
            "    elif len(_cands) > 1:\n"
            "        _ambiguous = True\n"
            "        print('AMBIGUOUS_TASKS: ' + ', '.join(f'{t.name}(pid={int(t.pid)})' for t in _cands))\n"
            "if _matched is not None:\n"
            "    try:\n"
            "        print(f'TASK_HEADER: name={_matched.name} pid={int(_matched.pid)} state={_matched.state} '\n"
            "              f'prio={_matched.sched_priority}/{_matched.init_priority} '\n"
            "              f'stack={_matched.stack_used}/{_matched.stack_limit} waiting={_matched.waiting_for}')\n"
            "        px4.task_switch(gdb, int(_matched.pid))\n"
            "        print('--- BACKTRACE ---')\n"
            "        print(px4.backtrace(gdb))\n"
            "        if _inc_locals:\n"
            "            print('--- LOCALS ---')\n"
            "            _f = gdb.newest_frame()\n"
            "            _f_idx = 0\n"
            "            _printed_any = False\n"
            "            while _f is not None and _f_idx < 12:\n"
            "                try:\n"
            "                    _f.select()\n"
            "                    _fn = _f.name() or f'0x{_f.pc():x}'\n"
            "                    _args_s = (gdb.execute('info args', to_string=True) or '').strip()\n"
            "                    _locs_s = (gdb.execute('info locals', to_string=True) or '').strip()\n"
            "                    _has_args = bool(_args_s and _args_s != 'No arguments.' and 'Single stepping' not in _args_s)\n"
            "                    _has_locs = bool(_locs_s and _locs_s != 'No locals.')\n"
            "                    if _has_args or _has_locs:\n"
            "                        print(f'[#{_f_idx} {_fn}]')\n"
            "                        if _has_args:\n"
            "                            for _ln in _args_s.splitlines():\n"
            "                                print('  arg: ' + _ln)\n"
            "                        if _has_locs:\n"
            "                            for _ln in _locs_s.splitlines():\n"
            "                                print('  local: ' + _ln)\n"
            "                        _printed_any = True\n"
            "                except Exception:\n"
            "                    pass\n"
            "                _f = _f.older()\n"
            "                _f_idx += 1\n"
            "            try:\n"
            "                gdb.newest_frame().select()\n"
            "            except Exception:\n"
            "                pass\n"
            "            if not _printed_any:\n"
            "                print('No locals or frame arguments available in frames #0..#' + str(max(0, _f_idx - 1)) + '.')\n"
            "    except Exception:\n"
            "        print(traceback.format_exc())\n"
            "    finally:\n"
            "        px4.task_switch(gdb, -1)\n"
            "elif not _ambiguous:\n"
            "    print('TASK_NOT_FOUND: ' + ', '.join(f'{t.name}(pid={int(t.pid)})' for t in _tasks))\n"
        )
        # Single-line `python exec(...)` avoids secondary `>` prompt pollution in GDB/MI
        single_line_cmd = f"python exec({json.dumps(py_body)})"

        # Explicitly guard halt/resume instead of `paused_scope`: NEVER resume a running MCU if
        # `px4_switch_task -1` register restoration is not positively confirmed (`__RESTORED_OK__`)!
        with self._lock:
            was_running = self.is_running
            if was_running:
                self.gdb.interrupt_and_wait()
            orig_pc = self._read_pc()
            orig_sp = self._read_reg_hex("sp")
            orig_lr = self._read_reg_hex("lr")
            restored = False
            raw = ""
            try:
                raw = self.gdb.execute(single_line_cmd, timeout=20.0, to_string=True) or ""
            finally:
                self.gdb.execute("px4_switch_task -1", timeout=5.0, to_string=True)
                restore_err = self.gdb.last_error
                chk = self.gdb.execute(
                    "python print('__RESTORED_OK__' if px4.task._RESTORE_REGISTERS is None else '__RESTORED_DIRTY__')",
                    timeout=2.0,
                    to_string=True,
                ) or ""
                chk_err = self.gdb.last_error
                regs_match = True
                if orig_pc is not None:
                    post_pc = self._read_pc()
                    if post_pc is not None and (post_pc & ~1) != (orig_pc & ~1):
                        regs_match = False
                if orig_sp is not None:
                    post_sp = self._read_reg_hex("sp")
                    if post_sp is not None and post_sp != orig_sp:
                        regs_match = False
                if orig_lr is not None:
                    post_lr = self._read_reg_hex("lr")
                    if post_lr is not None and post_lr != orig_lr:
                        regs_match = False
                restored = (
                    "__RESTORED_OK__" in chk
                    and "__RESTORED_DIRTY__" not in chk
                    and restore_err is None
                    and chk_err is None
                    and regs_match
                )
                if restored and was_running:
                    self.gdb.continue_nowait()

            if not restored:
                raise RuntimeError(
                    "Failed to positively confirm CPU register restoration after `px4_task_backtrace`; "
                    "target MCU has been kept halted to prevent resuming with another task's SP/PC."
                )

        cleaned = clean_output(raw, max_lines=150)
        return {
            "task_query": str(task),
            "restored_context": restored,
            "result": cleaned,
        }

    def close(self):
        with self._lock:
            if self.rtt_collector is not None:
                with contextlib.suppress(Exception):
                    self.rtt_collector.stop()
                self.rtt_collector = None
            if self.swo_collector is not None:
                with contextlib.suppress(Exception):
                    self.swo_collector.stop()
                self.swo_collector = None
            with self._nsh_lock:
                self._close_nsh_locked()

            if self.gdb is not None:
                with contextlib.suppress(Exception):
                    # Disarm any hardware FPB breakpoints/watchpoints before detaching: on Cortex-M,
                    # leaving FPB comparators armed after debugger disconnect triggers a HardFault
                    # (`DEBUGEVT`) when the running MCU hits the address! If no breakpoints are active,
                    # never needlessly halt a running flight controller during disconnect.
                    if not self.is_offline:
                        need_bp_cleanup = bool(
                            self.has_active_breakpoints
                            or getattr(self.gdb, "active_breakpoints", None)
                        )
                        if self.gdb.interrupted:
                            self.gdb.execute("px4_switch_task -1", timeout=1.5)
                            if need_bp_cleanup:
                                self.gdb.execute("delete breakpoints", timeout=1.5)
                                self.has_active_breakpoints = False
                                if hasattr(self.gdb, "active_breakpoints"):
                                    self.gdb.active_breakpoints.clear()
                            self.gdb.execute("disconnect", timeout=1.5)
                        elif need_bp_cleanup:
                            with self.gdb.interrupt_continue():
                                self.gdb.execute("delete breakpoints", timeout=1.5)
                                self.has_active_breakpoints = False
                                if hasattr(self.gdb, "active_breakpoints"):
                                    self.gdb.active_breakpoints.clear()
                            self.gdb.execute("disconnect", timeout=1.5)
                with contextlib.suppress(Exception):
                    self.gdb.quit()

            if self.backend is not None:
                with contextlib.suppress(Exception):
                    self.backend.stop()


class DebugSessionManager:
    """
    Manages active `DebugSession` instances with per-MCP-client namespace isolation
    (so concurrent SSE / Streamable HTTP clients never overwrite or control each
    other's boards) and guarantees cleanup on client disconnect / process exit.
    """

    def __init__(self):
        self._lock = threading.RLock()
        self._sessions: dict[str, DebugSession] = {}
        self._default_id: str | None = None
        self._client_sessions: dict[str, dict[str, DebugSession]] = {}
        self._client_defaults: dict[str, str | None] = {}
        atexit.register(self.close_all)

    def _resolve_bucket_locked(self, for_write: bool = False) -> tuple[dict[str, DebugSession], str | None, str | None]:
        """
        Returns `(sessions_dict, default_session_id, active_client_key)` for the calling MCP client.
        Falls back to the global `_sessions` dict only for pre-injected unit-test sessions when the
        calling client has not opened its own isolated sessions yet.
        """
        cid = _CURRENT_MCP_CLIENT.get()
        if cid is None:
            return self._sessions, self._default_id, None
        if for_write:
            bucket = self._client_sessions.setdefault(cid, {})
            return bucket, self._client_defaults.get(cid), cid
        if cid in self._client_sessions:
            return self._client_sessions[cid], self._client_defaults.get(cid), cid
        if self._sessions:
            return self._sessions, self._default_id, None
        return {}, None, cid

    def get(self, session_id: str | None = None) -> DebugSession:
        with self._lock:
            bucket, default_id, _ = self._resolve_bucket_locked(for_write=False)
            sid = session_id or default_id
            if not sid or sid not in bucket:
                raise RuntimeError(
                    "No active debug session. Call `session_connect` first "
                    "(or `probe_discover` to inspect connected probes)."
                )
            return bucket[sid]

    def list_sessions(self) -> list[dict]:
        with self._lock:
            bucket, default_id, _ = self._resolve_bucket_locked(for_write=False)
            out = []
            for sid, sess in bucket.items():
                out.append({
                    "session_id": sid,
                    "is_default": sid == default_id,
                    "probe": sess.probe,
                    "backend": sess.backend.name,
                    "mcu": sess.mcu_profile.name,
                    "board_mode": sess.board_mode,
                    "elf": str(sess.elf_path) if sess.elf_path else None,
                    "state": "offline" if sess.is_offline else ("running" if sess.is_running else "halted"),
                    "nsh_port": sess.nsh_port or sess.nsh_pending_port,
                    "nsh_connected": bool(sess.nsh is not None and getattr(sess.nsh, "connected", True)),
                    "rtt_active": bool(sess.rtt_collector and sess.rtt_collector.connected),
                    "swo_active": sess.swo_collector is not None,
                })
            return out

    def connect(
        self,
        probe: str = "auto",
        elf: str | None = None,
        mcu: str = "auto",
        board: str = "generic",
        serial: str | None = None,
        speed_khz: int | None = None,
        has_nrst: bool = False,
        cmsis_dap_backend: str = "auto",
        custom_cfg: str | None = None,
        svd: str | None = None,
        px4_dir: str | None = None,
        coredump: str | None = None,
        remote: str | None = None,
        nsh_port: str | None = None,
        nsh_baudrate: int = 57600,
        halt_on_connect: bool = True,
        session_id: str = "default",
    ) -> dict:
        configure_toolchain_env()

        if coredump is not None and not elf:
            raise ValueError("`elf` firmware path is required when opening an offline `coredump` / `hardfault.log`.")

        # Disconnect any existing session with the same ID for this client WITHOUT holding
        # `self._lock` across multi-second OpenOCD / GDB / NSH hardware initialization!
        with self._lock:
            bucket, _, _ = self._resolve_bucket_locked(for_write=True)
            has_existing = session_id in bucket
        if has_existing:
            self.disconnect(session_id)

        elf_meta: ElfMetadata | None = None
        elf_path: Path | None = None
        if elf:
            elf_meta = detect_elf_metadata(elf)
            elf_path = elf_meta.elf_path

        actual_probe = (probe or "auto").strip().lower()
        actual_serial = serial
        discovery_note = None

        if coredump is None and remote is None and custom_cfg is None and actual_probe == "auto":
            disc = discover_probes_and_ports()
            probes = disc["probes"]
            if not probes:
                raise RuntimeError(
                    "No USB debug probe (ST-Link, DAPLink/CMSIS-DAP, or J-Link) detected. "
                    "Check USB connection, or pass `remote='host:port'`, `custom_cfg=...`, or `coredump=...`."
                )
            if serial:
                want_sn = serial.strip().lower()
                matched_probes = [
                    p for p in probes if (p.get("serial") or "").strip().lower() == want_sn
                ]
                if not matched_probes:
                    raise RuntimeError(
                        f"Requested debug probe with serial {serial!r} was not found among connected probes "
                        f"({[p.get('serial') for p in probes]})."
                    )
                chosen = matched_probes[0]
            else:
                non_bmp = [p for p in probes if p.get("probe_type") != "bmp"]
                pool = non_bmp or probes
                chosen = next((p for p in pool if p.get("usb_access_ok")), pool[0])
            if not chosen["usb_access_ok"] and chosen.get("permission_hint"):
                raise RuntimeError(chosen["permission_hint"])
            if chosen["probe_type"] == "bmp":
                bmp_port = next(
                    (
                        sp["device"]
                        for sp in disc.get("serial_ports", [])
                        if "bmp_gdb_server" in sp.get("likely_role", "")
                        and (not chosen.get("serial") or sp.get("serial") == chosen.get("serial"))
                    ),
                    None,
                )
                if not bmp_port:
                    raise RuntimeError(
                        "Black Magic Probe detected, but its GDB RSP serial port (`-if00`) was not found. "
                        "Pass `remote='/dev/ttyACM0'` explicitly."
                    )
                remote = bmp_port
                actual_probe = "remote"
            else:
                actual_probe = chosen["probe_type"]
            if actual_serial is None and chosen.get("serial"):
                actual_serial = chosen["serial"]
            if len(probes) > 1 and serial is None:
                discovery_note = (
                    f"Multiple probes detected; selected {chosen['model']} "
                    f"(serial={chosen['serial']}). Pass `serial` to pick another."
                )

        mcu_profile = resolve_mcu_profile(mcu=mcu, board=board, elf_meta=elf_meta)
        resolved_px4_dir = (
            Path(px4_dir).expanduser().resolve()
            if px4_dir
            else (elf_meta.px4_dir if elf_meta else None)
        )
        resolved_svd = (
            Path(svd).expanduser().resolve()
            if svd
            else mcu_profile.svd_file
        )

        backend = build_probe_backend(
            probe=actual_probe,
            mcu_profile=mcu_profile,
            serial=actual_serial,
            speed_khz=speed_khz,
            has_nrst=has_nrst,
            cmsis_dap_backend=cmsis_dap_backend,
            custom_cfg=custom_cfg,
            coredump=coredump,
            remote=remote,
            px4_dir=resolved_px4_dir,
        )

        is_offline = backend.name == "crashdebug"
        board_norm = (board or "generic").strip()
        is_generic_board = board_norm.lower() in ("", "generic", "none", "auto")

        init_cmds: list[str] = []
        if resolved_px4_dir and resolved_px4_dir.is_dir():
            init_cmds.append(f"dir {gdb_quote_path(resolved_px4_dir)}")
        fmu_gdb = Path(__file__).resolve().parents[1] / "bench/data/fmu.gdb"
        if fmu_gdb.is_file():
            init_cmds.append(f"source {fmu_gdb}")
        if elf_meta and elf_meta.bootloader_elf and elf_meta.bootloader_elf.is_file():
            init_cmds.append(f"add-symbol-file {gdb_quote_path(elf_meta.bootloader_elf)}")

        offline_lit = "True" if is_offline else "False"
        if is_generic_board:
            init_cmds.append(
                f"python px4._IS_OFFLINE = {offline_lit}; px4._TARGET = None; px4.data.set_custom_pinout(None)"
            )
        else:
            init_cmds.append(
                f"python px4._IS_OFFLINE = {offline_lit}; px4._TARGET = {json.dumps(board_norm)}"
            )

        try:
            rgdb = emdbg_gdb.start_mi(
                backend=backend,
                source=elf_path,
                commands=init_cmds,
                svd=resolved_svd,
                with_python=True,
            )
        except Exception:
            with contextlib.suppress(Exception):
                backend.stop()
            raise

        if True:
            sess = DebugSession(
                session_id=session_id,
                probe="coredump" if is_offline else (remote or actual_probe),
                board_mode="generic" if is_generic_board else board_norm,
                mcu_profile=mcu_profile,
                backend=backend,
                gdb=rgdb,
                elf_path=elf_path,
                elf_meta=elf_meta,
                svd_path=resolved_svd,
                px4_dir=resolved_px4_dir,
                is_offline=is_offline,
            )

            try:
                startup_output = getattr(rgdb, "startup_output", "") or rgdb.read(clear=True)
                startup_logs = getattr(rgdb, "startup_logs", "") or rgdb.read_logs(clear=True)
                startup_err = rgdb.last_error
                combined_startup = f"{startup_logs}\n{startup_output}"
                if startup_err or any(
                    err_tok in combined_startup
                    for err_tok in (
                        "Connection timed out",
                        "Connection refused",
                        "Remote communication error",
                        "Remote replied unexpectedly",
                        "Network is unreachable",
                        "Name or service not known",
                    )
                ):
                    raise RuntimeError(
                        f"GDB failed to attach to probe backend ({backend.name}):\n"
                        f"{clean_output(startup_err or combined_startup, max_lines=30)}"
                    )

                # Deterministically query GDB's active target stack when a target connection was expected
                if backend.init(elf_path):
                    tstack = rgdb.execute("maint print target-stack", timeout=2.0, to_string=True) or ""
                    tstack_low = tstack.lower()
                    if "current target stack" in tstack_low and not any(
                        layer in tstack_low for layer in ("remote", "core", "native")
                    ):
                        raise RuntimeError(
                            f"GDB did not establish an active target connection ({backend.name}):\n"
                            f"{clean_output(combined_startup or tstack, max_lines=30)}"
                        )

                plugin_notes = sess.ensure_plugins_loaded(svd=resolved_svd)
                device_info = ""
                if not is_offline:
                    if not rgdb.interrupted:
                        rgdb.interrupt_and_wait()
                    for freeze_cmd in mcu_profile.dbgmcu_freeze_cmds:
                        rgdb.execute(freeze_cmd, timeout=2.0, to_string=True)
                    device_info = clean_output(
                        rgdb.execute("px4_discover", timeout=3.0, to_string=True),
                        max_lines=15,
                    )
                    if elf_meta and elf_meta.has_nuttx:
                        rgdb.execute("python px4.restart_system_load_monitor(gdb)", timeout=2.0, to_string=True)

                stop_summary = sess.current_stop_summary()
                if not is_offline and not halt_on_connect:
                    resumed = rgdb.continue_nowait()
                    if not resumed or rgdb.last_error:
                        raise RuntimeError(
                            "Connected to target, but GDB failed to resume execution: "
                            f"{rgdb.last_error or 'target remained halted'}"
                        )
                    stop_summary = {"state": "running"} if sess.is_running else sess.current_stop_summary()

                nsh_warning = None
                if nsh_port:
                    try:
                        sess.connect_nsh(nsh_port, baudrate=nsh_baudrate)
                    except Exception as nsh_exc:
                        # Do NOT destroy a healthy SWD/GDB session when Telnet/UART NSH is
                        # temporarily unreachable (e.g. Ethernet down due to a firmware bug).
                        # Keep `nsh_pending_port` for lazy retry on subsequent `nsh_command` calls!
                        sess.nsh_pending_port = nsh_port
                        sess.nsh_baudrate = nsh_baudrate
                        sess.nsh_last_error = str(nsh_exc)
                        nsh_warning = (
                            f"SWD session connected, but initial NSH connection to {nsh_port!r} failed "
                            f"({nsh_exc}). Configuration saved for lazy retry on `nsh_command`."
                        )
                        LOGGER.warning(nsh_warning)

            except Exception:
                sess.close()
                raise

            replaced_sess: DebugSession | None = None
            with self._lock:
                bucket, _, owner_cid = self._resolve_bucket_locked(for_write=True)
                replaced_sess = bucket.get(session_id)
                bucket[session_id] = sess
                if owner_cid is None:
                    self._default_id = session_id
                else:
                    self._client_defaults[owner_cid] = session_id
            if replaced_sess is not None and replaced_sess is not sess:
                with contextlib.suppress(Exception):
                    replaced_sess.close()

            resp = {
                "session_id": session_id,
                "connected": True,
                "probe": sess.probe,
                "backend": backend.name,
                "mcu_profile": mcu_profile.name,
                "board_mode": sess.board_mode,
                "elf": str(elf_path) if elf_path else None,
                "elf_detected": {
                    "has_nuttx": elf_meta.has_nuttx,
                    "has_px4": elf_meta.has_px4,
                    "mcu_hint": elf_meta.mcu_hint,
                    "rtt_cb_address": hex(elf_meta.rtt_cb_address) if elf_meta.rtt_cb_address else None,
                    "px4_dir": str(resolved_px4_dir) if resolved_px4_dir else None,
                } if elf_meta else None,
                "svd": str(resolved_svd) if resolved_svd else None,
                "device_discover": device_info or None,
                "target": stop_summary,
                "nsh_port": sess.nsh_port or sess.nsh_pending_port,
                "nsh_connected": bool(sess.nsh is not None and getattr(sess.nsh, "connected", True)),
            }
            if nsh_warning:
                resp["nsh_warning"] = nsh_warning
            if plugin_notes:
                resp["plugin_notes"] = plugin_notes
            if discovery_note:
                resp["note"] = discovery_note
            if "Error" in combined_startup or "Traceback" in combined_startup:
                resp["gdb_startup_warnings"] = clean_output(combined_startup, max_lines=20)
            return resp

    def disconnect(self, session_id: str | None = None) -> dict:
        with self._lock:
            bucket, default_id, owner_cid = self._resolve_bucket_locked(for_write=False)
            sid = session_id or default_id
            if not sid or sid not in bucket:
                return {"disconnected": False, "reason": "No active debug session."}
            sess = bucket.pop(sid)
            new_default = next(iter(bucket), None)
            if owner_cid is None:
                if self._default_id == sid:
                    self._default_id = new_default
            else:
                if self._client_defaults.get(owner_cid) == sid:
                    self._client_defaults[owner_cid] = new_default
                if not bucket:
                    self._client_sessions.pop(owner_cid, None)
                    self._client_defaults.pop(owner_cid, None)
        sess.close()
        return {"disconnected": True, "session_id": sid}

    def close_client(self, client_key: str):
        """Closes and removes all debug sessions belonging to a disconnected MCP client."""
        with self._lock:
            client_map = self._client_sessions.pop(client_key, {})
            self._client_defaults.pop(client_key, None)
            sessions = list(client_map.values())
        for s in sessions:
            with contextlib.suppress(Exception):
                s.close()

    def force_terminate_subprocesses(self):
        """Lock-free emergency subprocess reaper when SIGTERM shutdown exceeds grace timeout."""
        sessions = list(self._sessions.values())
        for cmap in list(self._client_sessions.values()):
            sessions.extend(list(cmap.values()))
        for s in sessions:
            with contextlib.suppress(Exception):
                proc = getattr(getattr(s.gdb, "mi", None), "gdb_process", None)
                if proc is not None and proc.poll() is None:
                    proc.kill()
            with contextlib.suppress(Exception):
                bproc = getattr(s.backend, "_process", None) or getattr(s.backend, "process", None)
                if bproc is not None and bproc.poll() is None:
                    bproc.kill()
            with contextlib.suppress(Exception):
                py_rsp = getattr(s.backend, "_py_rsp", None)
                if py_rsp is not None:
                    py_rsp.stop()

    def close_all(self):
        with self._lock:
            sessions = list(self._sessions.values())
            for cmap in self._client_sessions.values():
                sessions.extend(cmap.values())
            self._sessions.clear()
            self._default_id = None
            self._client_sessions.clear()
            self._client_defaults.clear()
        for s in sessions:
            with contextlib.suppress(Exception):
                s.close()

    # ------------------------------------------------------------------
    # RTT / SWO Stream Management
    # ------------------------------------------------------------------
    def manage_trace(
        self,
        action: str,
        kind: str = "rtt",
        channel: int = 0,
        since_cursor: int | None = None,
        max_lines: int = 200,
        pattern: str | None = None,
        rtt_address: int | None = None,
        rtt_size: int | None = None,
        swo_baudrate: int = 2_000_000,
        fcpu_hz: int | None = None,
        force_swo_pin: bool = False,
        write_text: str | None = None,
        log_file: str | None = None,
        session_id: str | None = None,
    ) -> dict:
        sess = self.get(session_id)
        if sess.is_offline:
            raise RuntimeError("Real-time RTT/SWO streaming is not available on offline coredumps.")

        kind_norm = kind.strip().lower()
        act_norm = action.strip().lower()

        with sess._lock:
            if kind_norm == "rtt":
                if act_norm == "start":
                    if sess.rtt_collector and sess.rtt_collector.connected:
                        return {
                            "status": "already_running",
                            "kind": "rtt",
                            "port": sess.rtt_collector.port,
                            "channel": sess.rtt_collector.channel,
                        }
                    if sess.rtt_collector:
                        old_port = sess.rtt_collector.port
                        sess.rtt_collector.stop()
                        sess.rtt_collector = None
                        if sess.backend.name == "openocd":
                            with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                                sess.gdb.execute(f"monitor rtt server stop {old_port}", timeout=2.0)
                                sess.gdb.execute("monitor rtt stop", timeout=2.0)

                    log_path = Path(log_file).expanduser().resolve() if log_file else None
                    start_msg = ""
                    if sess.backend.name == "jlink":
                        if channel != 0:
                            raise ValueError(
                                f"SEGGER JLinkGDBServer TCP port 19021 only exposes RTT channel 0 "
                                f"(requested channel={channel}). Use `channel=0`, or connect via the "
                                "OpenOCD backend for multi-channel RTT."
                            )
                        tcp_port = 19021
                    elif sess.backend.name == "openocd":
                        if (
                            rtt_address is None
                            and sess.elf_meta is not None
                            and sess.elf_meta.rtt_cb_address is None
                        ):
                            raise RuntimeError(
                                f"Firmware ELF ({sess.elf_path.name if sess.elf_path else 'loaded ELF'}) does not "
                                "contain a `_SEGGER_RTT` control block symbol (RTT is not enabled in this build). "
                                "Enable SEGGER RTT in firmware, or pass an explicit `rtt_address` if symbols were stripped."
                            )

                        tcp_port = find_free_tcp_port(9090 + channel)
                        if rtt_address is not None:
                            cb_addr = rtt_address
                            cb_size = rtt_size or 0x1000
                        elif sess.elf_meta and sess.elf_meta.rtt_cb_address:
                            cb_addr = sess.elf_meta.rtt_cb_address
                            cb_size = rtt_size or 0x1000
                        else:
                            cb_addr, cb_size = sess.mcu_profile.rtt_ram_range
                            if rtt_size:
                                cb_size = rtt_size

                        with sess.paused_scope(auto_interrupt=True):
                            setup_out = sess.gdb.execute(
                                f'monitor rtt setup {cb_addr:#x} {cb_size:#x} "SEGGER RTT"',
                                timeout=3.0, to_string=True,
                            ) or ""
                            if sess.gdb.last_error or "Error:" in setup_out:
                                raise RuntimeError(f"OpenOCD RTT setup failed: {sess.gdb.last_error or setup_out}")

                            # Blind RAM scan over CMSIS-DAP can take >2s (GDB's default `remotetimeout`);
                            # temporarily raise `remotetimeout` when scanning >16 KB!
                            raised_timeout = cb_size > 0x4000
                            if raised_timeout:
                                sess.gdb.execute("set remotetimeout 12", timeout=2.0, to_string=True)
                            try:
                                start_msg = sess.gdb.execute("monitor rtt start", timeout=15.0, to_string=True) or ""
                                start_err = sess.gdb.last_error
                            finally:
                                if raised_timeout:
                                    sess.gdb.execute("set remotetimeout 2", timeout=2.0, to_string=True)

                            if (
                                start_err
                                or "No control block found" in start_msg
                                or "Error:" in start_msg
                            ):
                                with contextlib.suppress(Exception):
                                    sess.gdb.execute("monitor rtt stop", timeout=2.0, to_string=True)
                                raise RuntimeError(
                                    f"SEGGER RTT control block not found in target RAM "
                                    f"({cb_addr:#x}..{cb_addr + cb_size:#x}): "
                                    f"{start_err or clean_output(start_msg, max_lines=10)}"
                                )

                            sess.gdb.execute("monitor rtt polling_interval 2", timeout=2.0, to_string=True)
                            srv_out = sess.gdb.execute(
                                f"monitor rtt server start {tcp_port} {channel}",
                                timeout=3.0, to_string=True,
                            ) or ""
                            if sess.gdb.last_error or "Error:" in srv_out:
                                with contextlib.suppress(Exception):
                                    sess.gdb.execute("monitor rtt stop", timeout=2.0, to_string=True)
                                raise RuntimeError(f"OpenOCD RTT server start failed: {sess.gdb.last_error or srv_out}")
                    else:
                        raise RuntimeError(f"RTT setup is only automatic on OpenOCD and J-Link (got {sess.backend.name}).")

                    collector = RttStreamCollector(
                        "127.0.0.1", tcp_port, channel=channel, log_file=log_path
                    )
                    try:
                        collector.start()
                    except Exception:
                        collector.stop()
                        if sess.backend.name == "openocd":
                            with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                                sess.gdb.execute(f"monitor rtt server stop {tcp_port}", timeout=2.0)
                                sess.gdb.execute("monitor rtt stop", timeout=2.0)
                        raise
                    sess.rtt_collector = collector
                    sess.rtt_cursor = 0
                    return {
                        "status": "started",
                        "kind": "rtt",
                        "port": tcp_port,
                        "channel": channel,
                        "openocd_rtt_info": clean_output(start_msg, max_lines=10) if sess.backend.name == "openocd" else None,
                    }

                if act_norm == "read":
                    if not sess.rtt_collector:
                        raise RuntimeError("RTT stream is not started. Call `trace_stream(action='start', kind='rtt')` first.")
                    cur = sess.rtt_cursor if since_cursor is None else since_cursor
                    lines, new_cur = sess.rtt_collector.buffer.read(
                        since_seq=cur,
                        max_lines=max_lines,
                        pattern=pattern,
                        include_all_partial=(since_cursor == 0),
                    )
                    if since_cursor is None and not pattern:
                        sess.rtt_cursor = new_cur
                    return {
                        "kind": "rtt",
                        "connected": sess.rtt_collector.connected,
                        "cursor": new_cur,
                        "line_count": len(lines),
                        "output": "\n".join(lines),
                    }

                if act_norm == "write":
                    if not sess.rtt_collector:
                        raise RuntimeError("RTT stream is not started.")
                    sent = sess.rtt_collector.write(write_text or "")
                    return {"kind": "rtt", "bytes_sent": sent}

                if act_norm == "clear":
                    if sess.rtt_collector:
                        sess.rtt_collector.buffer.clear()
                    return {"kind": "rtt", "cleared": True}

                if act_norm == "stop":
                    if sess.rtt_collector:
                        port = sess.rtt_collector.port
                        sess.rtt_collector.stop()
                        sess.rtt_collector = None
                        if sess.backend.name == "openocd":
                            with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                                sess.gdb.execute(f"monitor rtt server stop {port}", timeout=2.0)
                                sess.gdb.execute("monitor rtt stop", timeout=2.0)
                    return {"kind": "rtt", "status": "stopped"}

            elif kind_norm == "swo":
                if act_norm == "start":
                    if sess.swo_collector is not None:
                        return {"status": "already_running", "kind": "swo", "file": str(sess.swo_collector.swo_file)}
                    if sess.backend.name != "openocd":
                        raise RuntimeError("Non-blocking SWO TPIU capture currently requires the OpenOCD backend.")

                    log_path = Path(log_file).expanduser().resolve() if log_file else None
                    collector = SwoStreamCollector(stimulus_port=channel, log_file=log_path)
                    trace_clk = fcpu_hz or sess.mcu_profile.default_swo_traceclk_hz
                    swo_out_escaped = _tcl_escape(collector.swo_file)

                    swo_obj: str | None = None
                    swo_enabled = False
                    try:
                        with sess.paused_scope(auto_interrupt=True):
                            cfg_pb3 = 1
                            if sess.mcu_profile.family == "stm32h7":
                                # Protect boards (e.g. FMUv5x / FMUv6x) that repurpose PB3 as SPI6_SCK (AF5)
                                # or GPIO output: fail closed if RCC_AHB4ENR / GPIOB_MODER / GPIOB_AFRL
                                # cannot be verified unless `force_swo_pin=True`!
                                ahb4enr = sess._read_uint32(0x5802_44E0)
                                if ahb4enr is None:
                                    if not force_swo_pin:
                                        raise RuntimeError(
                                            "Cannot verify STM32H7 GPIOB clock state (RCC_AHB4ENR read failed); "
                                            "refusing to reconfigure PB3 for SWO unless `force_swo_pin=True`."
                                        )
                                elif (ahb4enr >> 1) & 1:
                                    gpiob_moder = sess._read_uint32(0x5802_0400)
                                    gpiob_afrl = sess._read_uint32(0x5802_0420)
                                    if gpiob_moder is None or gpiob_afrl is None:
                                        if not force_swo_pin:
                                            raise RuntimeError(
                                                "Cannot verify STM32H7 PB3 pin mux state (GPIOB_MODER/AFRL read failed); "
                                                "refusing to reconfigure PB3 for SWO unless `force_swo_pin=True`."
                                            )
                                    else:
                                        pb3_mode = (gpiob_moder >> 6) & 0x3
                                        pb3_af = (gpiob_afrl >> 12) & 0xF
                                        if pb3_mode == 0x2 and pb3_af == 0x0:
                                            cfg_pb3 = 0  # Already muxed to AF0 (JTDO/TRACESWO)
                                        elif not force_swo_pin and (
                                            pb3_mode == 0x1 or (pb3_mode == 0x2 and pb3_af != 0x0)
                                        ):
                                            use_desc = "GPIO Output" if pb3_mode == 0x1 else f"AF{pb3_af}"
                                            raise RuntimeError(
                                                f"Refusing to clobber PB3 for SWO: PB3 is currently configured as "
                                                f"{use_desc} (e.g. SPI6_SCK external sensor bus on FMUv5x/FMUv6x). "
                                                "Use `kind='rtt'` over 2-wire SWD instead, or pass `force_swo_pin=True` "
                                                "only if PB3 is wired exclusively to TRACESWO."
                                            )

                            def _format_openocd_swo_err(step_label: str, raw_err: str) -> str:
                                msg = f"OpenOCD SWO {step_label} failed on {swo_obj}: {raw_err.strip()}"
                                ocd_tail = ""
                                if hasattr(sess.backend, "read_log"):
                                    with contextlib.suppress(Exception):
                                        log_lines = [
                                            ln.strip()
                                            for ln in (sess.backend.read_log() or "").splitlines()
                                            if ln.strip()
                                        ]
                                        err_lines = [
                                            ln for ln in log_lines[-25:]
                                            if any(k in ln.lower() for k in ("error", "swo", "tpiu", "trace", "cmsis-dap"))
                                        ]
                                        tail_pick = err_lines[-6:] if err_lines else log_lines[-5:]
                                        if tail_pick:
                                            ocd_tail = " | OpenOCD log: " + " ; ".join(tail_pick)
                                hint = ""
                                combined_low = (msg + ocd_tail).lower()
                                if (
                                    sess.probe in ("daplink", "cmsis-dap")
                                    or "cmsis-dap" in combined_low
                                    or "rcmd" in combined_low
                                    or "not supported" in combined_low
                                ):
                                    hint = (
                                        " | Hint: Standard CMSIS-DAP / DAPLink firmware often lacks hardware "
                                        "`DAP_SWO_Transport` trace capture. Use 2-wire SWD SEGGER RTT instead "
                                        "(`trace_stream(action='start', kind='rtt')`), or connect an ST-Link V3/V2 "
                                        "/ J-Link probe with the SWO pin wired."
                                    )
                                return msg + ocd_tail + hint

                            # On STM32H7, CoreSight SWO on AP2 (`0xE00E3000`) requires `DBGMCU_CR` trace
                            # clocks (`D1DBGCKEN | D3DBGCKEN | TRACECLKEN`) to be enabled BEFORE OpenOCD
                            # touches `stm32h7x.swo`!
                            if sess.mcu_profile.family == "stm32h7":
                                sess.gdb.execute(
                                    f"px4_enable_swo_stm32h7 {swo_baudrate} {trace_clk} {cfg_pb3}",
                                    timeout=3.0, to_string=True,
                                )

                            # Discover pre-created target TPIU/SWO objects (e.g. `stm32h7x.swo` on AP2
                            # or `stm32f7x.tpiu` with `DBGMCU_CR |= TRACE_IOEN` pre-enable hook!)
                            names_raw = sess.gdb.execute("monitor tpiu names", timeout=3.0, to_string=True) or ""
                            candidates = [tok.strip() for tok in names_raw.split() if "." in tok or tok == "itm.tpiu"]
                            swo_obj = next((c for c in candidates if c.endswith(".swo")), None)
                            if swo_obj is None:
                                swo_obj = candidates[0] if candidates else None

                            if swo_obj is None:
                                swo_obj = "itm.tpiu"
                                sess.gdb.execute(
                                    "monitor tpiu create itm.tpiu -dap [dap names] -ap-num 0",
                                    timeout=3.0, to_string=True,
                                )

                            cfg_out = sess.gdb.execute(
                                f'monitor {swo_obj} configure -traceclk {trace_clk} -pin-freq {swo_baudrate} '
                                f'-protocol uart -output "{swo_out_escaped}" -formatter 0',
                                timeout=3.0, to_string=True,
                            ) or ""
                            if sess.gdb.last_error or "Error:" in cfg_out:
                                raise RuntimeError(_format_openocd_swo_err("configure", sess.gdb.last_error or cfg_out))

                            ena_out = sess.gdb.execute(f"monitor {swo_obj} enable", timeout=3.0, to_string=True) or ""
                            if sess.gdb.last_error or "Error:" in ena_out:
                                raise RuntimeError(_format_openocd_swo_err("enable", sess.gdb.last_error or ena_out))
                            swo_enabled = True

                            sess.gdb.execute("monitor tpiu init", timeout=2.0, to_string=True)
                            sess.gdb.execute(f"monitor itm port {channel} on", timeout=2.0, to_string=True)
                            if sess.mcu_profile.family == "stm32h7":
                                # Re-assert exact `SWO_CODR` divisor & `SWO_SPPR` NRZ protocol after OpenOCD `enable`
                                sess.gdb.execute(
                                    f"px4_enable_swo_stm32h7 {swo_baudrate} {trace_clk} 0",
                                    timeout=3.0, to_string=True,
                                )

                        collector.start()
                    except Exception:
                        if swo_enabled and swo_obj:
                            with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                                sess.gdb.execute(f"monitor {swo_obj} disable", timeout=2.0)
                        collector.stop()
                        raise

                    sess.swo_collector = collector
                    sess.swo_tpiu_name = swo_obj
                    sess.swo_cursor = 0
                    return {
                        "status": "started",
                        "kind": "swo",
                        "tpiu_object": swo_obj,
                        "stimulus_port": channel,
                        "traceclk_hz": trace_clk,
                        "swo_baudrate": swo_baudrate,
                    }

                if act_norm == "read":
                    if not sess.swo_collector:
                        raise RuntimeError("SWO stream is not started. Call `trace_stream(action='start', kind='swo')` first.")
                    cur = sess.swo_cursor if since_cursor is None else since_cursor
                    lines, new_cur = sess.swo_collector.buffer.read(
                        since_seq=cur,
                        max_lines=max_lines,
                        pattern=pattern,
                        include_all_partial=(since_cursor == 0),
                    )
                    if since_cursor is None and not pattern:
                        sess.swo_cursor = new_cur
                    return {
                        "kind": "swo",
                        "cursor": new_cur,
                        "line_count": len(lines),
                        "output": "\n".join(lines),
                    }

                if act_norm == "clear":
                    if sess.swo_collector:
                        sess.swo_collector.buffer.clear()
                    return {"kind": "swo", "cleared": True}

                if act_norm == "stop":
                    if sess.swo_collector:
                        tpiu_name = sess.swo_tpiu_name or "itm.tpiu"
                        sess.swo_collector.stop()
                        sess.swo_collector = None
                        sess.swo_tpiu_name = None
                        with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                            sess.gdb.execute(f"monitor {tpiu_name} disable", timeout=2.0)
                    return {"kind": "swo", "status": "stopped"}

        raise ValueError(
            f"Unsupported trace parameters: kind={kind!r} (expected 'rtt'|'swo'), "
            f"action={action!r} (expected 'start'|'read'|'write'|'clear'|'stop')."
        )
