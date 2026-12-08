# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
MCP Server exposing hardware & offline PX4/NuttX debugging tools to AI Agents
(Antigravity `agy`, Claude Code, Cursor, Codex, etc.).

Compatible with `mcp >= 2.0` (`MCPServer`) as well as `mcp 1.x` (`FastMCP`).
"""

from __future__ import annotations
import contextlib
from contextlib import asynccontextmanager
import functools
import hashlib
import json
import re
import shlex
import time
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path
from typing import Any, Literal

import anyio

try:
    from elftools.common.exceptions import ELFError as _ELFError
except ImportError:
    _ELFError = ValueError  # type: ignore[assignment,misc]

try:
    from mcp.server.mcpserver import MCPServer as _MCPServerClass
    from mcp.server.mcpserver.exceptions import ToolError as _ToolError
except ImportError:
    from mcp.server.fastmcp import FastMCP as _MCPServerClass  # type: ignore[no-redef]
    from mcp.server.fastmcp.exceptions import ToolError as _ToolError  # type: ignore[no-redef]

try:
    from mcp.server.connection import _NoChannelOutbound
except ImportError:
    _NoChannelOutbound = None  # type: ignore[assignment]

try:
    from mcp_types.version import MODERN_PROTOCOL_VERSIONS as _MODERN_PROTOCOL_VERSIONS
except ImportError:
    _MODERN_PROTOCOL_VERSIONS = frozenset()

from mcp.types import ToolAnnotations

from .. import serial as emdbg_serial
from ..debug.presets import detect_elf_metadata
from ..serial.utils import SerialException as EmdbgSerialException
from .discovery import discover_probes_and_ports
from .session import _CURRENT_MCP_CLIENT, DebugSessionManager, _format_telnet_url, clean_output, gdb_quote_path
from .telnet_nsh import TelnetNshClient, parse_telnet_endpoint
from .toolchain import run_environment_doctor

_INSTRUCTIONS = """\
You are connected to `emdbg-px4`, a hardware & RTOS-aware debugger for PX4 Autopilot / NuttX on ARM Cortex-M (STM32F4/F7/H7, etc.) via ST-Link V3/V2, DAPLink (CMSIS-DAP), J-Link, and CrashDebug.

Key Guidelines for Agents:
1. **Default Generic Mode (`board="generic"`)**: For debugging PX4 upper-layer modules, uORB topics, NuttX tasks/stacks/semaphores, `dmesg`, `perf`, or SVD peripherals, you ONLY need `elf="/path/to/firmware.elf"` in `session_connect`. Do NOT guess a board name unless inspecting board-specific GPIO net names (`fmu-v5x`, `fmu-v6x`, `fmu-v6s`, or a `board_config.h` path).
2. **Non-Blocking Execution**: `target_continue(wait_timeout=0)` resumes the MCU and returns immediately. Pass `wait_timeout=5.0` when expecting a breakpoint or fault to hit shortly.
3. **Live Inspection**: Inspection tools (`px4_tasks`, `px4_dmesg`, `px4_perf`, `px4_peripheral_read`, `inspect_eval`) default to `auto_interrupt=True`, briefly pausing the MCU (~100ms) and resuming automatically if it was running.
4. **Sleeping Task Stacks**: Always use `px4_task_backtrace(task=...)` instead of raw `px4_switch_task` — it atomically unwinds any NuttX task's stack and restores CPU registers safely.
5. **Hardware Safety**: Never halt a flight controller connected to live propellers/motors.
"""

_READONLY = ToolAnnotations(read_only_hint=True, destructive_hint=False)
_CONTROL = ToolAnnotations(read_only_hint=False, destructive_hint=False)
_DESTRUCTIVE = ToolAnnotations(read_only_hint=False, destructive_hint=True)

_EXPECTED_EXCEPTIONS = (
    RuntimeError,
    ValueError,
    FileNotFoundError,
    NotImplementedError,
    OSError,
    re.error,
    ET.ParseError,
    _ELFError,
    EmdbgSerialException,
)


def _reject_newlines(value: str | None, field_name: str):
    if value is not None and ("\n" in value or "\r" in value):
        raise ValueError(f"`{field_name}` must be a single-line value without newline characters.")


def _needs_cpp_language_retry(expr: str, err: str | None) -> bool:
    """Return True if a GDB expression/symbol failed because the active frame language is C/ASM."""
    if not err:
        return False
    return "::" in expr or any(
        tok in err
        for tok in (
            "within class or namespace",
            "No symbol",
            "No type",
            "syntax error",
        )
    )


def _tool_guard(fn):
    """
    Converts expected operational exceptions into MCP `ToolError` so `MCPServer` (`mcp >= 2.0`)
    delivers the full diagnostic message to the LLM instead of redacting it as an unexpected crash.
    """
    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except _ToolError:
            raise
        except _EXPECTED_EXCEPTIONS as exc:
            raise _ToolError(str(exc)) from exc
    return wrapper


def create_server(
    manager: DebugSessionManager | None = None,
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "WARNING",
) -> _MCPServerClass:
    mgr = manager or DebugSessionManager()
    registered_loop_conns: set[int] = set()

    @asynccontextmanager
    async def _server_lifespan(_app: Any):
        ls_id = uuid.uuid4().hex
        client_key = f"ls:{ls_id}"
        try:
            yield {"emdbg_ls_id": ls_id}
        finally:
            await anyio.to_thread.run_sync(mgr.close_client, client_key)

    def _register_conn_cleanup(exit_st: Any, cid_num: int, client_key: str):
        if exit_st is None:
            return

        async def _async_cleanup():
            registered_loop_conns.discard(cid_num)
            await anyio.to_thread.run_sync(mgr.close_client, client_key)

        if hasattr(exit_st, "push_async_callback"):
            exit_st.push_async_callback(_async_cleanup)
        else:
            exit_st.callback(lambda k=client_key, n=cid_num: (registered_loop_conns.discard(n), mgr.close_client(k)))

    def _is_persistent_loop_connection(conn: Any) -> bool:
        """
        Return True only for persistent handshake-era loop connections (`Connection.for_loop`).
        In MCP 2026-07-28+ modern duplex streams (`_serve_modern_stream`), every request
        builds a short-lived `Connection.from_envelope(..., outbound=NotifyOnlyOutbound(...))`
        whose `has_standalone_channel` is True, and unwinds `conn.exit_stack` immediately
        when `serve_one()` returns — registering `close_client` on that per-request
        `exit_stack` would destroy the debug session right after `session_connect` returns!
        """
        if conn is None or not getattr(conn, "has_standalone_channel", False):
            return False
        pv = getattr(conn, "protocol_version", None)
        if isinstance(pv, str) and (pv in _MODERN_PROTOCOL_VERSIONS or pv >= "2026-"):
            return False
        outbound = getattr(conn, "outbound", None)
        if outbound is not None and type(outbound).__name__ in ("_NoChannelOutbound", "NotifyOnlyOutbound"):
            return False
        if _NoChannelOutbound is not None and isinstance(outbound, _NoChannelOutbound):
            return False
        return True

    async def _client_scope_middleware(ctx: Any, call_next: Any) -> Any:
        req = getattr(ctx, "request", None)
        headers = getattr(req, "headers", None)
        sess_obj = getattr(ctx, "session", None)
        conn = getattr(sess_obj, "_connection", None)
        # Only trust `conn.session_id` validated by `StreamableHTTPSessionManager` (never raw
        # unvalidated `Mcp-Session-Id` headers when `conn.session_id` is None, preventing cross-client
        # hijacking/teardown on SSE and stateless Modern `2026-07-28` HTTP)!
        conn_sid = getattr(conn, "session_id", None)
        ls_ctx = getattr(ctx, "lifespan_context", None)
        ls_id = ls_ctx.get("emdbg_ls_id") if isinstance(ls_ctx, dict) else None
        is_persistent_loop = _is_persistent_loop_connection(conn)

        if conn_sid:
            client_key = f"mcp_sid:{conn_sid}"
            if is_persistent_loop:
                cid_num = id(conn)
                if cid_num not in registered_loop_conns:
                    registered_loop_conns.add(cid_num)
                    _register_conn_cleanup(getattr(conn, "exit_stack", None), cid_num, client_key)
        elif is_persistent_loop:
            cid_num = id(conn)
            client_key = f"loop:{cid_num}"
            if cid_num not in registered_loop_conns:
                registered_loop_conns.add(cid_num)
                _register_conn_cleanup(getattr(conn, "exit_stack", None), cid_num, client_key)
        elif req is not None:
            # Stateless / Modern `2026-07-28` HTTP request (where `ls_id` is shared server-wide):
            # isolate per authenticated principal, explicit `X-Emdbg-Client-Id` header, or client endpoint!
            principal = getattr(ctx, "auth_info", None) or getattr(req, "user", None)
            explicit_cid = None
            ua = ""
            if headers is not None:
                with contextlib.suppress(Exception):
                    explicit_cid = headers.get("x-emdbg-client-id")
                    ua = headers.get("user-agent") or ""
            if principal:
                raw_scope = f"auth:{principal}"
            elif explicit_cid:
                raw_scope = f"hdr:{explicit_cid}"
            else:
                client_addr = getattr(req, "client", None)
                host_part = getattr(client_addr, "host", None) or str(client_addr or "local")
                raw_scope = f"peer:{host_part}:{ua}"
            digest = hashlib.sha256(f"{ls_id}:{raw_scope}".encode("utf-8")).hexdigest()[:24]
            client_key = f"http:{digest}"
        elif ls_id:
            client_key = f"ls:{ls_id}"
        else:
            client_key = "default_client"

        tok = _CURRENT_MCP_CLIENT.set(client_key)
        try:
            return await call_next(ctx)
        finally:
            _CURRENT_MCP_CLIENT.reset(tok)

    try:
        mcp = _MCPServerClass(
            name="emdbg-px4",
            instructions=_INSTRUCTIONS,
            log_level=log_level,
            lifespan=_server_lifespan,
            middleware=[_client_scope_middleware],
        )
    except TypeError:
        mcp = _MCPServerClass(
            name="emdbg-px4",
            instructions=_INSTRUCTIONS,
            log_level=log_level,
        )

    # -------------------------------------------------------------------------
    # 1. Discovery & Toolchain Health
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def probe_discover(include_toolchain_check: bool = True) -> dict:
        """
        Discover connected USB debug probes (ST-Link V3/V2, DAPLink/CMSIS-DAP v1 & v2,
        J-Link), serial ports (including probe companion VCP UARTs for PX4 NSH), and
        optional EmbeddedToolChain health status.
        """
        result = discover_probes_and_ports()
        if include_toolchain_check:
            result["toolchain"] = run_environment_doctor()
        return result

    # -------------------------------------------------------------------------
    # 2. Session Lifecycle
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def session_connect(
        probe: str = "auto",
        elf: str | None = None,
        mcu: str = "auto",
        board: str = "generic",
        serial: str | None = None,
        speed_khz: int | None = None,
        has_nrst: bool = False,
        cmsis_dap_backend: Literal["auto", "usb_bulk", "hid"] = "auto",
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
        """
        Start a hardware or offline PX4/NuttX debug session.

        - `probe`: `"auto"` (detect USB probe), `"stlink"` (ST-Link V3/V2), `"daplink"` (`"cmsis-dap"`), or `"jlink"`.
        - `elf`: Path to `.elf` firmware with debug symbols. Automatically infers MCU family, PX4 source tree, and `_SEGGER_RTT` address.
        - `mcu`: `"auto"` (inferred from ELF) or explicit e.g. `"stm32h743"`, `"stm32h745"`, `"stm32h753"`, `"stm32h723"`, `"stm32f765"`, `"stm32f427"`.
        - `board`: `"generic"` (default, board-agnostic for software/RTOS debugging) or `"fmu-v5x"`, `"fmu-v6x"`, `"fmu-v6s"`, or path to PX4 `board_config.h`.
        - `custom_cfg`: Optional path to a custom OpenOCD `.cfg` file (e.g. `ocd-stm32.cfg`).
        - `coredump`: Optional path to `coredump*.txt` or PX4 `hardfault.log` for offline post-mortem analysis (requires `elf`).
        - `nsh_port`: Optional NSH endpoint — either a serial port (`/dev/ttyACM0`) OR an Ethernet Telnet IP/URL (`"192.168.1.100"`, `"telnet://192.168.1.100:23"`).
        - `halt_on_connect`: Set `False` to attach non-intrusively without leaving the MCU halted.
        """
        return mgr.connect(
            probe=probe,
            elf=elf,
            mcu=mcu,
            board=board,
            serial=serial,
            speed_khz=speed_khz,
            has_nrst=has_nrst,
            cmsis_dap_backend=cmsis_dap_backend,
            custom_cfg=custom_cfg,
            svd=svd,
            px4_dir=px4_dir,
            coredump=coredump,
            remote=remote,
            nsh_port=nsh_port,
            nsh_baudrate=nsh_baudrate,
            halt_on_connect=halt_on_connect,
            session_id=session_id,
        )

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def session_status(session_id: str | None = None) -> dict:
        """
        Query active debug session(s), target running/halted state, current PC/frame,
        and configured breakpoints/watchpoints.
        """
        sessions = mgr.list_sessions()
        if not sessions:
            return {"active_sessions": [], "connected": False}
        sess = mgr.get(session_id)
        with sess._lock:
            info: dict = {
                "connected": True,
                "active_sessions": sessions,
                "target": sess.current_stop_summary(),
            }
            if sess.gdb.interrupted or sess.is_offline:
                bp_txt = sess.gdb.execute("info breakpoints", timeout=2.0, to_string=True)
                info["breakpoints"] = clean_output(bp_txt, max_lines=50)
            return info

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def session_disconnect(session_id: str | None = None) -> dict:
        """
        Safely restore any switched task context, stop RTT/SWO/NSH streams,
        disconnect GDB, and terminate the probe server subprocess.
        """
        return mgr.disconnect(session_id=session_id)

    # -------------------------------------------------------------------------
    # 3. Flash, Reset & Execution Control
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_DESTRUCTIVE)
    @_tool_guard
    def target_flash(
        elf: str | None = None,
        reset_and_run: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Flash firmware `.elf` onto the target MCU via GDB `load`, reload symbols if
        `elf` changed, re-arm fault vector catch, and optionally reset & resume execution.
        """
        sess = mgr.get(session_id)
        if sess.is_offline:
            raise RuntimeError("Cannot flash firmware in an offline coredump session.")

        target_elf = Path(elf).expanduser().resolve() if elf else sess.elf_path
        if not target_elf or not target_elf.is_file():
            raise FileNotFoundError(f"Firmware ELF file not found: {target_elf}")

        # Validate ELF header/DWARF BEFORE issuing `file` in GDB so a corrupt or mid-link
        # `.elf` never wipes GDB's existing symbol table!
        new_meta = detect_elf_metadata(target_elf)

        with sess._lock:
            rtt_was_running = bool(
                sess.rtt_collector is not None and sess.backend.name == "openocd"
            )
            if rtt_was_running:
                with contextlib.suppress(Exception), sess.paused_scope(auto_interrupt=True):
                    sess.gdb.execute("monitor rtt stop", timeout=2.0, to_string=True)

            sess.reset_target(halt=True)
            quoted_elf = gdb_quote_path(target_elf)
            # Discard ALL loaded symbol tables (including `OBJF_USERLOADED` `add-symbol-file`
            # `bootloader.elf` from `session_connect` or an earlier flash) BEFORE `file`, so
            # GDB never leaves an older `bootloader.elf` at `gdb.objfiles()[0]` ahead of the
            # newly reloaded primary firmware ELF!
            sess.gdb.execute("symbol-file", timeout=5.0, to_string=True)
            # Always reload ELF symbols and metadata even when `sess.elf_path == target_elf`
            # so in-place firmware recompiles (`ninja ...`) never retain stale DWARF line
            # tables or stale global symbol addresses (`system_load`, `_SEGGER_RTT`, etc.)!
            file_out = sess.gdb.execute(f"file {quoted_elf}", timeout=10.0, to_string=True) or ""
            if sess.gdb.last_error:
                raise RuntimeError(f"Failed to load ELF symbols from {target_elf}: {sess.gdb.last_error}\n{clean_output(file_out, 20)}")
            sess.elf_path = target_elf
            sess.elf_meta = new_meta
            if sess.elf_meta.bootloader_elf and sess.elf_meta.bootloader_elf.is_file():
                sess.gdb.execute(
                    f"add-symbol-file {gdb_quote_path(sess.elf_meta.bootloader_elf)}",
                    timeout=5.0,
                    to_string=True,
                )

            load_out = sess.gdb.execute(f"load {quoted_elf}", timeout=120.0, to_string=True) or ""
            if sess.gdb.last_error:
                raise RuntimeError(f"Flash load failed: {sess.gdb.last_error}\n{clean_output(load_out, 40)}")

            # Reset Python SystemLoad & singleton caches so newly flashed firmware starts cleanly
            sess.gdb.execute(
                "python import px4.system_load, px4.utils; px4.system_load._SYSTEM_LOAD = None; px4.utils._Singleton._instances.clear()",
                timeout=2.0,
                to_string=True,
            )

            # Re-bind OpenOCD RTT control block address if RTT was active and `_SEGGER_RTT` moved
            if rtt_was_running and sess.elf_meta and sess.elf_meta.rtt_cb_address:
                with contextlib.suppress(Exception):
                    sess.gdb.execute(
                        f'monitor rtt setup {sess.elf_meta.rtt_cb_address:#x} 0x1000 "SEGGER RTT"',
                        timeout=2.0,
                        to_string=True,
                    )
                    sess.gdb.execute("monitor rtt start", timeout=3.0, to_string=True)

            # Explicitly reset & flush register cache after `load` so `$pc` is loaded from
            # the hardware Reset_Handler rather than GDB's ELF ENTRY(_vectors) MSP slot!
            reset_out = sess.reset_target(halt=not reset_and_run)
            actual_state = "running" if sess.is_running else "halted"
            resp = {
                "flashed": str(target_elf),
                "load_summary": clean_output(f"{load_out}\n{reset_out}", max_lines=45),
                "state": actual_state,
            }
            if actual_state == "halted":
                resp["target"] = sess.current_stop_summary()
            return resp

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def target_reset(
        halt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Reset the target MCU (`halt=True` halts at reset vector with fault catch armed;
        `halt=False` resets and immediately runs firmware).
        """
        sess = mgr.get(session_id)
        if sess.is_offline:
            raise RuntimeError("Cannot reset an offline coredump session.")

        with sess._lock:
            out = sess.reset_target(halt=halt)
            actual_state = "running" if sess.is_running else "halted"
            if actual_state == "running":
                return {"reset": True, "state": "running", "output": out}

            return {
                "reset": True,
                "state": "halted",
                "output": out,
                "target": sess.current_stop_summary(),
            }

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def target_halt(session_id: str | None = None) -> dict:
        """Halt (interrupt) the running MCU and return the current frame and PC."""
        sess = mgr.get(session_id)
        with sess._lock:
            if sess.is_offline:
                return sess.current_stop_summary()
            sess.gdb.interrupt_and_wait()
            return sess.current_stop_summary()

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def target_continue(
        wait_timeout: float = 0.0,
        halt_on_timeout: bool = False,
        session_id: str | None = None,
    ) -> dict:
        """
        Resume MCU execution.
        - `wait_timeout == 0` (default): resumes asynchronously and returns immediately (`state="running"`).
        - `wait_timeout > 0`: waits up to `wait_timeout` seconds for a breakpoint, watchpoint, or fault to stop the MCU.
        - `halt_on_timeout`: if `True` and `wait_timeout` expires without hitting a breakpoint, halts the MCU again.
        """
        sess = mgr.get(session_id)
        if sess.is_offline:
            raise RuntimeError("Cannot continue execution in an offline coredump session.")

        with sess._lock:
            if wait_timeout <= 0:
                was_halted = not sess.is_running
                resumed = sess.gdb.continue_nowait()
                if was_halted and not resumed and not sess.is_running:
                    raise RuntimeError(
                        f"Failed to resume target MCU: {sess.gdb.last_error or 'continue command aborted'}"
                    )
                return {"state": "running" if sess.is_running else "halted"}

            stopped = sess.gdb.continue_wait(timeout=wait_timeout)
            if stopped:
                return {
                    "stopped_within_timeout": True,
                    **sess.current_stop_summary(),
                }
            if not sess.is_running:
                raise RuntimeError(
                    f"Failed to resume target MCU: {sess.gdb.last_error or 'target remained halted'}"
                )

            if halt_on_timeout:
                sess.gdb.interrupt_and_wait()
                return {
                    "stopped_within_timeout": False,
                    "halted_on_timeout": True,
                    **sess.current_stop_summary(),
                }

            return {
                "stopped_within_timeout": False,
                "state": "running",
            }

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def target_step(
        mode: Literal["next", "step", "finish", "nexti", "stepi"] = "next",
        count: int = 1,
        session_id: str | None = None,
    ) -> dict:
        """
        Single-step the halted MCU (`next` step-over, `step` step-into, `finish` step-out,
        `nexti`/`stepi` instruction step) and return updated source frame & locals.
        """
        sess = mgr.get(session_id)
        if sess.is_offline:
            raise RuntimeError("Cannot step in an offline coredump session.")

        with sess._lock:
            if sess.is_running:
                raise RuntimeError("Target is running; call `target_halt` before stepping.")

            sess.gdb._stop_event.clear()
            cmd = f"{mode} {count}" if count > 1 and mode != "finish" else mode
            step_out = sess.gdb.execute(cmd, timeout=10.0, to_string=True) or ""
            if sess.gdb.last_error:
                return {
                    "step_command": cmd,
                    "step_output": clean_output(step_out, max_lines=30),
                    "error": sess.gdb.last_error,
                    "target": sess.current_stop_summary(),
                }
            stopped = sess.gdb.wait_for_stop(timeout=10.0) is not None or sess.gdb.interrupted
            post_step_out = sess.gdb.read(clear=True)
            if post_step_out:
                step_out = f"{step_out}\n{post_step_out}" if step_out else post_step_out
            if not stopped:
                return {
                    "step_command": cmd,
                    "step_output": clean_output(step_out, max_lines=30),
                    "timed_out_still_running": True,
                    "target": {"state": "running"},
                    "note": "Statement did not complete within 10.0s; target is still running. Call `target_halt` to interrupt.",
                }
            locals_out = sess.gdb.execute("info locals", timeout=3.0, to_string=True) or ""
            return {
                "step_command": cmd,
                "step_output": clean_output(step_out, max_lines=30),
                "target": sess.current_stop_summary(),
                "locals": clean_output(locals_out, max_lines=40),
            }

    # -------------------------------------------------------------------------
    # 4. Breakpoints, Watchpoints & Core Inspection
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def breakpoint_manage(
        action: Literal["add", "add_relative", "watch", "rwatch", "awatch", "delete", "clear_all", "list"] = "list",
        location: str | None = None,
        condition: str | None = None,
        bp_number: int | None = None,
        temporary: bool = False,
        hardware: bool = False,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Manage software/hardware breakpoints and memory watchpoints.
        - `add`: `location` can be function name (`Commander::run`), `file.cpp:123`, or `*0x08001234` (`temporary=True` -> `tbreak`/`thbreak`, `hardware=True` -> `hbreak`/`thbreak`).
        - `add_relative`: `emdbg` resilient relative location `(file):function:+offset` or `(file):function:regex`.
        - `watch` / `rwatch` / `awatch`: Hardware write / read / access watchpoint on `location` expression/address.
        - `delete`: Delete `bp_number`. `clear_all`: Delete all breakpoints. `list`: List active breakpoints.
        """
        _reject_newlines(location, "location")
        _reject_newlines(condition, "condition")

        sess = mgr.get(session_id)
        output = ""
        err: str | None = None
        created_bp_id: int | None = None
        table = ""
        try:
            with sess.paused_scope(auto_interrupt=auto_interrupt):
                if action == "list":
                    output = sess.gdb.execute("info breakpoints", timeout=3.0, to_string=True) or ""
                    err = sess.gdb.last_error
                elif action == "clear_all":
                    output = sess.gdb.execute("delete breakpoints", timeout=3.0, to_string=True) or "All breakpoints deleted."
                    err = sess.gdb.last_error
                    if hasattr(sess.gdb, "active_breakpoints"):
                        sess.gdb.active_breakpoints.clear()
                elif action == "delete":
                    if bp_number is None:
                        raise ValueError("`bp_number` is required when `action='delete'`.")
                    output = sess.gdb.execute(f"delete {bp_number}", timeout=3.0, to_string=True) or f"Deleted breakpoint {bp_number}."
                    err = sess.gdb.last_error
                    if hasattr(sess.gdb, "active_breakpoints"):
                        sess.gdb.active_breakpoints.discard(str(bp_number))
                elif action in ("add", "add_relative", "watch", "rwatch", "awatch"):
                    if not location:
                        raise ValueError(f"`location` is required when `action={action!r}`.")
                    sess.gdb.read_logs(clear=True)
                    if temporary and hardware:
                        brk_kw = "thbreak"
                    elif hardware:
                        brk_kw = "hbreak"
                    elif temporary:
                        brk_kw = "tbreak"
                    else:
                        brk_kw = "break"

                    if action == "add_relative":
                        if hardware or temporary:
                            loc_out = sess.gdb.execute(
                                f"python import px4; print('__RLOC__:' + px4.utils.gdb_relative_location(gdb, {json.dumps(location)}))",
                                timeout=5.0,
                                to_string=True,
                            ) or ""
                            m_rloc = re.search(r"__RLOC__:(\S+)", loc_out)
                            if m_rloc and not sess.gdb.last_error:
                                cmd = f"{brk_kw} {m_rloc.group(1)}"
                            else:
                                cmd = f"px4_rbreak {location}"
                        else:
                            cmd = f"px4_rbreak {location}"
                    elif action == "add":
                        cmd = f"{brk_kw} {location}"
                        if condition:
                            cmd += f" if {condition}"
                    else:
                        cmd = f"{action} {location}"

                    output = sess.gdb.execute(cmd, timeout=5.0, to_string=True) or ""
                    logs = sess.gdb.read_logs(clear=True)
                    err = sess.gdb.last_error
                    if err and action != "add_relative" and (
                        "::" in f"{location} {condition or ''}" or "within class or namespace" in err
                    ):
                        output = sess.gdb.execute(f"with language c++ -- {cmd}", timeout=5.0, to_string=True) or ""
                        logs = sess.gdb.read_logs(clear=True)
                        err = sess.gdb.last_error

                    if m_bp := re.search(r"(?<!Deleted\s)(?:breakpoint|watchpoint)\s+(\d+)\b", output, re.IGNORECASE):
                        created_bp_id = int(m_bp.group(1))

                    if created_bp_id is not None and condition and action in ("add_relative", "watch", "rwatch", "awatch") and not err:
                        sess.gdb.execute(f"condition {created_bp_id} {condition}", timeout=2.0, to_string=True)
                        if sess.gdb.last_error and (
                            "::" in condition or "within class or namespace" in (sess.gdb.last_error or "")
                        ):
                            sess.gdb.execute(f"with language c++ -- condition {created_bp_id} {condition}", timeout=2.0, to_string=True)
                        if sess.gdb.last_error:
                            err = sess.gdb.last_error
                            # Roll back the newly created unconditional breakpoint/watchpoint so it cannot trigger unexpectedly!
                            sess.gdb.execute(f"delete {created_bp_id}", timeout=2.0, to_string=True)
                            if hasattr(sess.gdb, "active_breakpoints"):
                                sess.gdb.active_breakpoints.discard(str(created_bp_id))
                            created_bp_id = None

                    if err is None and created_bp_id is None:
                        detail = clean_output(f"{logs}\n{output}", max_lines=10).strip()
                        err = detail or f"GDB did not create a {action} breakpoint at {location!r} (symbol missing or inlined)."

                table = sess.gdb.execute("info breakpoints", timeout=3.0, to_string=True) or ""
                sess.has_active_breakpoints = bool(re.search(r"(?m)^\s*\d+\s+", table))
        except RuntimeError as exc:
            # If auto-resume after `paused_scope` failed because the newly added hardware
            # breakpoint/watchpoint exhausted Cortex-M FPB/DWT comparators (`Z1`/`Z2` -> `E0E`),
            # roll back `created_bp_id` and resume the running MCU cleanly!
            if created_bp_id is not None and "Failed to resume target MCU" in str(exc):
                with sess._lock:
                    sess.gdb.execute(f"delete {created_bp_id}", timeout=2.0, to_string=True)
                    if hasattr(sess.gdb, "active_breakpoints"):
                        sess.gdb.active_breakpoints.discard(str(created_bp_id))
                    table = sess.gdb.execute("info breakpoints", timeout=3.0, to_string=True) or ""
                    sess.has_active_breakpoints = bool(re.search(r"(?m)^\s*\d+\s+", table))
                    sess.gdb.continue_nowait()
                err = f"Hardware breakpoint/watchpoint comparator exhausted or rejected on resume (rolled back #{created_bp_id}): {exc}"
                created_bp_id = None
            else:
                raise

        resp = {
            "action": action,
            "result": clean_output(output, max_lines=30),
            "error": err,
            "breakpoints": clean_output(table, max_lines=60),
        }
        if action in ("add", "add_relative", "watch", "rwatch", "awatch"):
            resp["created"] = created_bp_id is not None and err is None
            resp["bp_number"] = created_bp_id
        return resp

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def inspect_context(
        frame: int = 0,
        max_frames: int = 25,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Inspect current call stack (`px4_backtrace` & GDB `backtrace`), arguments,
        local variables, and source code lines around `frame`.
        """
        if frame < 0:
            raise ValueError("`frame` index must be >= 0.")
        sess = mgr.get(session_id)
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            px4_bt = (sess.gdb.execute("px4_backtrace", timeout=5.0, to_string=True) or "") if sess.elf_path else ""
            gdb_bt = sess.gdb.execute(f"backtrace {max_frames}", timeout=5.0, to_string=True) or ""
            switched_nonzero = False
            try:
                # Always explicitly select & verify `frame` (even `frame 0`, in case a prior
                # `gdb_execute` left GDB on a non-zero stack frame)!
                frame_out = sess.gdb.execute(f"frame {frame}", timeout=2.0, to_string=True) or ""
                if sess.gdb.last_error or any(
                    tok in frame_out for tok in ("No frame at level", "out of range", "No stack.")
                ):
                    raise ValueError(
                        f"Cannot select stack frame {frame}: "
                        f"{sess.gdb.last_error or clean_output(frame_out, max_lines=5)}"
                    )
                switched_nonzero = frame > 0
                args_txt = sess.gdb.execute("info args", timeout=3.0, to_string=True) or ""
                locals_txt = sess.gdb.execute("info locals", timeout=3.0, to_string=True) or ""
                src_txt = sess.gdb.execute("list", timeout=3.0, to_string=True) or ""
            finally:
                if switched_nonzero:
                    sess.gdb.execute("frame 0", timeout=2.0, to_string=True)
            return {
                "selected_frame": frame,
                "px4_backtrace": clean_output(px4_bt, max_lines=max_frames + 5),
                "gdb_backtrace": clean_output(gdb_bt, max_lines=max_frames + 10),
                "args": clean_output(args_txt, max_lines=40),
                "locals": clean_output(locals_txt, max_lines=60),
                "source": clean_output(src_txt, max_lines=25),
            }

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def inspect_eval(
        expression: str,
        format_spec: str = "",
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Evaluate any C/C++ symbol, struct, pointer, or expression in GDB (e.g.
        `*g_readytorun.head`, `hrt_absolute_time::base_time`, class members, or arrays).
        Optional `format_spec`: `"x"` (hex), `"t"` (binary), `"d"` (decimal), `"s"` (string).
        """
        _reject_newlines(expression, "expression")
        _reject_newlines(format_spec, "format_spec")
        if format_spec and not re.fullmatch(r"/?[a-zA-Z0-9]+", format_spec):
            raise ValueError(f"Invalid GDB print format specifier: {format_spec!r}")

        sess = mgr.get(session_id)
        fmt = f"/{format_spec.lstrip('/')} " if format_spec else " "
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            out = sess.gdb.execute(f"print{fmt}{expression}", timeout=5.0, to_string=True) or ""
            err = sess.gdb.last_error
            used_cpp_fallback = False

            # When `auto_interrupt=True` halts the MCU inside a C or ASM frame (e.g. `nx_start.c`),
            # GDB's `auto` language defaults to C and fails to parse C++ `ns::Class::member` expressions.
            # Retry automatically with `with language c++ --` before reporting an error!
            if _needs_cpp_language_retry(expression, err):
                cpp_out = sess.gdb.execute(
                    f"with language c++ -- print{fmt}{expression}",
                    timeout=5.0,
                    to_string=True,
                ) or ""
                if not sess.gdb.last_error:
                    out = cpp_out.replace("Warning: the current language does not match this frame.", "").strip()
                    err = None
                    used_cpp_fallback = True

            whatis_prefix = "with language c++ -- " if used_cpp_fallback else ""
            ptype = (
                sess.gdb.execute(f"{whatis_prefix}whatis {expression}", timeout=2.0, to_string=True) or ""
            ).replace("Warning: the current language does not match this frame.", "").strip()
            resp = {
                "expression": expression,
                "type": clean_output(ptype, max_lines=5),
                "value": clean_output(out, max_lines=150),
                "error": err,
            }
            if used_cpp_fallback:
                resp["language_fallback"] = "c++"
            return resp

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def inspect_memory(
        address_or_expr: str | None = None,
        count: int = 16,
        unit: Literal["b", "h", "w", "g", "i", "s"] = "w",
        include_registers: bool = False,
        write_uint32: int | None = None,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Read target memory (`unit`: `b`=byte, `h`=halfword, `w`=32-bit word, `g`=64-bit,
        `i`=disassembly instructions, `s`=C string), optionally write a 32-bit value,
        or dump Cortex-M CPU/FPU registers (`include_registers=True`).
        """
        _reject_newlines(address_or_expr, "address_or_expr")
        if count < 1 or count > 4096:
            raise ValueError("`count` must be between 1 and 4096.")

        sess = mgr.get(session_id)
        result: dict = {}
        used_cpp_fallback = False
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            if write_uint32 is not None:
                if not address_or_expr:
                    raise ValueError("`address_or_expr` is required when `write_uint32` is specified.")
                sess.gdb.execute(
                    f"set *(unsigned int *)({address_or_expr}) = {write_uint32:#x}",
                    timeout=3.0, to_string=True,
                )
                if _needs_cpp_language_retry(address_or_expr, sess.gdb.last_error):
                    sess.gdb.execute(
                        f"with language c++ -- set *(unsigned int *)({address_or_expr}) = {write_uint32:#x}",
                        timeout=3.0, to_string=True,
                    )
                    if not sess.gdb.last_error:
                        used_cpp_fallback = True
                if sess.gdb.last_error:
                    raise RuntimeError(f"Memory write failed: {sess.gdb.last_error}")
                result["written_uint32"] = f"{write_uint32:#x}"

            if address_or_expr:
                fmt = f"{count}{unit}" if unit in ("i", "s") else f"{count}x{unit}"
                mem_out = sess.gdb.execute(f"x/{fmt} {address_or_expr}", timeout=5.0, to_string=True) or ""
                mem_err = sess.gdb.last_error
                if _needs_cpp_language_retry(address_or_expr, mem_err):
                    cpp_mem = sess.gdb.execute(
                        f"with language c++ -- x/{fmt} {address_or_expr}",
                        timeout=5.0, to_string=True,
                    ) or ""
                    if not sess.gdb.last_error:
                        mem_out = cpp_mem.replace("Warning: the current language does not match this frame.", "").strip()
                        mem_err = None
                        used_cpp_fallback = True
                    else:
                        addr_info = sess.gdb.execute(
                            f"with language c++ -- info address {address_or_expr}",
                            timeout=3.0, to_string=True,
                        ) or ""
                        if not sess.gdb.last_error:
                            if m_addr := re.search(r"at (?:address )?(0x[0-9a-fA-F]+)", addr_info):
                                cpp_mem2 = sess.gdb.execute(
                                    f"x/{fmt} {m_addr.group(1)}",
                                    timeout=5.0, to_string=True,
                                ) or ""
                                if not sess.gdb.last_error:
                                    mem_out = cpp_mem2
                                    mem_err = None
                                    used_cpp_fallback = True
                result["memory"] = clean_output(mem_out, max_lines=200)
                if mem_err:
                    result["error"] = mem_err

            if include_registers or not address_or_expr:
                regs_out = sess.gdb.execute("px4_registers 1", timeout=5.0, to_string=True) or ""
                result["registers"] = clean_output(regs_out, max_lines=100)

        if used_cpp_fallback:
            result["language_fallback"] = "c++"
        return result

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def gdb_execute(
        command: str,
        timeout: float = 8.0,
        auto_interrupt: bool = False,
        max_lines: int = 250,
        session_id: str | None = None,
    ) -> dict:
        """
        Execute a raw GDB CLI or PX4 user command as an escape hatch when specialized
        MCP tools are insufficient. Output is automatically stripped of ANSI escape codes.
        """
        sess = mgr.get(session_id)
        if auto_interrupt:
            with sess._lock:
                with sess.paused_scope(auto_interrupt=True):
                    res = sess.exec_gdb(command, timeout=timeout, max_lines=max_lines)
                # Refresh `target_state` AFTER `paused_scope` exits so auto-resumed targets
                # accurately report `"running"` instead of `"halted"`!
                res["target_state"] = (
                    "offline" if sess.is_offline else ("halted" if sess.gdb.interrupted else "running")
                )
                return res
        return sess.exec_gdb(command, timeout=timeout, max_lines=max_lines)

    # -------------------------------------------------------------------------
    # 5. PX4 / NuttX Deep Introspection (Board-Agnostic + Optional Overlay)
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def px4_tasks(
        with_files: bool = False,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Inspect all NuttX RTOS tasks (`struct tcb_s`): PID, task name, current function,
        CPU usage %, stack usage vs limit (highlighting near-overflows), priority boosts,
        state, and semaphore/signal wait chains (works across ALL PX4 boards).
        """
        sess = mgr.get(session_id)
        cmd = "px4_tasks --files" if with_files else "px4_tasks"
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            out = sess.gdb.execute(cmd, timeout=10.0, to_string=True) or ""
            err = sess.gdb.last_error
        return {
            "tasks_table": clean_output(out, max_lines=200),
            "error": err,
        }

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def px4_task_backtrace(
        task: str,
        include_locals: bool = False,
        session_id: str | None = None,
    ) -> dict:
        """
        Atomically inspect the call stack of ANY sleeping, blocked, or runnable NuttX task
        by PID (e.g. `"394"`) or task name (e.g. `"commander"`, `"ekf2"`, `"wq:rate_ctrl"`).
        Automatically restores original CPU registers before returning.
        """
        _reject_newlines(task, "task")
        sess = mgr.get(session_id)
        return sess.task_backtrace_atomic(task=task, include_locals=include_locals)

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def px4_dmesg(
        filter_pattern: str | None = None,
        max_lines: int = 200,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Read PX4's in-RAM `g_console_buffer` (`dmesg` boot log and runtime errors)
        directly over SWD — works even without a UART/USB serial cable attached.
        """
        rx = re.compile(filter_pattern, re.IGNORECASE) if filter_pattern else None
        sess = mgr.get(session_id)
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            out = sess.gdb.execute("px4_dmesg", timeout=6.0, to_string=True) or ""
            err = sess.gdb.last_error
        cleaned = clean_output(out, max_lines=0, max_chars=64000)
        if rx is not None:
            lines = [ln for ln in cleaned.splitlines() if rx.search(ln)]
            cleaned = "\n".join(lines)
        return {
            "dmesg": clean_output(cleaned, max_lines=max_lines),
            "error": err,
        }

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def px4_perf(
        name_filter: str | None = None,
        sort_by: Literal["events", "elapsed", "average", "most", "rms", "name"] | None = "most",
        max_lines: int = 150,
        action: Literal[
            "perf_counters",
            "dwt_enable",
            "dwt_read",
            "dwt_measure_function",
            "dwt_measure_between",
        ] = "perf_counters",
        target: str | None = None,
        end_target: str | None = None,
        cpu_freq_hz: int | None = None,
        window_ms: float | None = None,
        samples: int = 1,
        timeout: float = 5.0,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Inspect PX4 `perf_counter` profiling metrics OR measure exact hardware CPU clock
        cycles (~2.08 ns resolution @ 480 MHz) via ARM Cortex-M `DWT->CYCCNT`:
        - `action="perf_counters"` (default): List PX4 `perf_counter` rates/latencies (`name_filter`, `sort_by`).
        - `action="dwt_enable"`: Enable `CoreDebug->DEMCR.TRCENA` + `DWT->CTRL.CYCCNTENA`.
        - `action="dwt_read"`: Read live `DWT->CYCCNT` (pass `window_ms=100` while running to sample cycle delta & MHz).
        - `action="dwt_measure_function"`: Measure exact cycles & µs/ns from `target` function/ISR entry to return (`samples=1..32`).
        - `action="dwt_measure_between"`: Measure exact cycles & µs/ns from `target` to `end_target` (`samples=1..32`).
        """
        _reject_newlines(name_filter, "name_filter")
        _reject_newlines(target, "target")
        _reject_newlines(end_target, "end_target")

        sess = mgr.get(session_id)
        if action != "perf_counters":
            return sess.profile_dwt_cycles(
                action=action,
                target=target,
                end_target=end_target,
                cpu_freq_hz=cpu_freq_hz,
                window_ms=window_ms,
                samples=samples,
                timeout=timeout,
                auto_interrupt=auto_interrupt,
            )

        if name_filter:
            re.compile(name_filter)
        cmd = "px4_perf"
        if sort_by:
            cmd += f" -s {sort_by}"
        if name_filter:
            cmd += f" -- {shlex.quote(name_filter)}"
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            out = sess.gdb.execute(cmd, timeout=10.0, to_string=True) or ""
            err = sess.gdb.last_error
        return {
            "perf_counters": clean_output(out, max_lines=max_lines),
            "error": err,
        }

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def px4_system_io(
        view: Literal["files", "uorb", "wq", "params", "interrupts", "gpios", "discover", "cache_mpu", "dma", "rtos"] = "files",
        pin_filter: str | None = None,
        function_filter: str | None = None,
        decode_data: bool = False,
        max_samples: int = 1,
        include_defaults: bool = False,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Inspect PX4/NuttX system, uORB, WorkQueue, Parameters, RTOS & ARMv7-M/STM32 hardware I/O tables:
        - `files`: Open NuttX VFS / character device / `<socket>` file descriptors and owning tasks (`px4_files`). Note: modern PX4 C++ uORB subscriptions bypass VFS; use `view="uorb"` for uORB topics.
        - `uorb`: In-memory C++ `uORB::DeviceMaster` topic nodes, instances, message/queue sizes, publish generations, `#sub`, and `SubscriptionCallbackWorkItem` callbacks (`px4_uorb`; pass `decode_data=True`, `max_samples=1..16`, and regex `function_filter` for SWD/offline `listener <topic>` payload decoding).
        - `wq`: In-memory C++ `px4::WorkQueue` worker threads, pending queue depths, currently executing `WorkItem`, and non-destructive average run rates/intervals (`px4_wq`; optional regex `function_filter`).
        - `params`: Active PX4 runtime parameters from `user_config` / `runtime_defaults` / `px4::parameters` (`px4_params`; shows modified non-default params by default, or all matching params when regex `function_filter` e.g. `"SER_|EKF2_|IMU_"` or `include_defaults=True` is set).
        - `interrupts`: Active/Enabled/Pending NVIC, NuttX `g_irqvector` & direct `SCB->VTOR` ISRs (`px4_interrupts`).
        - `gpios`: Live STM32 GPIO pin states (`px4_gpios`), with optional `board` schematic pinout overlay.
        - `discover`: Silicon `DBGMCU_IDCODE`, revision, Flash size, and UID (`px4_discover`).
        - `cache_mpu`: Cortex-M7 I/D-Cache, ITCM/DTCM, `CACR`/`ABFSR`, and ARMv7-M MPU regions (`px4_cache_mpu`).
        - `dma`: Active STM32 `DMA1`/`DMA2`/`BDMA`/`MDMA`/`DMAMUX1-2`/`Ethernet_DMA` channels + Write-Back D-Cache & DTCM bus coherency audit (`px4_dma`).
        - `rtos`: NuttX `g_mmheap` heap fragmentation & integrity, `g_intstackalloc` ISR stack watermark, and `PRIMASK`/`BASEPRI`/`SHPR` masking audit (`px4_rtos`).
        """
        _reject_newlines(pin_filter, "pin_filter")
        _reject_newlines(function_filter, "function_filter")
        if max_samples < 1 or max_samples > 16:
            raise ValueError("`max_samples` must be between 1 and 16.")

        sess = mgr.get(session_id)
        if view == "files":
            cmd = "px4_files"
        elif view == "uorb":
            cmd = "px4_uorb"
            if decode_data:
                cmd += f" --decode -n {int(max_samples)}"
            if function_filter:
                re.compile(function_filter)
                cmd += f" {shlex.quote(function_filter)}"
        elif view == "wq":
            cmd = "px4_wq"
            if function_filter:
                re.compile(function_filter)
                cmd += f" {shlex.quote(function_filter)}"
        elif view == "params":
            cmd = "px4_params"
            if include_defaults:
                cmd += " --all"
            if function_filter:
                re.compile(function_filter)
                cmd += f" {shlex.quote(function_filter)}"
        elif view == "interrupts":
            cmd = "px4_interrupts 1"
        elif view == "discover":
            cmd = "px4_discover"
        elif view == "cache_mpu":
            cmd = "px4_cache_mpu"
        elif view == "dma":
            cmd = "px4_dma"
        elif view == "rtos":
            cmd = "px4_rtos"
        elif view == "gpios":
            if function_filter and sess.board_mode == "generic":
                raise ValueError(
                    "`function_filter` requires board pinout metadata, but current session is in `board='generic'` mode. "
                    "Use `pin_filter` (e.g. `'^A'` or `'A5'`), or reconnect with `board='fmu-v6x'` / a `board_config.h` path."
                )
            cmd = "px4_gpios -c 1"
            if pin_filter:
                re.compile(pin_filter)
                cmd += f" -pf {shlex.quote(pin_filter)}"
            if function_filter:
                re.compile(function_filter)
                cmd += f" -ff {shlex.quote(function_filter)}"
        else:
            raise ValueError(f"Unknown view: {view}")

        with sess.paused_scope(auto_interrupt=auto_interrupt):
            out = sess.gdb.execute(cmd, timeout=12.0, to_string=True) or ""
            err = sess.gdb.last_error
        max_tbl_lines = 500 if (view == "uorb" and decode_data) or view == "params" else 250
        return {
            "view": view,
            "board_mode": sess.board_mode,
            "table": clean_output(out, max_lines=max_tbl_lines),
            "error": err,
        }

    @mcp.tool(annotations=_READONLY)
    @_tool_guard
    def px4_peripheral_read(
        peripheral: str,
        register: str | None = None,
        svd_file: str | None = None,
        auto_interrupt: bool = True,
        session_id: str | None = None,
    ) -> dict:
        """
        Decode STM32 SVD peripheral OR ARMv7-M core peripheral register bitfields:
        - Vendor SVD peripherals (case-insensitive & prefix-tolerant, e.g. `peripheral="SPI1", register="CR1"`,
          `peripheral="eth_dma"`, `peripheral="DMAMUX1", register="C0CR"`, `peripheral="BDMA", register="CCR0"`).
        - ARMv7-M core peripherals missing from ST SVD: `MPU`, `SCB`, `CACHE`, `TCM`, `NVIC`, `SYSTICK`/`STK`, `FPU`, `DWT`.
        Note: Reading certain data registers (e.g. `DR`/`RDR`) may have hardware read side-effects.
        """
        _reject_newlines(peripheral, "peripheral")
        _reject_newlines(register, "register")
        if not re.fullmatch(r"[A-Za-z0-9_]+", peripheral):
            raise ValueError(f"Invalid peripheral identifier: {peripheral!r}")
        if register and not re.fullmatch(r"[A-Za-z0-9_\[\]]+", register):
            raise ValueError(f"Invalid register identifier: {register!r}")

        sess = mgr.get(session_id)
        with sess.paused_scope(auto_interrupt=auto_interrupt):
            if svd_file:
                svd_path = Path(svd_file).expanduser().resolve()
                if not svd_path.is_file():
                    raise FileNotFoundError(f"SVD file not found: {svd_path}")
                sess.gdb.execute(f"arm loadfile st {gdb_quote_path(svd_path)}", timeout=5.0, to_string=True)
            arg = f"{peripheral} {register}" if register else peripheral
            out = sess.gdb.execute(f"px4_pshow {arg}", timeout=8.0, to_string=True) or ""
            err = sess.gdb.last_error
        return {
            "peripheral": peripheral,
            "register": register,
            "bitfields": clean_output(out, max_lines=250),
            "error": err,
        }

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def px4_fault_analyze(
        export_coredump_path: str | None = None,
        session_id: str | None = None,
    ) -> dict:
        """
        One-shot Cortex-M HardFault / MemManage / BusFault / UsageFault / assertion analyzer.
        Decodes `SCB->CFSR`, `HFSR`, `DFSR`, `MMFAR`, `BFAR` fault bits, dumps CPU registers,
        unwinds the fault stack backtrace, and optionally saves a CrashDebug `coredump` file.
        """
        _reject_newlines(export_coredump_path, "export_coredump_path")
        sess = mgr.get(session_id)
        return sess.analyze_fault_state(export_coredump=export_coredump_path)

    # -------------------------------------------------------------------------
    # 6. NSH Serial Console & GDB Co-Debugging
    # -------------------------------------------------------------------------
    # Cap single synchronous NSH wait well below the 180s (3-minute) MCP tool-call ceiling
    # so the server ALWAYS returns partial output cleanly instead of leaving an orphaned
    # thread that drains `self._stream` after client timeout!
    _MAX_NSH_SYNC_WAIT_S = 90.0
    # Safe per-line threshold below standard NuttX `CONFIG_NSH_LINELEN` (80 / 128 / 256)
    _SAFE_NSH_CHUNK_LEN = 72

    def _strip_echoed_cmd_info(text: str, cmd: str | None) -> tuple[str, bool]:
        """
        Strips echoed command line (with or without leading `'nsh> '` prefix) and returns
        `(stripped_text, saw_command_echo)`.
        """
        if not text:
            return text, False
        lines = list(text.splitlines())
        while lines and lines[0].strip() in ("", "nsh>"):
            lines.pop(0)
        if not lines or not cmd:
            return "\n".join(lines), False

        cmd_s = cmd.strip()
        first = lines[0].strip()
        first_noprompt = re.sub(r"^(?:nsh>\s*)+", "", first).strip()
        if (
            first == cmd_s
            or first_noprompt == cmd_s
            or (len(cmd_s) >= 60 and len(first_noprompt) >= 60 and cmd_s.startswith(first_noprompt))
        ):
            return "\n".join(lines[1:]), True
        return "\n".join(lines), False

    def _strip_echoed_cmd(text: str, cmd: str | None) -> str:
        stripped, _ = _strip_echoed_cmd_info(text, cmd)
        return stripped

    def _is_reboot_command(cmd: str | None) -> bool:
        return bool(cmd and re.match(r"^\s*(?:reboot(?:\s+-[bi]+)*|shutdown)\s*$", cmd))

    def _looks_like_non_nsh_traffic(raw_text: str) -> bool:
        if not raw_text:
            return False
        non_print = sum(
            1 for ch in raw_text
            if ch == "\ufffd" or (ord(ch) < 32 and ch not in "\r\n\t\x1b")
        )
        return non_print >= 2

    def _split_nsh_compound_command(command: str, max_chunk_len: int = _SAFE_NSH_CHUNK_LEN) -> list[str]:
        """
        Splits compound `;`-separated NSH commands (respecting single/double quotes and `\\` escapes)
        into safe sub-batches when `command` exceeds `max_chunk_len` (avoiding silent truncation at
        NuttX `CONFIG_NSH_LINELEN`) or when a trailing `reboot` clause is chained after other commands.
        """
        clauses: list[str] = []
        buf: list[str] = []
        in_single = False
        in_double = False
        escaped = False
        for ch in command:
            if escaped:
                buf.append(ch)
                escaped = False
                continue
            if ch == "\\" and not in_single:
                buf.append(ch)
                escaped = True
                continue
            if ch == "'" and not in_double:
                in_single = not in_single
                buf.append(ch)
                continue
            if ch == '"' and not in_single:
                in_double = not in_double
                buf.append(ch)
                continue
            if ch == ";" and not in_single and not in_double:
                part = "".join(buf).strip()
                if part:
                    clauses.append(part)
                buf = []
                continue
            buf.append(ch)
        tail = "".join(buf).strip()
        if tail:
            clauses.append(tail)

        if len(clauses) <= 1:
            return [command]

        has_reboot = any(_is_reboot_command(c) for c in clauses)
        if len(command) <= max_chunk_len and not has_reboot:
            return [command]

        batches: list[str] = []
        current = ""
        for clause in clauses:
            if _is_reboot_command(clause):
                if current:
                    batches.append(current)
                    current = ""
                batches.append(clause)
                continue
            candidate = f"{current}; {clause}" if current else clause
            if current and len(candidate) > max_chunk_len:
                batches.append(current)
                current = clause
            else:
                current = candidate
        if current:
            batches.append(current)
        return batches or [command]

    def _run_sync_nsh_chunk(
        nsh_obj,
        chunk_cmd: str,
        sync_wait: float,
        port_label: str | None,
        max_lines: int,
        sess_obj=None,
    ) -> dict:
        if _is_reboot_command(chunk_cmd):
            reboot_wait = min(sync_wait, 1.0)
            if isinstance(nsh_obj, TelnetNshClient):
                raw_out, completed, prev_unread = nsh_obj.command_preserving_partial(
                    chunk_cmd, timeout=reboot_wait, allow_reconnect_resend=False
                )
            else:
                raw_out, completed, prev_unread = nsh_obj.command_preserving_partial(chunk_cmd, timeout=reboot_wait)
            stripped, saw_echo = _strip_echoed_cmd_info(raw_out, chunk_cmd)
            cleaned_out = clean_output(stripped, max_lines=max_lines)
            if completed:
                if sess_obj is not None:
                    sess_obj.nsh_bg_command = None
                resp: dict = {
                    "port": port_label,
                    "command": chunk_cmd,
                    "output": cleaned_out,
                    "completed": True,
                    "reboot_triggered": False,
                    "still_running": False,
                }
                if prev_unread.strip():
                    resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
                return resp

            if (
                saw_echo
                or cleaned_out
                or not getattr(nsh_obj, "connected", True)
                or getattr(nsh_obj, "prompt_seen", False)
            ):
                if sess_obj is not None:
                    sess_obj.notify_target_rebooted()
                resp = {
                    "port": port_label,
                    "command": chunk_cmd,
                    "output": cleaned_out,
                    "completed": True,
                    "reboot_triggered": True,
                    "timed_out": False,
                    "still_running": False,
                    "note": "Reboot command dispatched; target MCU reset and NSH handle released for clean reconnection.",
                }
                if prev_unread.strip():
                    resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
                return resp
            # Otherwise 0 bytes & still connected -> fall through to `no_nsh_response` diagnostic!
        else:
            raw_out, completed, prev_unread = nsh_obj.command_preserving_partial(chunk_cmd, timeout=sync_wait)
            stripped, saw_echo = _strip_echoed_cmd_info(raw_out, chunk_cmd)
            cleaned_out = clean_output(stripped, max_lines=max_lines)

        if completed:
            if sess_obj is not None:
                sess_obj.nsh_bg_command = None
            resp = {
                "port": port_label,
                "command": chunk_cmd,
                "output": cleaned_out,
                "completed": True,
                "timed_out": False,
                "still_running": False,
            }
            if len(chunk_cmd) >= 120 and "command not found" in cleaned_out.lower():
                resp["line_length_warning"] = (
                    f"Single command length ({len(chunk_cmd)} chars) may exceed NuttX CONFIG_NSH_LINELEN "
                    "(commonly 128 or 256 bytes)."
                )
            if prev_unread.strip():
                resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
            return resp

        is_binary = (not saw_echo) and _looks_like_non_nsh_traffic(raw_out)
        no_resp = (not saw_echo) and (not stripped.strip())
        if no_resp or is_binary:
            if sess_obj is not None:
                sess_obj.nsh_bg_command = None
            resp = {
                "port": port_label,
                "command": chunk_cmd,
                "output": "" if is_binary else cleaned_out,
                "completed": False,
                "timed_out": True,
                "still_running": False,
                "no_nsh_response": True,
                "note": (
                    f"Received non-NSH binary/MAVLink traffic without command echo on {port_label} — "
                    "this port appears to run MAVLink or another protocol rather than NSH."
                    if is_binary
                    else f"No command echo or response received on {port_label} within {sync_wait:.1f}s — "
                    "verify that NSH (`nshterm`) is active on this port and check port/baudrate."
                ),
            }
            if prev_unread.strip() and not is_binary:
                resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
            return resp

        if sess_obj is not None:
            sess_obj.nsh_bg_command = chunk_cmd
            resp = {
                "port": port_label,
                "command": chunk_cmd,
                "output": cleaned_out,
                "completed": False,
                "timed_out": True,
                "still_running": True,
                "note": (
                    f"Command is still running after {sync_wait:.1f}s (single-call cap={_MAX_NSH_SYNC_WAIT_S:.0f}s). "
                    "Partial output preserved above; call `nsh_command(command=None, timeout=30)` "
                    "repeatedly to collect remaining output until `completed=True`."
                ),
            }
        else:
            resp = {
                "port": port_label,
                "command": chunk_cmd,
                "output": cleaned_out,
                "completed": False,
                "timed_out": True,
                "still_running": False,
                "connection_closed_on_timeout": True,
                "note": (
                    f"Command did not finish within {sync_wait:.1f}s and the standalone NSH connection was closed. "
                    "Use `session_connect(..., nsh_port=...)` to maintain a persistent NSH shell for long-running commands."
                ),
            }
        if prev_unread.strip():
            resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
        return resp

    def _run_batched_sync_nsh(
        nsh_obj,
        command: str,
        sync_wait: float,
        port_label: str | None,
        max_lines: int,
        sess_obj=None,
    ) -> dict:
        if sess_obj is not None:
            sess_obj.nsh_pending_chunks = []
        chunks = _split_nsh_compound_command(command)
        if len(chunks) == 1:
            if hasattr(nsh_obj, "_last_cmd_delivered"):
                nsh_obj._last_cmd_delivered = False
            res = _run_sync_nsh_chunk(nsh_obj, chunks[0], sync_wait, port_label, max_lines, sess_obj=sess_obj)
            res["_any_chunk_delivered"] = bool(getattr(nsh_obj, "_last_cmd_delivered", False))
            return res

        outputs: list[str] = []
        first_prev_unread = ""
        last_resp: dict = {}
        any_delivered = False
        remaining_chunks: list[str] = []
        deadline = time.monotonic() + sync_wait
        for idx, ch_cmd in enumerate(chunks):
            if hasattr(nsh_obj, "_last_cmd_delivered"):
                nsh_obj._last_cmd_delivered = False
            rem = max(0.4, deadline - time.monotonic())
            res = _run_sync_nsh_chunk(nsh_obj, ch_cmd, rem, port_label, max_lines, sess_obj=sess_obj)
            if idx > 0 or getattr(nsh_obj, "_last_cmd_delivered", False):
                any_delivered = True
            if idx == 0 and res.get("previous_unread_output"):
                first_prev_unread = res["previous_unread_output"]
            if res.get("output"):
                outputs.append(res["output"])
            last_resp = res
            if not res.get("completed") or res.get("reboot_triggered"):
                remaining_chunks = list(chunks[idx + 1:])
                break

        merged = dict(last_resp)
        merged["command"] = command
        merged["split_chunks"] = len(chunks)
        merged["output"] = clean_output("\n".join(outputs), max_lines=max_lines)
        merged["_any_chunk_delivered"] = any_delivered
        if remaining_chunks:
            if sess_obj is not None and merged.get("still_running"):
                sess_obj.nsh_pending_chunks = remaining_chunks
                merged["pending_subcommands"] = remaining_chunks
                merged["note"] = (
                    f"{merged.get('note', '')} ({len(remaining_chunks)} remaining subcommand(s) queued "
                    "and will automatically execute when `nsh_command(command=None)` observes completion)."
                ).strip()
            else:
                merged["unexecuted_subcommands"] = remaining_chunks
        if first_prev_unread:
            merged["previous_unread_output"] = first_prev_unread
        return merged

    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def nsh_command(
        command: str | None = None,
        port: str | None = None,
        baudrate: int = 57600,
        timeout: float = 4.0,
        run_in_background: bool = False,
        max_lines: int = 400,
        wait_for_pattern: str | None = None,
        wait_for_breakpoint_timeout: float = 0.0,
        session_id: str | None = None,
    ) -> dict:
        """
        Execute a PX4 NuttX Shell (`nsh>`) command over UART / USB VCP OR Ethernet Telnet
        (`port="192.168.1.100"` or `"telnet://192.168.1.100:23"`), launch a long-running command
        in the background, or poll incremental output without losing buffered lines.
        - **Long-running commands**: Set `run_in_background=True` to start immediately and poll
          output via `nsh_command(command=None, timeout=30)`. Even when `run_in_background=False`,
          waits exceeding `timeout` (capped at 90s per call to stay well below MCP's 3-minute limit)
          preserve and return ALL partial output collected so far (`still_running=True`), allowing
          subsequent `nsh_command(command=None, timeout=30)` calls to retrieve the rest until `'nsh> '`!
        - **Co-debugging mode**: Set `wait_for_breakpoint_timeout > 0` when the MCU is running with
          GDB breakpoints armed — sends `command` over NSH and waits for GDB to catch the breakpoint!
        """
        if wait_for_pattern:
            re.compile(wait_for_pattern)
        max_lines = max(20, min(int(max_lines), 2000))

        sess = None
        try:
            sess = mgr.get(session_id)
        except RuntimeError:
            if not port:
                raise

        if sess is not None:
            # 1. Briefly acquire `sess._lock` so any concurrent 100ms `paused_scope(auto_interrupt=True)`
            #    finishes resuming the MCU before we check `sess.is_running`, without holding `sess._lock`
            #    across USB CDC re-enumeration or multi-second NSH command execution!
            with sess._lock:
                if command is not None and not sess.is_offline and not sess.is_running:
                    raise RuntimeError(
                        "Target MCU is currently halted in GDB, so it cannot process NSH serial commands. "
                        "Call `target_continue` first, or pass `command=None` to read already-buffered serial output."
                    )

            with sess._nsh_lock:
                sess.ensure_nsh_ready(port=port, baudrate=baudrate, wait_budget=max(2.0, float(timeout)))
                if sess.nsh is None:
                    raise RuntimeError(
                        "No NSH serial/Telnet port connected in this session. Pass `port='/dev/ttyACM0'` "
                        "or `port='192.168.1.100'` (use `probe_discover` to find available serial ports)."
                    )
                nsh = sess.nsh

            if command is not None and wait_for_breakpoint_timeout > 0 and not sess.is_offline:
                with sess._lock, sess._nsh_lock:
                    if not sess.is_running:
                        raise RuntimeError(
                            "Target MCU halted before NSH command could be dispatched; "
                            "inspect `session_status` / `target` or call `target_continue` first."
                        )
                    if sess.nsh is None:
                        raise RuntimeError("NSH connection closed before command dispatch.")
                    nsh = sess.nsh
                    sess.nsh_pending_chunks = []
                    sess.gdb._stop_event.clear()
                    nsh.clear()
                    nsh.command_nowait(command)
                    ev = sess.gdb.wait_for_stop(timeout=min(wait_for_breakpoint_timeout, _MAX_NSH_SYNC_WAIT_S))
                    serial_out = nsh.read_lines(timeout=0.3) or ""
                    return {
                        "port": sess.nsh_port,
                        "command": command,
                        "nsh_output": clean_output(_strip_echoed_cmd(serial_out, command), max_lines=max_lines),
                        "breakpoint_hit": ev is not None,
                        "target": sess.current_stop_summary(),
                    }

            # 2. Execute / poll NSH under `sess._nsh_lock`
            with sess._nsh_lock:
                poll_budget = min(max(0.0, float(timeout)), _MAX_NSH_SYNC_WAIT_S)
                port_label = sess.nsh_port

                # A) Poll / collect output of a background or previously timed-out command (`command=None`)
                if command is None:
                    bg_cmd = sess.nsh_bg_command
                    if hasattr(nsh, "poll_until_prompt"):
                        deadline = time.monotonic() + poll_budget
                        wait_s = poll_budget if (bg_cmd or sess.nsh_pending_chunks) else min(poll_budget, 2.0)
                        out, completed = nsh.poll_until_prompt(timeout=wait_s)
                        collected_parts: list[str] = []
                        first_clean = _strip_echoed_cmd(out, bg_cmd)
                        if first_clean.strip():
                            collected_parts.append(first_clean)

                        reboot_triggered = False
                        if completed:
                            sess.nsh_bg_command = None
                            # Execute any queued subcommands from a previously split compound `;` command!
                            while sess.nsh_pending_chunks:
                                next_chunk = sess.nsh_pending_chunks.pop(0)
                                rem = max(0.3, deadline - time.monotonic())
                                sub_res = _run_sync_nsh_chunk(
                                    nsh, next_chunk, rem, port_label, max_lines, sess_obj=sess
                                )
                                if sub_res.get("output"):
                                    collected_parts.append(sub_res["output"])
                                if sub_res.get("reboot_triggered"):
                                    reboot_triggered = True
                                    sess.nsh_pending_chunks = []
                                    completed = True
                                    break
                                if not sub_res.get("completed"):
                                    completed = False
                                    bg_cmd = next_chunk
                                    break

                        resp: dict = {
                            "port": port_label,
                            "output": clean_output("\n".join(collected_parts), max_lines=max_lines),
                            "completed": completed,
                            "still_running": bool((sess.nsh_bg_command or sess.nsh_pending_chunks) and not completed),
                        }
                        if reboot_triggered:
                            resp["reboot_triggered"] = True
                        if bg_cmd:
                            resp["background_command"] = bg_cmd
                        if sess.nsh_pending_chunks:
                            resp["pending_subcommands"] = list(sess.nsh_pending_chunks)
                        return resp

                    lines = nsh.read_lines(timeout=min(poll_budget, 2.0)) or ""
                    return {"port": port_label, "output": clean_output(lines, max_lines=max_lines)}

                # B) Post-reset Bootloader (~5s) + Ethernet PHY / USB CDC `nshterm` (~3s) grace budget
                effective_timeout = float(timeout)
                if sess.last_reset_time > 0 and (
                    (sess._telnet_nsh is not None and not sess._telnet_nsh.connected)
                    or bool((sess.nsh_port_identity or {}).get("is_target_usb_cdc"))
                ):
                    since_rst = time.monotonic() - sess.last_reset_time
                    if since_rst < 14.0:
                        effective_timeout = max(effective_timeout, (14.0 - since_rst) + 2.0)
                sync_wait = min(max(0.1, effective_timeout), _MAX_NSH_SYNC_WAIT_S)

                # C) Launch in background (`run_in_background=True`)
                if run_in_background and hasattr(nsh, "send_without_clear") and hasattr(nsh, "poll_until_prompt"):
                    sess.nsh_pending_chunks = []
                    chunks = _split_nsh_compound_command(command)
                    prefix_outs: list[str] = []
                    if len(chunks) > 1:
                        for pre_cmd in chunks[:-1]:
                            pre_res = _run_sync_nsh_chunk(nsh, pre_cmd, sync_wait, port_label, max_lines, sess_obj=sess)
                            if pre_res.get("output"):
                                prefix_outs.append(pre_res["output"])
                            if not pre_res.get("completed") or pre_res.get("reboot_triggered"):
                                pre_res["command"] = command
                                pre_res["output"] = clean_output("\n".join(prefix_outs), max_lines=max_lines)
                                return pre_res
                    final_cmd = chunks[-1]
                    if _is_reboot_command(final_cmd):
                        rb_res = _run_sync_nsh_chunk(nsh, final_cmd, sync_wait, port_label, max_lines, sess_obj=sess)
                        if prefix_outs and rb_res.get("output"):
                            prefix_outs.append(rb_res["output"])
                        if prefix_outs:
                            rb_res["output"] = clean_output("\n".join(prefix_outs), max_lines=max_lines)
                        rb_res["command"] = command
                        return rb_res

                    prev_unread = nsh.send_without_clear(final_cmd, reconnect_timeout=max(2.0, sync_wait))
                    init_out, completed = nsh.poll_until_prompt(timeout=min(0.35, sync_wait))
                    stripped_init, _ = _strip_echoed_cmd_info(init_out, final_cmd)
                    if stripped_init:
                        prefix_outs.append(stripped_init)
                    cleaned_init = clean_output("\n".join(prefix_outs), max_lines=max_lines)
                    if completed:
                        sess.nsh_bg_command = None
                        resp = {
                            "port": port_label,
                            "command": command,
                            "output": cleaned_init,
                            "completed": True,
                            "still_running": False,
                        }
                    else:
                        sess.nsh_bg_command = final_cmd
                        resp = {
                            "port": port_label,
                            "command": command,
                            "started_in_background": True,
                            "completed": False,
                            "still_running": True,
                            "output": cleaned_init,
                            "note": (
                                "Command is running on target. Call `nsh_command(command=None, timeout=30)` "
                                "to read incremental output and wait for `'nsh> '` completion."
                            ),
                        }
                    if prev_unread.strip():
                        resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
                    return resp

                # D) Pattern wait mode (preserving partial output on timeout)
                if wait_for_pattern:
                    sess.nsh_pending_chunks = []
                    prev_unread = nsh.send_without_clear(command, reconnect_timeout=max(2.0, sync_wait)) if hasattr(nsh, "send_without_clear") else ""
                    if not hasattr(nsh, "send_without_clear"):
                        nsh.clear()
                        nsh.command_nowait(command)
                    matched_out = nsh.wait_for(wait_for_pattern, timeout=sync_wait)
                    if matched_out is not None:
                        sess.nsh_bg_command = None
                        resp = {
                            "port": port_label,
                            "command": command,
                            "output": clean_output(_strip_echoed_cmd(matched_out, command), max_lines=max_lines),
                            "matched": True,
                        }
                    else:
                        partial = getattr(nsh, "last_partial_output", "") or (nsh.read_lines(timeout=0.1) or "")
                        stripped_part, saw_echo = _strip_echoed_cmd_info(partial, command)
                        has_nsh = saw_echo or bool(stripped_part.strip())
                        sess.nsh_bg_command = command if has_nsh else None
                        resp = {
                            "port": port_label,
                            "command": command,
                            "output": clean_output(stripped_part, max_lines=max_lines),
                            "matched": False,
                            "timed_out": True,
                            "still_running": has_nsh,
                            "note": (
                                f"Pattern {wait_for_pattern!r} did not appear within {sync_wait:.1f}s. "
                                "Partial output preserved above; call `nsh_command(command=None, timeout=30)` for remaining output."
                                if has_nsh
                                else f"No response or command echo received on {port_label} within {sync_wait:.1f}s — verify that NSH is listening on this port."
                            ),
                        }
                        if not has_nsh:
                            resp["no_nsh_response"] = True
                    if prev_unread.strip():
                        resp["previous_unread_output"] = clean_output(prev_unread, max_lines=100)
                    return resp

                # E) Standard synchronous command (with compound `;` splitting, `reboot` fast-exit,
                #    silent non-NSH port detection, post-reset Bootloader->App USB CDC transition recovery,
                #    and zero-loss partial output preservation)
                if hasattr(nsh, "command_preserving_partial"):
                    in_post_reset_usb = lambda: (
                        sess._telnet_nsh is None
                        and sess.last_reset_time > 0
                        and (time.monotonic() - sess.last_reset_time) < 15.0
                    )
                    if hasattr(nsh, "_last_cmd_delivered"):
                        nsh._last_cmd_delivered = False
                    res = None
                    try:
                        res = _run_batched_sync_nsh(
                            nsh,
                            command=command,
                            sync_wait=sync_wait,
                            port_label=port_label,
                            max_lines=max_lines,
                            sess_obj=sess,
                        )
                    except Exception:
                        if not in_post_reset_usb() or getattr(nsh, "_last_cmd_delivered", False):
                            if getattr(nsh, "_last_cmd_delivered", False):
                                sess.release_target_usb_nsh_before_reset()
                            raise

                    any_sent = bool(
                        getattr(nsh, "_last_cmd_delivered", False)
                        or (res is not None and res.get("_any_chunk_delivered"))
                    )
                    if (
                        in_post_reset_usb()
                        and (
                            res is None
                            or (
                                not res.get("completed")
                                and not res.get("reboot_triggered")
                                and not getattr(nsh, "connected", True)
                            )
                        )
                    ):
                        sess.release_target_usb_nsh_before_reset()
                        if any_sent:
                            if res is not None:
                                res.pop("_any_chunk_delivered", None)
                                res["still_running"] = False
                                res["connection_lost_after_send"] = True
                                res["note"] = (
                                    "USB connection disconnected after command was already transmitted; "
                                    "automatic retry skipped to avoid duplicate execution side effects."
                                )
                                return res
                            return {
                                "port": port_label,
                                "command": command,
                                "output": "",
                                "completed": False,
                                "timed_out": False,
                                "still_running": False,
                                "connection_lost_after_send": True,
                                "note": (
                                    "USB connection disconnected after command was already transmitted; "
                                    "automatic retry skipped to avoid duplicate execution side effects."
                                ),
                            }
                        time.sleep(0.6)
                        sess.ensure_nsh_ready(port=port, baudrate=baudrate, wait_budget=sync_wait)
                        nsh = sess.nsh
                        port_label = sess.nsh_port
                        retry_res = _run_batched_sync_nsh(
                            nsh,
                            command=command,
                            sync_wait=sync_wait,
                            port_label=port_label,
                            max_lines=max_lines,
                            sess_obj=sess,
                        )
                        retry_res.pop("_any_chunk_delivered", None)
                        return retry_res
                    if res is not None:
                        res.pop("_any_chunk_delivered", None)
                    return res

                # Fallback for custom/mock NSH objects in unit tests
                out = nsh.command(command, timeout=sync_wait)
                if out is None:
                    out = nsh.read_lines(timeout=0.5) or "(timed out waiting for 'nsh> ' prompt)"
                return {
                    "port": port_label,
                    "command": command,
                    "output": clean_output(out, max_lines=max_lines),
                }

        # Standalone NSH call without an active GDB session (supports both Telnet and Serial!)
        if run_in_background:
            raise ValueError(
                "`run_in_background=True` requires an active session (`session_connect`) so the NSH "
                "connection remains open for subsequent `nsh_command(command=None)` polling."
            )
        if command is None:
            raise ValueError(
                "Incremental output polling (`command=None`) requires an active session (`session_connect`) "
                "because standalone `nsh_command` closes its connection after each call."
            )

        sync_wait = min(max(0.2, float(timeout)), _MAX_NSH_SYNC_WAIT_S)
        telnet_ep = parse_telnet_endpoint(port or "")
        if telnet_ep is not None:
            host, tcp_port = telnet_ep
            port_label = _format_telnet_url(host, tcp_port)
            tn = TelnetNshClient(host, port=tcp_port)
            is_rb = False
            try:
                if wait_for_pattern:
                    tn.send_without_clear(command)
                    matched = tn.wait_for(wait_for_pattern, timeout=sync_wait)
                    raw_out = matched if matched is not None else tn.last_partial_output
                    return {
                        "port": port_label,
                        "command": command,
                        "output": clean_output(_strip_echoed_cmd(raw_out, command), max_lines=max_lines),
                        "matched": matched is not None,
                        "timed_out": matched is None,
                    }
                res = _run_batched_sync_nsh(tn, command, sync_wait, port_label, max_lines, sess_obj=None)
                res.pop("_any_chunk_delivered", None)
                is_rb = bool(res.get("reboot_triggered"))
                return res
            finally:
                tn.close(graceful_exit=not is_rb)

        sent_before_err = False

        def _standalone_serial_once():
            nonlocal sent_before_err
            with emdbg_serial.nsh(port, baudrate=baudrate, sync_on_open=True) as standalone_nsh:
                try:
                    if wait_for_pattern:
                        standalone_nsh.send_without_clear(command)
                        sent_before_err = bool(getattr(standalone_nsh, "_last_cmd_delivered", True))
                        matched = standalone_nsh.wait_for(wait_for_pattern, timeout=sync_wait)
                        raw_out = matched if matched is not None else standalone_nsh.last_partial_output
                        return {
                            "port": port,
                            "command": command,
                            "output": clean_output(_strip_echoed_cmd(raw_out, command), max_lines=max_lines),
                            "matched": matched is not None,
                            "timed_out": matched is None,
                        }
                    res = _run_batched_sync_nsh(standalone_nsh, command, sync_wait, port, max_lines, sess_obj=None)
                    sent_before_err = bool(
                        res.pop("_any_chunk_delivered", False)
                        or getattr(standalone_nsh, "_last_cmd_delivered", False)
                    )
                    return res
                except Exception:
                    if getattr(standalone_nsh, "_last_cmd_delivered", False):
                        sent_before_err = True
                    raise

        try:
            return _standalone_serial_once()
        except Exception as exc:
            # Only retry across PX4 Bootloader->App USB CDC transition if ZERO bytes of `command`
            # were delivered before the error (`not sent_before_err`)!
            if (
                not sent_before_err
                and port
                and str(port).startswith("/dev/")
                and any(tok in str(exc) for tok in ("Input/output error", "write failed", "readiness", "No such file"))
            ):
                wait_end = time.monotonic() + max(2.5, min(sync_wait, 6.0))
                time.sleep(0.8)
                while time.monotonic() < wait_end and not Path(str(port)).exists():
                    time.sleep(0.25)
                time.sleep(0.3)
                return _standalone_serial_once()
            raise

    # -------------------------------------------------------------------------
    # 7. Real-Time Non-Blocking RTT / SWO Trace Streams
    # -------------------------------------------------------------------------
    @mcp.tool(annotations=_CONTROL)
    @_tool_guard
    def trace_stream(
        action: Literal["start", "read", "write", "clear", "stop"] = "read",
        kind: Literal["rtt", "swo"] = "rtt",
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
        """
        Start, incrementally read, write, clear, or stop non-blocking real-time
        **SEGGER RTT** (`kind="rtt"`, works over standard 2-wire SWD on ST-Link V3, DAPLink,
        and J-Link; auto-detects `_SEGGER_RTT` ELF symbol!) or **ARM SWO/ITM** (`kind="swo"`).
        """
        return mgr.manage_trace(
            action=action,
            kind=kind,
            channel=channel,
            since_cursor=since_cursor,
            max_lines=max_lines,
            pattern=pattern,
            rtt_address=rtt_address,
            rtt_size=rtt_size,
            swo_baudrate=swo_baudrate,
            fcpu_hz=fcpu_hz,
            force_swo_pin=force_swo_pin,
            write_text=write_text,
            log_file=log_file,
            session_id=session_id,
        )

    # -------------------------------------------------------------------------
    # 8. Built-in PX4 Diagnostic Prompts for Agents
    # -------------------------------------------------------------------------
    @mcp.prompt()
    def diagnose_px4_crash(elf_path: str, coredump_or_live: str = "live") -> str:
        """Step-by-step workflow to diagnose a PX4 HardFault, assertion, or crash."""
        return (
            f"Diagnose the PX4 crash using firmware ELF `{elf_path}` (mode: `{coredump_or_live}`).\n"
            "1. If `live`, call `probe_discover()` then `session_connect(elf=..., board='generic', halt_on_connect=True)`. "
            "If `coredump_or_live` is a file path, pass `coredump=...` to `session_connect`.\n"
            "2. Call `px4_fault_analyze()` to decode SCB CFSR/HFSR/BFAR/MMFAR fault bits, registers, and stack trace.\n"
            "3. Call `px4_dmesg()` to inspect the last kernel/PX4 console messages before the crash.\n"
            "4. Call `px4_tasks()` to check if any NuttX task suffered stack overflow (`Stack Usage` near `Stack Avail`).\n"
            "5. Use `inspect_context()` and `inspect_eval()` on the crashing frame variables to identify the exact root cause."
        )

    @mcp.prompt()
    def diagnose_px4_hang(elf_path: str) -> str:
        """Step-by-step workflow to diagnose a hung PX4 module, deadlock, or missing uORB topic."""
        return (
            f"Diagnose a hung PX4 system or stalled module with ELF `{elf_path}`:\n"
            "1. Connect non-intrusively via `session_connect(elf=..., board='generic', halt_on_connect=False)`.\n"
            "2. Call `px4_tasks(with_files=True)` to inspect CPU load, runnable vs blocked tasks, and `Waiting For` semaphore chains.\n"
            "3. For any suspect stalled task or work queue (e.g. `wq:rate_ctrl`, `ekf2`, `commander`), call `px4_task_backtrace(task=...)`.\n"
            "4. Call `px4_perf(sort_by='most')` and `px4_dmesg()` to spot driver timeouts or bus lockups."
        )

    @mcp.prompt()
    def debug_px4_module(elf_path: str, symbol_or_function: str, nsh_trigger_cmd: str = "") -> str:
        """Co-debug an upper-layer PX4 module in generic board-agnostic mode using GDB breakpoints + NSH."""
        trigger_step = (
            f"4. Trigger the code path via `nsh_command(command={nsh_trigger_cmd!r}, wait_for_breakpoint_timeout=5.0)`.\n"
            if nsh_trigger_cmd
            else "4. Resume via `target_continue(wait_timeout=5.0)` and wait for the breakpoint to hit.\n"
        )
        return (
            f"Debug PX4 function/symbol `{symbol_or_function}` in `{elf_path}`:\n"
            "1. Call `probe_discover()` to locate the debug probe and any companion NSH serial port.\n"
            "2. Connect in board-agnostic mode via `session_connect(elf=..., board='generic', halt_on_connect=False, nsh_port=...)`.\n"
            f"3. Set a breakpoint with `breakpoint_manage(action='add', location={symbol_or_function!r})`.\n"
            + trigger_step
            + "5. Once stopped, inspect variables with `inspect_context()` and `inspect_eval()`, then resume with `target_continue()`."
        )

    return mcp
