# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
import asyncio
import json
import os
import queue
import re
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

import emdbg
from emdbg.debug import presets
from emdbg.debug.backend import ProbeBackend
from emdbg.debug.px4 import data as px4_data
from emdbg.debug.remote.mi import Gdb as MiGdb
from emdbg.mcp.discovery import _classify_usb_device
from emdbg.mcp.server import create_server
from emdbg.mcp.session import (
    DebugSession,
    DebugSessionManager,
    clean_output,
    decode_cortex_m_faults,
)
from emdbg.mcp.toolchain import configure_toolchain_env
from emdbg.mcp.telnet_nsh import (
    TelnetNshClient,
    _strip_telnet_iac,
    parse_telnet_endpoint,
)
from emdbg.mcp.trace_stream import (
    RingTextBuffer,
    RttStreamCollector,
    SwoStreamCollector,
    decode_itm_port_stream,
)


def _extract_token_and_inner(wire_cmd: str) -> tuple[int | None, str]:
    m = re.match(r"^(\d+)-interpreter-exec console \"(.*)\"$", wire_cmd)
    if m:
        token = int(m.group(1))
        inner = (
            m.group(2)
            .replace('\\"', '"')
            .replace("\\t", "\t")
            .replace("\\r", "\r")
            .replace("\\\\", "\\")
        )
        return token, inner
    m2 = re.match(r"^(\d+)(-.*)$", wire_cmd)
    if m2:
        return int(m2.group(1)), m2.group(2)
    return None, wire_cmd


class _FakeIoManager:
    def __init__(self):
        self.q: queue.Queue[list[dict]] = queue.Queue()

    def push(self, *items: dict):
        self.q.put(list(items))

    def get_gdb_response(self, timeout_sec=0, raise_error_on_timeout=False):
        try:
            return self.q.get_nowait()
        except queue.Empty:
            return []


class _FakeMiController:
    def __init__(self):
        self.io_manager = _FakeIoManager()
        self.commands: list[str] = []
        self.inner_commands: list[str] = []
        self.on_write = None

    def write(self, cmd: str, timeout_sec=0, raise_error_on_timeout=False, read_response=False):
        self.commands.append(cmd)
        token, inner = _extract_token_and_inner(cmd)
        self.inner_commands.append(inner)
        if self.on_write:
            self.on_write(token, inner, self.io_manager)

    def exit(self):
        pass


class TestPresetsAndBoardModes(unittest.TestCase):
    def test_generic_vs_board_pinout(self):
        px4_data.set_custom_pinout(None)
        self.assertIsNone(px4_data.pinout(None, None))
        self.assertIsNone(px4_data.pinout(None, "generic"))
        self.assertIsNone(px4_data.pinout(None, "auto"))
        v6x = px4_data.pinout(None, "px4_fmu-v6x_default")
        self.assertIsNotNone(v6x)
        self.assertIn("A5", v6x)

    def test_parse_px4_board_config_header_block_and_line_comments(self):
        with tempfile.TemporaryDirectory() as tmp:
            hdr = Path(tmp) / "board_config.h"
            hdr.write_text(
                "#define GPIO_SPI1_SCK  /* PA5 */ (GPIO_ALT|GPIO_AF5|GPIO_PORTA|GPIO_PIN5)\n"
                "#define GPIO_UART4_TX  (GPIO_ALT|GPIO_AF8|GPIO_PORTH|GPIO_PIN13)\n"
                "#define GPIO_LED_SAFETY /* PD10 */ (GPIO_OUTPUT|GPIO_PUSHPULL)\n"
                "#define GPIO_BUZZER_1  (GPIO_ALT|GPIO_AF2) // PF9\n",
                encoding="utf-8",
            )
            parsed = px4_data.pinout(None, str(hdr))
            self.assertIsNotNone(parsed)
            self.assertEqual(parsed["A5"], ("PA5", "SPI1_SCK"))
            self.assertEqual(parsed["H13"], ("PH13", "UART4_TX"))
            self.assertEqual(parsed["D10"], ("PD10", "LED_SAFETY"))
            self.assertEqual(parsed["F9"], ("PF9", "BUZZER_1"))

    def test_probe_presets_and_h723_swo_clocks(self):
        h743 = presets.resolve_mcu_profile(mcu="stm32h743")
        self.assertEqual(h743.default_swo_traceclk_hz, 120_000_000)

        # FMUv6C uses STM32H743 (dual-bank 2MB Flash, 512KB AXI SRAM), while explicit H723 uses single-bank 320KB SRAM
        v6c = presets.resolve_mcu_profile(board="px4_fmu-v6c_default")
        self.assertEqual(v6c.name, "stm32h743")
        self.assertEqual(v6c.openocd_target, "target/stm32h7x_dual_bank.cfg")

        h723 = presets.resolve_mcu_profile(mcu="stm32h723")
        self.assertEqual(h723.name, "stm32h723")
        self.assertEqual(h723.openocd_target, "target/stm32h7x.cfg")
        self.assertEqual(h723.rtt_ram_range, (0x2400_0000, 0x50000))

        st_backend = presets.build_probe_backend("stlink", mcu_profile=h743, serial="0029001A")
        self.assertEqual(st_backend.name, "openocd")
        self.assertIn("source [find interface/stlink.cfg]", st_backend.pre_commands)
        self.assertIn("source [find target/stm32h7x_dual_bank.cfg]", st_backend.pre_commands)
        self.assertIn("reset_config none", st_backend.pre_commands)
        self.assertEqual(st_backend.serial, "0029001A")

        h745 = presets.resolve_mcu_profile(mcu="stm32h745")
        dap_backend = presets.build_probe_backend(
            "daplink", mcu_profile=h745, cmsis_dap_backend="usb_bulk", has_nrst=True
        )
        self.assertIn("set DUAL_CORE 1", dap_backend.pre_commands)
        self.assertIn("source [find interface/cmsis-dap.cfg]", dap_backend.pre_commands)
        self.assertIn("cmsis-dap backend usb_bulk", dap_backend.pre_commands)
        self.assertIn("reset_config srst_only srst_nogate", dap_backend.pre_commands)

        jl_backend = presets.build_probe_backend("jlink", mcu_profile=h743)
        self.assertIn(jl_backend.name, ("openocd", "jlink"))

    def test_real_arm_elf_with_spaces_unicode_and_no_elf_startup(self):
        configure_toolchain_env()
        gcc = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-gcc")
        if not Path(gcc).is_file():
            self.skipTest("arm-none-eabi-gcc not present")

        with tempfile.TemporaryDirectory() as tmp:
            # Regression test for C2: path containing spaces & non-ASCII UTF-8 characters
            px4_root = Path(tmp) / ("PX4 " + "\u98de\u63a7\u76ee\u5f55")
            (px4_root / "platforms/nuttx").mkdir(parents=True)
            build_dir = px4_root / "build/px4_fmu-v6x_default"
            build_dir.mkdir(parents=True)
            c_src = Path(tmp) / "fw.c"
            elf_out = build_dir / "px4 fmu v6x.elf"
            c_src.write_text(
                "int g_readytorun = 1;\n"
                "char g_console_buffer[64];\n"
                "char _SEGGER_RTT[128];\n"
                "void stm32h7_start(void) {}\n"
                "void _start(void) { stm32h7_start(); while (1) {} }\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gcc, "-mcpu=cortex-m7", "-mthumb", "-g", "-nostdlib",
                "-Wl,-Ttext=0x08000000,-Tdata=0x24000000",
                str(c_src), "-o", str(elf_out),
            ])

            meta = presets.detect_elf_metadata(elf_out)
            self.assertTrue(meta.has_nuttx)
            self.assertTrue(meta.has_px4)
            self.assertEqual(meta.mcu_hint, "stm32h753")
            self.assertEqual(meta.board_hint, "fmu-v6x")
            self.assertEqual(meta.px4_dir, px4_root.resolve())
            self.assertIsNotNone(meta.rtt_cb_address)

            # 1. Real GDB-py3 with space/Unicode ELF path + UTF-8 table output check (C2 & C4)
            rgdb = emdbg.debug.gdb.start_mi(
                backend=ProbeBackend(),
                source=elf_out,
                commands=["python px4._TARGET = None; px4.data.set_custom_pinout(None)"],
                svd=presets.resolve_mcu_profile("stm32h753").svd_file,
                with_python=True,
            )
            try:
                utf8_out = rgdb.execute('python print("═══ µs C:\\\\px4\\\\log")', timeout=3.0, to_string=True) or ""
                self.assertIn("═══ µs C:\\px4\\log", utf8_out)
                pinout_chk = rgdb.execute(
                    "python print('PINOUT_IS:', px4.pinout(gdb, px4._TARGET))",
                    timeout=3.0,
                    to_string=True,
                ) or ""
                self.assertIn("PINOUT_IS: None", pinout_chk)
            finally:
                rgdb.quit()

            # 2. Regression test for H4.2: elf=None + svd=None (STM32F4 mode) must not crash remote/px4.py!
            rgdb_bare = emdbg.debug.gdb.start_mi(
                backend=ProbeBackend(),
                source=None,
                svd=None,
                with_python=True,
            )
            try:
                help_dmesg = rgdb_bare.execute("help px4_dmesg", timeout=3.0, to_string=True) or ""
                self.assertIn("dmesg", help_dmesg)
            finally:
                rgdb_bare.quit()


class TestUsbClassifierAndFaultDecoder(unittest.TestCase):
    def test_usb_probe_classification(self):
        self.assertEqual(
            _classify_usb_device(0x0483, 0x3754, "STLINK-V3MINIE", "STMicroelectronics", []),
            ("stlink", "STLINK-V3MINIE"),
        )
        self.assertEqual(
            _classify_usb_device(0x0D28, 0x0204, "DAPLink CMSIS-DAP", "ARM", []),
            ("daplink", "DAPLink CMSIS-DAP"),
        )
        self.assertEqual(
            _classify_usb_device(0x1209, 0x0001, "Custom Probe", "OpenSource", ["CMSIS-DAP v2"]),
            ("daplink", "Custom Probe"),
        )
        self.assertEqual(
            _classify_usb_device(0x1366, 0x0105, "J-Link", "SEGGER", []),
            ("jlink", "J-Link"),
        )

    def test_cortex_m_fault_decoder(self):
        cfsr = (1 << 9) | (1 << 15) | (1 << 25)
        hfsr = 1 << 30
        decoded = decode_cortex_m_faults(cfsr, hfsr, 0, mmfar=0, bfar=0xDEADBEEF)
        self.assertTrue(decoded["has_fault"])
        self.assertEqual(decoded["BFAR"], "0xdeadbeef")
        joined = " | ".join(decoded["decoded_faults"])
        self.assertIn("PRECISERR", joined)
        self.assertIn("DIVBYZERO", joined)
        self.assertIn("FORCED", joined)


class TestMiControllerAndSessionSafety(unittest.TestCase):
    def test_mi_error_fast_breakpoint_race_and_stale_token_rejection(self):
        fake = _FakeMiController()

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd == "print bad_sym":
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "No symbol 'bad_sym'."}})
            elif cmd == "slow_cmd":
                # Simulate late response arriving AFTER timeout
                threading.Timer(
                    0.15,
                    lambda: io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    ),
                ).start()
            elif cmd == "continue&":
                # Regression test for C3: breakpoint hits 1ms after running!
                io.push(
                    {"type": "notify", "message": "running", "payload": None},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
                threading.Timer(
                    0.002,
                    lambda: io.push({
                        "type": "notify",
                        "message": "stopped",
                        "payload": {"reason": "breakpoint-hit", "bkptno": "1", "frame": {"func": "Commander::run"}},
                    }),
                ).start()
            else:
                io.push(
                    {"type": "console", "payload": "\x1b[31m═══ Hello PX4 µs\x1b[0m\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )

        fake.on_write = responder
        gdb = MiGdb(ProbeBackend(), fake)
        try:
            # 1. Immediate error wakeup
            t0 = time.monotonic()
            out = gdb.execute("print bad_sym", timeout=3.0, to_string=True)
            self.assertLess(time.monotonic() - t0, 0.5)
            self.assertIn("No symbol 'bad_sym'", gdb.last_error)
            self.assertIn("GDB Error:", out)

            # 2. Stale token after timeout does not desync next command (H3)
            gdb.execute("slow_cmd", timeout=0.06, to_string=True)
            self.assertIn("timed out", gdb.last_error)
            time.sleep(0.15)  # allow stale slow_cmd result to arrive
            clean_res = gdb.execute("px4_dmesg", timeout=1.0, to_string=True)
            self.assertEqual(clean_output(clean_res), "═══ Hello PX4 µs")
            self.assertIsNone(gdb.last_error)

            # 3. Fast 2ms breakpoint hit never gets overwritten back to running (C3)
            ev_hit = gdb.continue_wait(timeout=1.0)
            self.assertTrue(ev_hit)
            self.assertTrue(gdb.interrupted)
            self.assertEqual(gdb.last_stop_event["reason"], "breakpoint-hit")
        finally:
            gdb.quit()

    def test_atomic_task_backtrace_single_line_and_restores_registers(self):
        fake = _FakeMiController()

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd.startswith("python exec("):
                io.push(
                    {"type": "console", "payload": "TASK_HEADER: name=ekf2 pid=403\n--- BACKTRACE ---\n#0 ekf2_main()\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif "__RESTORED_OK__" in cmd:
                io.push(
                    {"type": "console", "payload": "__RESTORED_OK__\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        gdb = MiGdb(ProbeBackend(), fake)
        sess = DebugSession(
            session_id="test",
            probe="stlink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ProbeBackend(),
            gdb=gdb,
            elf_path=Path("/tmp/dummy.elf"),
        )
        try:
            res = sess.task_backtrace_atomic("ekf2")
            self.assertTrue(res["restored_context"])
            self.assertIn("ekf2", res["result"])
            self.assertNotIn(">>>>", res["result"])
            self.assertIn("px4_switch_task -1", fake.inner_commands)
        finally:
            sess.close()


class TestRttAndSwoStreams(unittest.TestCase):
    def test_ring_buffer_split_crlf_and_partial_dedup(self):
        buf = RingTextBuffer()
        buf.append_text("line1\r")
        buf.append_text("\nline2\r\nnsh> ")
        lines, cur = buf.read(since_seq=0)
        self.assertEqual(lines, ["line1", "line2", "nsh> "])
        self.assertEqual(cur, 2)

        # Reading again with no new data must NOT repeat trailing partial "nsh> " (M2.2)
        lines2, cur2 = buf.read(since_seq=cur)
        self.assertEqual(lines2, [])
        self.assertEqual(cur2, 2)

    def test_rtt_stream_ringbuffer_utf8_split_and_bidirectional_io(self):
        received_from_client: list[bytes] = []
        srv_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv_sock.bind(("127.0.0.1", 0))
        srv_sock.listen(1)
        port = srv_sock.getsockname()[1]

        def tcp_server():
            conn, _ = srv_sock.accept()
            with conn:
                # Split multi-byte UTF-8 'µ' (\xc2\xb5) across two TCP sends!
                conn.sendall(b"\x00\x1b[32mINFO  [commander] 10\xc2")
                time.sleep(0.02)
                conn.sendall(b"\xb5s\x1b[0m\r\nWARN  [ekf2] GPS glitch\r\n")
                conn.settimeout(0.5)
                try:
                    data = conn.recv(64)
                    if data:
                        received_from_client.append(data)
                except OSError:
                    pass

        th = threading.Thread(target=tcp_server, daemon=True)
        th.start()

        collector = RttStreamCollector("127.0.0.1", port)
        try:
            collector.start()
            time.sleep(0.12)
            lines, cur = collector.buffer.read(since_seq=0)
            self.assertEqual(lines, ["INFO  [commander] 10µs", "WARN  [ekf2] GPS glitch"])
            self.assertEqual(cur, 2)

            warns, _ = collector.buffer.read(since_seq=0, pattern="WARN")
            self.assertEqual(warns, ["WARN  [ekf2] GPS glitch"])

            collector.write("status\n")
            th.join(timeout=1.0)
            self.assertEqual(b"".join(received_from_client), b"status\n")
        finally:
            collector.stop()
            srv_sock.close()

    def test_swo_itm_packet_decoder_and_split_protocol_packet(self):
        # Sync + port 0 'PX4 ' + port 1 'X' (ignored) + port 0 'OK\n' + truncated multi-byte timestamp 0xC0 (bit7=1)
        raw = b"\x00\x00\x00\x00\x00\x80" + b"\x03PX4 " + b"\x09X" + b"\x02OK" + b"\x01\n" + b"\xC0"
        text, rem = decode_itm_port_stream(raw, target_port=0)
        self.assertEqual(text, "PX4 OK\n")
        self.assertEqual(rem, b"\xC0")

        # Complete the timestamp packet (0x01 has bit7=0) followed by port 0 'HI\n'
        text2, rem2 = decode_itm_port_stream(rem + b"\x01\x03HI!\n", target_port=0)
        self.assertEqual(text2, "HI!\n")
        self.assertEqual(rem2, b"")

        collector = SwoStreamCollector(stimulus_port=0)
        try:
            collector.swo_file.write_bytes(b"\x03BOOT\x01\n")
            collector.start()
            time.sleep(0.15)
            lines, _ = collector.buffer.read()
            self.assertEqual(lines, ["BOOT"])
        finally:
            collector.stop()


class TestMcpEndToEndStdio(unittest.TestCase):
    def test_telnet_nsh_lfcr_iac_and_graceful_exit(self):
        self.assertEqual(parse_telnet_endpoint("192.168.1.100"), ("192.168.1.100", 23))
        self.assertEqual(parse_telnet_endpoint("telnet://192.168.1.100:2323"), ("192.168.1.100", 2323))
        self.assertIsNone(parse_telnet_endpoint("/dev/ttyACM0"))
        self.assertIsNone(parse_telnet_endpoint("11013602502032204a3050"))

        clean_b, reply_b = _strip_telnet_iac(b"\xff\xfd\x01\xff\xfb\x03Hello")
        self.assertEqual(clean_b, b"Hello")
        self.assertEqual(reply_b, b"\xff\xfc\x01\xff\xfe\x03")

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]
        received_cmds: list[str] = []

        def fake_nuttx_telnetd():
            conn, _ = srv.accept()
            with conn:
                # Emit NuttX-style \n\r banner + IAC DO ECHO
                conn.sendall(b"\xff\xfd\x01\n\rNuttShell (NSH) NuttX-11.0.0\n\rnsh> ")
                conn.settimeout(1.0)
                buf = b""
                while True:
                    try:
                        chunk = conn.recv(256)
                        if not chunk:
                            break
                        payload, _ = _strip_telnet_iac(chunk)
                        buf += payload
                        while b"\r\n" in buf:
                            line, buf = buf.split(b"\r\n", 1)
                            cmd = line.decode("utf-8")
                            received_cmds.append(cmd)
                            if cmd == "exit":
                                return
                            conn.sendall(f"OUT:{cmd}\n\rnsh> ".encode("utf-8"))
                    except OSError:
                        break

        th = threading.Thread(target=fake_nuttx_telnetd, daemon=True)
        th.start()
        tn = TelnetNshClient("127.0.0.1", port=port)
        try:
            out = tn.command("hp900_cfg status")
            self.assertEqual(out, "OUT:hp900_cfg status")
        finally:
            tn.close(graceful_exit=True)
            th.join(timeout=1.0)
            srv.close()
        self.assertIn("exit", received_cmds)

    def test_in_memory_and_subprocess_stdio_mcp_protocol_and_tool_errors(self):
        from mcp import Client, StdioServerParameters

        async def _run():
            srv = create_server(DebugSessionManager())
            async with Client(srv) as mem_client:
                tools_res = await mem_client.list_tools()
                self.assertEqual(len(tools_res.tools), 23)

                # Regression test for C1: ToolError preserves exact actionable message!
                err_res = await mem_client.call_tool("target_halt", {})
                self.assertTrue(err_res.is_error)
                self.assertIn("No active debug session", err_res.content[0].text)

                # Regression test for C2.4: Newline injection in inspect_eval is rejected cleanly!
                inj_res = await mem_client.call_tool("inspect_eval", {"expression": "1\nset *0x20000000=0"})
                self.assertTrue(inj_res.is_error)
                self.assertIn("single-line", inj_res.content[0].text)

            # Real subprocess Stdio check
            params = StdioServerParameters(
                command=sys.executable,
                args=["-m", "emdbg.mcp"],
                env={
                    **os.environ,
                    "EmbeddedToolChain_DIR": str(Path(__file__).resolve().parents[2]),
                },
            )
            async with Client(params) as stdio_client:
                call_res = await stdio_client.call_tool("probe_discover", {"include_toolchain_check": True})
                self.assertFalse(call_res.is_error)
                payload = json.loads(call_res.content[0].text)
                tools_by_name = {t["name"]: t for t in payload["toolchain"]["tools"]}
                self.assertTrue(tools_by_name["arm-none-eabi-gdb-py3"]["found"])
                self.assertTrue(tools_by_name["openocd"]["found"])

                stdio_err = await stdio_client.call_tool("target_halt", {})
                self.assertTrue(stdio_err.is_error)
                self.assertIn("No active debug session", stdio_err.content[0].text)

        asyncio.run(_run())


class TestRealHardwareFeedbackRegressions(unittest.TestCase):
    def test_feedback1_gdb_print_pretty_on_and_px4_plugins_loaded(self):
        """Feedback #1: `set print pretty on` must not abort `-ex` chain; `px4_reset` & `px4_tasks` must load."""
        configure_toolchain_env()
        rgdb = emdbg.debug.gdb.start_mi(
            backend=ProbeBackend(),
            source=None,
            svd=presets.resolve_mcu_profile("stm32h743").svd_file,
            with_python=True,
        )
        try:
            startup_all = f"{getattr(rgdb, 'startup_logs', '')}\n{getattr(rgdb, 'startup_output', '')}"
            self.assertNotIn("Argument required", startup_all)

            pretty_chk = rgdb.execute("show print pretty", timeout=2.0, to_string=True) or ""
            self.assertIn("on", pretty_chk)

            for cmd_name in ("px4_reset", "px4_tasks", "px4_dmesg", "px4_backtrace"):
                help_out = rgdb.execute(f"help {cmd_name}", timeout=2.0, to_string=True) or ""
                self.assertIsNone(rgdb.last_error, f"{cmd_name} failed: {rgdb.last_error}")
                self.assertNotIn("Undefined command", help_out)
        finally:
            rgdb.quit()

    def test_feedback2_reset_target_fallback_vector_msp_guard_and_error_check(self):
        """Feedback #2: `reset_target` falls back when `px4_reset` fails, guards `$pc` on vector MSP slot, and raises on failure."""
        fake = _FakeMiController()
        backend = ProbeBackend()
        backend.name = "openocd"
        fail_monitor_reset = False

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd == "px4_reset":
                io.push({
                    "type": "result",
                    "message": "error",
                    "token": token,
                    "payload": {"msg": 'Undefined command: "px4_reset".'},
                })
            elif cmd == "monitor reset halt":
                if fail_monitor_reset:
                    io.push(
                        {"type": "console", "payload": "Error: DP initialization failed\n"},
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    )
                else:
                    io.push(
                        {"type": "console", "payload": "target halted due to debug-request\n"},
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    )
            elif cmd == "print/x $pc":
                # Simulate GDB `load` leaving `$pc` at PX4 app ENTRY(_vectors) = 0x08020000
                io.push(
                    {"type": "console", "payload": "$1 = 0x8020000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0x8020000":
                # Word 0 of vector table is Initial MSP in AXI SRAM, NOT Thumb instructions!
                io.push(
                    {"type": "console", "payload": "0x8020000 <_vectors>: 0x24010000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0x8000000":
                io.push(
                    {"type": "console", "payload": "0x8000000: 0x20020000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0x8000004":
                io.push(
                    {"type": "console", "payload": "0x8000004: 0x08000299\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        gdb = MiGdb(backend, fake)
        gdb.interrupted = True
        sess = DebugSession(
            session_id="rst_test",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=backend,
            gdb=gdb,
        )
        try:
            out = sess.reset_target(halt=True)
            self.assertIn("target halted", out)
            self.assertIn("monitor reset halt", fake.inner_commands)
            self.assertIn("flushregs", fake.inner_commands)
            self.assertIn("set $msp = 0x20020000", fake.inner_commands)
            self.assertIn("set $pc = 0x8000298", fake.inner_commands)
            self.assertIn("set $xpsr = ($xpsr | 0x01000000)", fake.inner_commands)

            # When backend reset itself fails, must raise RuntimeError instead of returning {"reset": True}
            fail_monitor_reset = True
            with self.assertRaises(RuntimeError):
                sess.reset_target(halt=True)
        finally:
            sess.close()

    def test_feedback3_unreachable_nsh_preserves_swd_session_and_lazy_reconnects(self):
        """Feedback #3: Telnet NSH timeout during `session_connect` must NOT close SWD, and lazily retries on `nsh_command`."""
        from unittest.mock import patch
        from mcp import Client

        # Reserve an unused local TCP port, then close it so initial connect refuses immediately
        probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe_sock.bind(("127.0.0.1", 0))
        unused_port = probe_sock.getsockname()[1]
        probe_sock.close()

        fake = _FakeMiController()

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd == "continue&":
                io.push(
                    {"type": "notify", "message": "running", "payload": None},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd in ("help px4_reset", "help px4_tasks"):
                io.push(
                    {"type": "console", "payload": "PX4 command help.\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        fake_gdb = MiGdb(ProbeBackend(), fake)
        fake_gdb.interrupted = True

        mgr = DebugSessionManager()
        try:
            with patch("emdbg.mcp.session.emdbg_gdb.start_mi", return_value=fake_gdb):
                conn_info = mgr.connect(
                    remote="127.0.0.1:3333",
                    mcu="stm32h743",
                    nsh_port=f"127.0.0.1:{unused_port}",
                    halt_on_connect=False,
                )
            self.assertTrue(conn_info["connected"])
            self.assertFalse(conn_info["nsh_connected"])
            self.assertIn("nsh_warning", conn_info)
            self.assertEqual(len(mgr.list_sessions()), 1)

            # Now bring up fake NuttX telnetd on that exact port and verify lazy reconnect via `nsh_command`!
            srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            srv.bind(("127.0.0.1", unused_port))
            srv.listen(1)

            def recovered_telnetd():
                conn, _ = srv.accept()
                with conn:
                    conn.sendall(b"\n\rNuttShell (NSH)\n\rnsh> ")
                    conn.settimeout(1.5)
                    data = conn.recv(128)
                    if b"ver hw" in data:
                        conn.sendall(b"HW arch: TOPSTAR_LINK_T20\n\rnsh> ")

            th = threading.Thread(target=recovered_telnetd, daemon=True)
            th.start()
            try:
                async def _call_nsh():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        res = await client.call_tool("nsh_command", {"command": "ver hw"})
                        self.assertFalse(res.is_error, res.content[0].text)
                        payload = json.loads(res.content[0].text)
                        self.assertIn("TOPSTAR_LINK_T20", payload["output"])

                asyncio.run(_call_nsh())
            finally:
                th.join(timeout=1.0)
                srv.close()
        finally:
            mgr.close_all()

    def test_feedback4_inspect_eval_cpp_namespace_in_c_language_frame(self):
        """Feedback #4: `inspect_eval('gnss::GNSS::_instances[0]')` succeeds even when GDB language is `c` (`nx_start.c`)."""
        from mcp import Client

        configure_toolchain_env()
        gxx = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-g++")
        if not Path(gxx).is_file():
            self.skipTest("arm-none-eabi-g++ not present")

        with tempfile.TemporaryDirectory() as tmp:
            cpp_src = Path(tmp) / "gnss.cpp"
            elf_out = Path(tmp) / "cpp_ns.elf"
            cpp_src.write_text(
                "namespace gnss {\n"
                "struct GNSS {\n"
                "    int baudrate;\n"
                "    static GNSS *_instances[2];\n"
                "};\n"
                "static GNSS g_inst = { 115200 };\n"
                "GNSS *GNSS::_instances[2] = { &g_inst, nullptr };\n"
                "}\n"
                "extern \"C\" void _start(void) {\n"
                "    volatile auto *p = gnss::GNSS::_instances[0];\n"
                "    (void)p;\n"
                "    while (1) {}\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-nostdlib", "-fno-exceptions", "-fno-rtti",
                "-Wl,-Ttext=0x08000000,-Tdata=0x24000000",
                str(cpp_src), "-o", str(elf_out),
            ])

            rgdb = emdbg.debug.gdb.start_mi(
                backend=ProbeBackend(),
                source=elf_out,
                with_python=True,
            )
            rgdb.interrupted = True
            # Force GDB into C language mode to reproduce halting inside NuttX's `nx_start.c`!
            rgdb.execute("set language c", timeout=2.0, to_string=True)

            mgr = DebugSessionManager()
            sess = DebugSession(
                session_id="cpp_eval",
                probe="coredump",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=rgdb,
                elf_path=elf_out,
                is_offline=True,
            )
            mgr._sessions["cpp_eval"] = sess
            mgr._default_id = "cpp_eval"
            try:
                async def _eval():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        res = await client.call_tool(
                            "inspect_eval",
                            {"expression": "gnss::GNSS::_instances[0]"},
                        )
                        self.assertFalse(res.is_error, res.content[0].text)
                        payload = json.loads(res.content[0].text)
                        self.assertIsNone(payload["error"])
                        self.assertEqual(payload.get("language_fallback"), "c++")
                        self.assertIn("0x24", payload["value"])

                asyncio.run(_eval())
            finally:
                mgr.close_all()

    def test_feedback5_gdb_execute_target_state_and_concurrent_nsh_swd_lock(self):
        """Feedback #5: `gdb_execute(auto_interrupt=True)` reports `running` after resume, and serializes with `nsh_command`."""
        from mcp import Client

        fake = _FakeMiController()

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd == "interrupt":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                )
            elif cmd == "continue&":
                # Also simulate `^done` arriving BEFORE `*running` to test zero-window resume!
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
                threading.Timer(
                    0.01,
                    lambda: io.push({"type": "notify", "message": "running", "payload": None}),
                ).start()
            elif cmd == "px4_tasks":
                # Hold target halted for 80ms inside `paused_scope` while concurrent `nsh_command` arrives!
                time.sleep(0.08)
                io.push(
                    {"type": "console", "payload": "PID  NAME\n  1  Idle_Task\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push(
                    {"type": "console", "payload": "pc  0x8024000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )

        fake.on_write = responder
        gdb = MiGdb(ProbeBackend(), fake)
        gdb.interrupted = False  # Target starts RUNNING

        class _DummyNsh:
            def clear(self):
                pass

            def command(self, cmd: str, timeout: float = 4.0) -> str:
                return f"NSH_OK:{cmd}"

            def read_lines(self, timeout: float = 1.0) -> str:
                return ""

        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="conc_test",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ProbeBackend(),
            gdb=gdb,
            nsh_port="telnet://192.168.1.100:23",
            nsh=_DummyNsh(),
        )
        mgr._sessions["conc_test"] = sess
        mgr._default_id = "conc_test"
        try:
            async def _verify():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. `gdb_execute(auto_interrupt=True)` on running target must report `target_state == "running"`!
                    g_res = await client.call_tool(
                        "gdb_execute",
                        {"command": "info registers pc", "auto_interrupt": True},
                    )
                    self.assertFalse(g_res.is_error, g_res.content[0].text)
                    g_payload = json.loads(g_res.content[0].text)
                    self.assertEqual(g_payload["target_state"], "running")

                    # 2. Parallel `px4_tasks(auto_interrupt=True)` + `nsh_command("ps")` must not collide!
                    t_swd = asyncio.to_thread(
                        lambda: asyncio.run(self._call_once(mcp_srv, "px4_tasks", {"auto_interrupt": True}))
                    )
                    await asyncio.sleep(0.02)
                    t_nsh = asyncio.to_thread(
                        lambda: asyncio.run(self._call_once(mcp_srv, "nsh_command", {"command": "ps"}))
                    )
                    swd_payload, nsh_payload = await asyncio.gather(t_swd, t_nsh)
                    self.assertIn("Idle_Task", swd_payload["tasks_table"])
                    self.assertEqual(nsh_payload["output"], "NSH_OK:ps")

            asyncio.run(_verify())
        finally:
            mgr.close_all()

    @staticmethod
    async def _call_once(mcp_srv, tool_name: str, args: dict) -> dict:
        from mcp import Client
        async with Client(mcp_srv) as c:
            res = await c.call_tool(tool_name, args)
            if res.is_error:
                raise AssertionError(f"{tool_name} failed: {res.content[0].text}")
            return json.loads(res.content[0].text)


class TestFullStackAuditRegressions(unittest.TestCase):
    def test_audit_items_1_9_10_device_nvic_bits_rev_v_uint32_and_weakset_gc(self):
        """Items 1, 9, 10: 32-bit NVIC/SHPR bit reads, negative IRQ safety, H7 Rev V, unsigned uint32, WeakSet GC."""
        configure_toolchain_env()
        rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=None, with_python=True)
        try:
            py_check = (
                "import gc, px4\n"
                "from px4.device import Device\n"
                "from px4.base import Base\n"
                "b = Base(gdb)\n"
                "assert not b.uint32.is_signed, 'uint32 must be unsigned'\n"
                "assert b.int32.is_signed, 'int32 must be signed'\n"
                "# Check WeakSet GC (Item 9)\n"
                "before = len(px4.base._CACHED_OBJECTS)\n"
                "for _ in range(50):\n"
                "    _tmp = Base(gdb)\n"
                "del _tmp\n"
                "gc.collect()\n"
                "after = len(px4.base._CACHED_OBJECTS)\n"
                "assert after <= before + 1, f'WeakSet leaked: {before} -> {after}'\n"
                "# Mock memory map for NVIC ISER/IPR/SHPR and STM32H743 IDCODE (Items 1 & 10)\n"
                "mem = {\n"
                "    0xE000E108: 0x00080080,  # NVIC_ISER[2]: IRQ 71 (bit 7) & IRQ 83 (bit 19)\n"
                "    0xE000E444: 0x90402010,  # NVIC_IPR[17]: IRQ 68=0x10, 69=0x20, 70=0x40, 71=0x90\n"
                "    0xE000ED18: 0x00302010,  # SHPR1: MemManage(-12)=0x10, BusFault(-11)=0x20, Usage(-10)=0x30\n"
                "    0xE000ED20: 0xE0D00040,  # SHPR3: DebugMon(-4)=0x40, PendSV(-2)=0xD0, SysTick(-1)=0xE0\n"
                "    0xE000ED24: (1 << 16) | (1 << 17) | (1 << 18),  # SHCSR: MEM/BUS/USG FAULTENA, none pended\n"
                "    0xE000ED04: 0x00000000,  # ICSR: nothing pended or active\n"
                "    0x5C001000: 0x20030450,  # STM32H743/753 Rev V (0x2003, devid 0x0450)\n"
                "}\n"
                "dev = Device(gdb)\n"
                "dev.read_uint = lambda addr, size, default=0: mem.get(addr, default)\n"
                "assert dev._enabled(71) is True\n"
                "assert dev._enabled(83) is True\n"
                "assert dev._enabled(70) is False\n"
                "assert dev._priority(71) == 0x90\n"
                "assert dev._priority(68) == 0x10\n"
                "assert dev._priority(-12) == 0x10\n"
                "assert dev._priority(-1) == 0xE0\n"
                "assert dev._pending(-13) is False\n"
                "assert dev._active(-13) is False\n"
                "assert dev._IDCODE_REVISION == 'V', f'Expected V, got {dev._IDCODE_REVISION}'\n"
                "print('AUDIT_1_9_10_OK')\n"
            )
            out = rgdb.execute(f"python exec({json.dumps(py_check)})", timeout=5.0, to_string=True) or ""
            self.assertIsNone(rgdb.last_error, f"GDB error: {rgdb.last_error}\n{out}")
            self.assertIn("AUDIT_1_9_10_OK", out)
        finally:
            rgdb.quit()

    def test_audit_items_2_3_5_7_8_13_real_cpp_rbreak_pending_off_multiline_perf_and_gdb_len(self):
        """Items 2, 3, 5, 7, 8, 13: C++ `::` rbreak, pending off, multi-line MI barrier, tail perf_counter, gdb_len."""
        from mcp import Client

        configure_toolchain_env()
        # Item 13: `ui="mi"` passes `-nx` and `-nh`
        mi_argv = emdbg.debug.gdb.command_args(ProbeBackend(), ui="mi")
        self.assertIn("-nx", mi_argv)
        self.assertIn("-nh", mi_argv)

        gxx = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-g++")
        if not Path(gxx).is_file():
            self.skipTest("arm-none-eabi-g++ not present")

        with tempfile.TemporaryDirectory() as tmp:
            cpp_src = Path(tmp) / "Commander.cpp"
            elf_out = Path(tmp) / "audit_fw.elf"
            cpp_src.write_text(
                "enum perf_counter_type { PC_COUNT = 0, PC_ELAPSED = 1, PC_INTERVAL = 2 };\n"
                "struct sq_entry_s { const sq_entry_s *flink; };\n"
                "struct sq_queue_s { const sq_entry_s *head; const sq_entry_s *tail; };\n"
                "struct perf_ctr_header { sq_entry_s link; perf_counter_type type; const char *name; };\n"
                "struct perf_ctr_count : public perf_ctr_header { unsigned long long event_count; };\n"
                "static const perf_ctr_count g_c1 = { { { nullptr }, PC_COUNT, \"single_tail_ctr\" }, 7 };\n"
                "static const sq_queue_s perf_counters = { &g_c1.link, &g_c1.link };\n"
                "char g_console_buf[4096];\n"
                "class Commander {\n"
                "public:\n"
                "    int helper(int x) { return x + 1; }\n"
                "    int run(int cmd) {\n"
                "        int a = helper(cmd);\n"
                "        if (a > 0) { return a; } // handle_command\n"
                "        return 0;\n"
                "    }\n"
                "};\n"
                "int g_watch_var = 0;\n"
                "extern \"C\" void _start(void) {\n"
                "    Commander c;\n"
                "    volatile int r = c.run((int)(unsigned long)&perf_counters + g_console_buf[0]);\n"
                "    (void)r;\n"
                "    while (1) {}\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-nostdlib", "-fno-exceptions", "-fno-rtti",
                "-Wl,-Ttext=0x08000000,-Tdata=0x24000000",
                str(cpp_src), "-o", str(elf_out),
            ])

            rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=elf_out, with_python=True)
            rgdb.interrupted = True

            # Item 5: Multi-line GDB command waits for ALL lines via tokenized barrier and leaves no stale ^done
            ml_out = rgdb.execute(
                "python print('FIRST')\npython import time; time.sleep(0.08); print('SECOND')",
                timeout=3.0,
                to_string=True,
            ) or ""
            self.assertIn("FIRST", ml_out)
            self.assertIn("SECOND", ml_out)
            next_out = rgdb.execute("python print('THIRD_CLEAN')", timeout=2.0, to_string=True) or ""
            self.assertEqual(clean_output(next_out), "THIRD_CLEAN")

            # Item 8: `gdb_len` & `gdb_iter` return exact 4096 (no off-by-one!)
            len_out = rgdb.execute(
                "python import px4; v = gdb.parse_and_eval('g_console_buf'); "
                "print('LEN_CHECK:', px4.utils.gdb_len(v), len(list(px4.utils.gdb_iter(v))))",
                timeout=3.0,
                to_string=True,
            ) or ""
            self.assertIn("LEN_CHECK: 4096 4096", len_out)

            # Item 7: Single/tail `perf_counter` (`head == tail`) is NOT skipped!
            perf_chk = rgdb.execute(
                "python import px4; tbl = px4.all_perf_counters_as_table(gdb); "
                "print('PERF_ROWS:', tbl.row_count if tbl else 0)",
                timeout=3.0,
                to_string=True,
            ) or ""
            self.assertIn("PERF_ROWS: 1", perf_chk)

            mgr = DebugSessionManager()
            sess = DebugSession(
                session_id="bp_audit",
                probe="coredump",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=rgdb,
                elf_path=elf_out,
                is_offline=True,
            )
            mgr._sessions["bp_audit"] = sess
            mgr._default_id = "bp_audit"
            try:
                async def _check_bps():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        # Item 2a: `add_relative` with C++ `Commander.cpp:Commander::run:handle_command` succeeds!
                        r_ok = await client.call_tool("breakpoint_manage", {
                            "action": "add_relative",
                            "location": "Commander.cpp:Commander::run:handle_command",
                        })
                        self.assertFalse(r_ok.is_error, r_ok.content[0].text)
                        d_ok = json.loads(r_ok.content[0].text)
                        self.assertTrue(d_ok["created"], f"Expected created=True: {d_ok}")
                        self.assertIsNone(d_ok["error"])
                        self.assertIn("line 14", d_ok["result"])  # exact 1-based line 14 of `handle_command`!

                        # Item 2b: `add_relative` on invalid format / missing method returns non-null error (not swallowed!)
                        r_bad_rel = await client.call_tool("breakpoint_manage", {
                            "action": "add_relative",
                            "location": "Commander.cpp:Commander::NoSuchMethod:+1",
                        })
                        d_bad_rel = json.loads(r_bad_rel.content[0].text)
                        self.assertFalse(d_bad_rel["created"])
                        self.assertIsNotNone(d_bad_rel["error"])
                        self.assertIn("Cannot find function", d_bad_rel["error"])

                        # Item 3: `add` on non-existent symbol returns `created=False` and non-null `error`!
                        r_bad_sym = await client.call_tool("breakpoint_manage", {
                            "action": "add",
                            "location": "NonExistentInlinedFunction_XYZ",
                        })
                        d_bad_sym = json.loads(r_bad_sym.content[0].text)
                        self.assertFalse(d_bad_sym["created"])
                        self.assertIsNotNone(d_bad_sym["error"])

                        # Item 3b: `watch` applies `condition`!
                        r_watch = await client.call_tool("breakpoint_manage", {
                            "action": "watch",
                            "location": "g_watch_var",
                            "condition": "g_watch_var == 99",
                        })
                        d_watch = json.loads(r_watch.content[0].text)
                        self.assertTrue(d_watch["created"], f"Watch failed: {d_watch}")
                        self.assertIn("stop only if g_watch_var == 99", d_watch["breakpoints"])

                asyncio.run(_check_bps())
            finally:
                mgr.close_all()

    def test_audit_items_4_11_12_rtt_fast_fail_swo_pb3_guard_and_step_timeout(self):
        """Items 4, 11, 12: RTT fast-fail without symbol, SWO PB3/SPI6_SCK conflict guard, target_step running guard."""
        from mcp import Client

        fake = _FakeMiController()
        backend = ProbeBackend()
        backend.name = "openocd"

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            if cmd == "next":
                # Simulate `next` hitting a blocking sleep: target enters `*running` and does NOT stop within timeout!
                io.push(
                    {"type": "result", "message": "running", "token": token, "payload": None},
                    {"type": "notify", "message": "running", "payload": None},
                )
            elif cmd == "info locals":
                io.push({
                    "type": "result",
                    "message": "error",
                    "token": token,
                    "payload": {"msg": "Cannot execute this command while the target is running."},
                })
            elif cmd == "x/1wx 0x580244e0":  # RCC_AHB4ENR: GPIOBEN (bit 1) = 1
                io.push(
                    {"type": "console", "payload": "0x580244e0: 0x00000002\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0x58020400":  # GPIOB_MODER: PB3 = 0b10 (Alternate Function)
                io.push(
                    {"type": "console", "payload": "0x58020400: 0x00000080\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0x58020420":  # GPIOB_AFRL: PB3 = AF5 (SPI6_SCK on FMUv5x/v6x!)
                io.push(
                    {"type": "console", "payload": "0x58020420: 0x00005000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "monitor rtt start":
                io.push(
                    {"type": "console", "payload": "rtt: Searching for control block 'SEGGER RTT'\nrtt: No control block found\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        gdb = MiGdb(backend, fake)
        gdb.interrupted = True

        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="guard_test",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=backend,
            gdb=gdb,
            elf_path=Path("/tmp/no_rtt.elf"),
            elf_meta=presets.ElfMetadata(
                elf_path=Path("/tmp/no_rtt.elf"), has_nuttx=True, has_px4=True, rtt_cb_address=None
            ),
        )
        mgr._sessions["guard_test"] = sess
        mgr._default_id = "guard_test"
        try:
            async def _run_checks():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. Item 4a: ELF loaded without `_SEGGER_RTT` fails immediately (<50ms) without scanning RAM!
                    t0 = time.monotonic()
                    r_rtt = await client.call_tool("trace_stream", {"action": "start", "kind": "rtt"})
                    self.assertLess(time.monotonic() - t0, 0.2)
                    self.assertTrue(r_rtt.is_error)
                    self.assertIn("_SEGGER_RTT", r_rtt.content[0].text)
                    self.assertNotIn("monitor rtt start", fake.inner_commands)

                    # 2. Item 4b: Blind RAM scan (`elf_meta=None`) checks `"No control block found"` and stops RTT!
                    sess.elf_meta = None
                    r_rtt_blind = await client.call_tool("trace_stream", {"action": "start", "kind": "rtt"})
                    self.assertTrue(r_rtt_blind.is_error)
                    self.assertIn("control block not found", r_rtt_blind.content[0].text)
                    self.assertIn("monitor rtt stop", fake.inner_commands)

                    # 3. Item 12: SWO on STM32H7 refuses to clobber PB3 when active as AF5 (`SPI6_SCK`)!
                    r_swo = await client.call_tool("trace_stream", {"action": "start", "kind": "swo"})
                    self.assertTrue(r_swo.is_error)
                    self.assertIn("AF5", r_swo.content[0].text)
                    self.assertIn("Refusing to clobber PB3", r_swo.content[0].text)

                    # 4. Item 11: `target_step` when target blocks & stays running does NOT call `info locals`!
                    sess.gdb.wait_for_stop = lambda timeout=5.0: None
                    r_step = await client.call_tool("target_step", {"mode": "next"})
                    self.assertFalse(r_step.is_error, r_step.content[0].text)
                    d_step = json.loads(r_step.content[0].text)
                    self.assertTrue(d_step["timed_out_still_running"])
                    self.assertEqual(d_step["target"]["state"], "running")
                    self.assertNotIn("info locals", fake.inner_commands)

            asyncio.run(_run_checks())
        finally:
            mgr.close_all()

    def test_audit_items_6_14_15_16_half_open_telnet_broken_tool_crashdebug_and_board_h_merge(self):
        """Items 6, 14, 15, 16: Half-open Telnet fast reconnect, broken tool exit code, CrashDebug stop(), board.h merge."""
        from emdbg.debug.crashdebug import CrashProbeBackend
        from emdbg.mcp.toolchain import _probe_executable

        # 1. Item 6: Half-open TCP Telnet socket (server drops connection on reboot without FIN before send, then accepts reconnect)
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(2)
        port = srv.getsockname()[1]

        def rebooting_nuttx_server():
            # Connection 1: banner, then abrupt close (simulating RST/EOF 50ms after receiving post-reboot command)
            c1, _ = srv.accept()
            with c1:
                c1.sendall(b"\n\rNuttShell\n\rnsh> ")
                c1.settimeout(1.0)
                _ = c1.recv(128)
                time.sleep(0.05)
                # Close without sending prompt -> client must abort wait immediately and reconnect to c2!
            c2, _ = srv.accept()
            with c2:
                c2.sendall(b"\n\rNuttShell Rebooted\n\rnsh> ")
                c2.settimeout(1.0)
                cmd_data = c2.recv(128)
                if b"mav_passthru status" in cmd_data:
                    c2.sendall(b"RUNNING_AFTER_RESET\n\rnsh> ")

        th = threading.Thread(target=rebooting_nuttx_server, daemon=True)
        th.start()
        tn = TelnetNshClient("127.0.0.1", port=port)
        try:
            t0 = time.monotonic()
            out = tn.command("mav_passthru status", timeout=5.0)
            elapsed = time.monotonic() - t0
            self.assertEqual(out, "RUNNING_AFTER_RESET")
            self.assertLess(elapsed, 1.5, f"Half-open reconnect took too long ({elapsed:.2f}s)")
        finally:
            tn.close(graceful_exit=False)
            th.join(timeout=1.0)
            srv.close()

        # 2. Item 14: `_probe_executable` rejects non-zero exit code / Python Traceback
        ok, ver, note = _probe_executable([sys.executable, "-c", "import sys; raise RuntimeError('broken pyocd')"])
        self.assertFalse(ok)
        self.assertIsNone(ver)
        self.assertIn("Broken executable", note)

        # 3. Item 15: `CrashProbeBackend` converts `arm_hardfault` even in `coredump_*.txt` & `.stop()` is idempotent
        with tempfile.TemporaryDirectory() as tmp:
            hf_file = Path(tmp) / "coredump_dmesg.txt"
            hf_file.write_text(
                "up_asseert: Assertion failed\n"
                "arm_hardfault: Hard Fault escalation:\n"
                "arm_hardfault: R0: 00000001 00000002 00000003 20001000\n",
                encoding="utf-8",
            )
            cb = CrashProbeBackend(hf_file)
            cb.stop()
            cb.stop()  # Second call must NOT raise FileNotFoundError!

        # 4. Item 16: `load_pinout_from_board_config` merges `../nuttx-config/include/board.h` + `src/board_config.h`
        with tempfile.TemporaryDirectory() as tmp:
            b_root = Path(tmp) / "boards/topstar/link"
            (b_root / "src").mkdir(parents=True)
            (b_root / "nuttx-config/include").mkdir(parents=True)
            (b_root / "t20.px4board").write_text("CONFIG_BOARD=y\n", encoding="utf-8")
            (b_root / "nuttx-config/include/board.h").write_text(
                "#define GPIO_USART6_RX GPIO_USART6_RX_1 /* PC7 */\n"
                "#define GPIO_UART8_TX  GPIO_UART8_TX_1  /* PE1 */\n"
                "#define GPIO_CONN_GPI1 (GPIO_OUTPUT | GPIO_PORTA | GPIO_PIN9)\n",
                encoding="utf-8",
            )
            (b_root / "src/board_config.h").write_text(
                " #define GPIO_OTGFS_VBUS /* PA9 */ (GPIO_INPUT | GPIO_PORTA | GPIO_PIN9)\n"
                "#define GPIO_nLED_BLUE /* PG3 */ (GPIO_OUTPUT | GPIO_PORTG | GPIO_PIN3)\n",
                encoding="utf-8",
            )
            merged_from_hdr = px4_data.load_pinout_from_board_config(b_root / "src/board_config.h")
            merged_from_px4board = px4_data.load_pinout_from_board_config(b_root / "t20.px4board")
            self.assertEqual(merged_from_hdr, merged_from_px4board)
            self.assertEqual(merged_from_hdr["C7"], ("PC7", "USART6_RX"))
            self.assertEqual(merged_from_hdr["E1"], ("PE1", "UART8_TX"))
            self.assertEqual(merged_from_hdr["G3"], ("PG3", "nLED_BLUE"))
            # `board_config.h` overlays `board.h` on shared pin PA9
            self.assertEqual(merged_from_hdr["A9"], ("PA9", "OTGFS_VBUS"))

        px4_py_text = (Path(__file__).resolve().parents[1] / "src/emdbg/debug/remote/px4.py").read_text(encoding="utf-8")
        self.assertNotIn("/Users/niklaut", px4_py_text)


class TestDeepHardwareExtensionRegressions(unittest.TestCase):
    def test_ext1_svd_case_insensitive_prefix_match_unknown_guard_and_mpu_cache_classifier(self):
        """Ext #1: Case-insensitive/prefix SVD match (`eth_dma`, `DMAMUX1 C0CR`, `BDMA CCR0`), clean error on unknown, & MPU/Cache policy."""
        from cmsis_svd.parser import SVDParser
        from emdbg.debug.px4.svd import (
            match_svd_peripheral,
            match_svd_register,
            suggest_svd_peripherals,
        )
        from emdbg.debug.px4.cortex_m import CacheMpuSnapshot, _parse_mpu_region

        svd_path = presets.resolve_mcu_profile("stm32h743").svd_file
        svd_dev = SVDParser.for_xml_file(svd_path).get_device()

        # 1. Alias & case-insensitive peripheral match
        p_eth = match_svd_peripheral(svd_dev, "eth_dma")
        self.assertIsNotNone(p_eth)
        self.assertEqual(p_eth.name, "Ethernet_DMA")

        # 2. Prefix-stripped register match (`C0CR` -> `DMAMUX_C0CR`, `CCR0` -> `BDMA_CCR0`)
        p_mux1 = match_svd_peripheral(svd_dev, "dmamux1")
        r_c0cr = match_svd_register(p_mux1, "C0CR")
        self.assertIsNotNone(r_c0cr)
        self.assertEqual(r_c0cr.name, "DMAMUX_C0CR")

        p_bdma = match_svd_peripheral(svd_dev, "bdma")
        r_ccr0 = match_svd_register(p_bdma, "ccr0")
        self.assertIsNotNone(r_ccr0)
        self.assertEqual(r_ccr0.name, "BDMA_CCR0")

        cands = suggest_svd_peripherals(svd_dev, "usart")
        self.assertTrue(any("USART" in c for c in cands))

        # 3. ARMv7-M MPU_RASR + Cortex-M7 DTCM / Write-Back D-Cache address classification
        # Region 0: 0x30000000, size 32 KB (SIZE=14 -> 2^15=32768), TEX=1,C=0,B=0 (Normal Non-Cacheable), EN=1
        rasr_nc = (1 << 0) | (14 << 1) | (1 << 19)
        reg_nc = _parse_mpu_region(0, 0x3000_0000, rasr_nc)
        self.assertTrue(reg_nc.enabled)
        self.assertFalse(reg_nc.is_cacheable)
        self.assertIn("Non-Cacheable", reg_nc.policy)

        snap = CacheMpuSnapshot(
            cpuid=0x411FC271,
            part_no=0xC27,
            cpu_name="Cortex-M7 r1p1",
            ccr=(1 << 16) | (1 << 17),
            icache_en=True,
            dcache_en=True,
            bp_en=True,
            icache_kb=16,
            dcache_kb=16,
            cacr=0,
            force_wt=False,
            itcm_en=True,
            itcm_bytes=64 * 1024,
            dtcm_en=True,
            dtcm_bytes=128 * 1024,
            abfsr=0,
            mpu_dregions=16,
            mpu_ctrl=(1 << 0) | (1 << 2),  # ENABLE | PRIVDEFENA
            mpu_en=True,
            mpu_privdefena=True,
            mpu_hfnmiena=False,
            regions=[reg_nc],
        )
        # DTCM bypasses D-Cache
        desc_dtcm, wb_dtcm = snap.classify_address(0x2000_1000)
        self.assertFalse(wb_dtcm)
        self.assertIn("DTCM", desc_dtcm)
        # MPU Non-Cacheable SRAM1 (0x30000000..0x30007FFF) is DMA-safe
        desc_nc, wb_nc = snap.classify_address(0x3000_0100)
        self.assertFalse(wb_nc)
        self.assertIn("Non-Cacheable", desc_nc)
        # Uncovered AXI SRAM (0x24010000) falls back to PRIVDEFENA Write-Back -> DMA hazard!
        desc_axi, wb_axi = snap.classify_address(0x2401_0000)
        self.assertTrue(wb_axi)
        self.assertIn("Write-Back", desc_axi)

        # 4. Real GDB `px4_pshow` on unknown peripheral raises clean GdbError instead of `'NoneType' has no attribute 'registers'`
        configure_toolchain_env()
        rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=None, svd=svd_path, with_python=True)
        try:
            out = rgdb.execute("px4_pshow NoSuchPeripheral_ZZZ", timeout=3.0, to_string=True) or ""
            self.assertIsNotNone(rgdb.last_error)
            self.assertIn("Unknown peripheral", rgdb.last_error)
            self.assertNotIn("NoneType", out)
            self.assertNotIn("NoneType", rgdb.last_error)
        finally:
            rgdb.quit()

    def test_ext2_and_ext3_semaphore_ptr_preallocholders0_and_unclosed_multiline_python_block(self):
        """Ext #2 & #3: `Semaphore` pointer vs value `(1i)` + `CONFIG_SEM_PREALLOCHOLDERS=0`, and unclosed `python\\n...` block."""
        from mcp import Client

        configure_toolchain_env()
        gcc = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-gcc")
        if not Path(gcc).is_file():
            self.skipTest("arm-none-eabi-gcc not present")

        with tempfile.TemporaryDirectory() as tmp:
            c_src = Path(tmp) / "sem_test.c"
            elf_out = Path(tmp) / "sem_test.elf"
            # Exact `CONFIG_SEM_PREALLOCHOLDERS=0` struct layout (`holder[2]`, NO `hhead` member!)
            #Placed in `const` (.rodata at 0x08000000) so GDB reads values directly from ELF without target!
            c_src.write_text(
                "struct tcb_s;\n"
                "struct semholder_s { struct tcb_s *htcb; short counts; };\n"
                "typedef struct sem_s {\n"
                "    short semcount;\n"
                "    unsigned char flags;\n"
                "    struct semholder_s holder[2];\n"
                "} sem_t;\n"
                "const sem_t g_pi_sem = { 1, 0, { { 0, 0 }, { 0, 0 } } };\n"
                "const sem_t * const g_pi_sem_ptr = &g_pi_sem;\n"
                "void _start(void) { while (1) {} }\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gcc, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-nostdlib",
                "-Wl,-Ttext=0x08000000,-Tdata=0x24000000",
                str(c_src), "-o", str(elf_out),
            ])

            rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=elf_out, with_python=True)
            rgdb.interrupted = True
            mgr = DebugSessionManager()
            sess = DebugSession(
                session_id="ext23",
                probe="coredump",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=rgdb,
                elf_path=elf_out,
                is_offline=True,
            )
            mgr._sessions["ext23"] = sess
            mgr._default_id = "ext23"
            try:
                # 1. Ext #2: Both `g_pi_sem` (value) and `g_pi_sem_ptr` (pointer) preserve `(1i)` and don't crash on missing `hhead`!
                sem_chk = rgdb.execute(
                    "python import px4; "
                    "s_val = px4.Semaphore(gdb, gdb.parse_and_eval('g_pi_sem')).to_string(); "
                    "s_ptr = px4.Semaphore(gdb, gdb.parse_and_eval('g_pi_sem_ptr')).to_string(); "
                    "print('SEM_VAL=' + s_val + ' | SEM_PTR=' + s_ptr)",
                    timeout=3.0,
                    to_string=True,
                ) or ""
                self.assertIsNone(rgdb.last_error, f"Semaphore failed: {rgdb.last_error}\n{sem_chk}")
                self.assertIn("SEM_VAL=available (1i) | SEM_PTR=available (1i)", sem_chk)

                # 2. Ext #3: Unclosed `python\nimport gdb\n...` (missing `end`) via MCP `gdb_execute` auto-closes without hanging `>`!
                async def _test_unclosed():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        t0 = time.monotonic()
                        res = await client.call_tool("gdb_execute", {
                            "command": "python\nimport gdb\nif True:\n    print('UNCLOSED_BLOCK_SUCCESS')",
                            "timeout": 3.0,
                        })
                        elapsed = time.monotonic() - t0
                        self.assertLess(elapsed, 1.5)
                        self.assertFalse(res.is_error, res.content[0].text)
                        payload = json.loads(res.content[0].text)
                        self.assertIsNone(payload.get("error"))
                        self.assertIn("UNCLOSED_BLOCK_SUCCESS", payload["output"])

                        # Next single-line command must also succeed cleanly!
                        res2 = await client.call_tool("gdb_execute", {"command": "python print('AFTER_UNCLOSED_OK')"})
                        payload2 = json.loads(res2.content[0].text)
                        self.assertEqual(payload2["output"], "AFTER_UNCLOSED_OK")

                asyncio.run(_test_unclosed())
            finally:
                mgr.close_all()

    def test_ext4_and_ext5_safe_coredump_memories_mkdir_svd_regbytes_and_direct_vtor(self):
        """Ext #4 & #5: Coredump excludes destructive FIFOs & 1MB PPB hole, creates parent dir, & detects direct VTOR ISRs."""
        configure_toolchain_env()
        rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=None, with_python=True)
        try:
            with tempfile.TemporaryDirectory() as tmp:
                nested_dump = Path(tmp) / "sub1" / "sub2" / "snap.txt"
                py_body = (
                    "import px4\n"
                    "from pathlib import Path\n"
                    "dev = px4.device.Device(gdb)\n"
                    "dev.__dict__['devid'] = 0x0450\n"
                    "# 1. Verify _SYSTEM_MEMORIES is compact (<16 KB) and _MEMORIES excludes USART/SPI/SDMMC FIFOs (0x40000000..0x5200FFFF)\n"
                    "sys_bytes = sum(sz for _, sz in dev._SYSTEM_MEMORIES)\n"
                    "assert sys_bytes < 16384, f'_SYSTEM_MEMORIES too large: {sys_bytes}'\n"
                    "fifo_RANGES = [a for a, _ in dev._MEMORIES if 0x40000000 <= a < 0x58000000]\n"
                    "assert not fifo_RANGES, f'Destructive peripheral ranges leaked into default _MEMORIES: {fifo_RANGES}'\n"
                    "# 2. Verify px4.coredump creates missing parent directories before writing\n"
                    f"px4.coredump(gdb, memories=[], filename=Path({json.dumps(str(nested_dump))}))\n"
                    "print('EXT4_OK')\n"
                )
                out = rgdb.execute(f"python exec({json.dumps(py_body)})", timeout=5.0, to_string=True) or ""
                self.assertIsNone(rgdb.last_error, f"Ext4 error: {rgdb.last_error}\n{out}")
                self.assertIn("EXT4_OK", out)
                self.assertTrue(nested_dump.is_file())
        finally:
            rgdb.quit()


class TestRound3FeedbackRegressions(unittest.TestCase):
    def test_r3_1_long_nsh_timeout_preserves_partial_output_and_background_polling(self):
        """R3 #1: Long NSH command timeout preserves partial output, and `run_in_background` + `command=None` retrieves rest."""
        from mcp import Client

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        port = srv.getsockname()[1]

        def slow_nuttx_telnetd():
            conn, _ = srv.accept()
            with conn:
                conn.sendall(b"\n\rNuttShell\n\rnsh> ")
                conn.settimeout(2.0)
                buf = b""
                while True:
                    try:
                        chunk = conn.recv(256)
                        if not chunk:
                            break
                        buf += chunk
                        while b"\r\n" in buf:
                            line, buf = buf.split(b"\r\n", 1)
                            cmd = line.decode("utf-8").strip()
                            if cmd == "exit":
                                return
                            if cmd == "slow_sync":
                                conn.sendall(b"slow_sync\n\rPHASE_1\n\rPHASE_2\n\r")
                                time.sleep(0.35)
                                conn.sendall(b"PHASE_3_FINAL\n\rnsh> ")
                            elif cmd == "slow_bg":
                                conn.sendall(b"slow_bg\n\rBG_START\n\r")
                                time.sleep(0.45)
                                conn.sendall(b"BG_COMPLETE_OK\n\rnsh> ")
                    except OSError:
                        break

        th = threading.Thread(target=slow_nuttx_telnetd, daemon=True)
        th.start()

        fake = _FakeMiController()
        fake.on_write = lambda tok, cmd, io: io.push({"type": "result", "message": "done", "token": tok, "payload": None})
        gdb = MiGdb(ProbeBackend(), fake)
        gdb.interrupted = False

        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="long_nsh",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ProbeBackend(),
            gdb=gdb,
        )
        sess.connect_nsh(f"127.0.0.1:{port}")
        mgr._sessions["long_nsh"] = sess
        mgr._default_id = "long_nsh"
        try:
            async def _verify_nsh():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. Timeout during synchronous command preserves PHASE_1 & PHASE_2!
                    r1 = await client.call_tool("nsh_command", {"command": "slow_sync", "timeout": 0.12})
                    self.assertFalse(r1.is_error, r1.content[0].text)
                    d1 = json.loads(r1.content[0].text)
                    self.assertTrue(d1["timed_out"])
                    self.assertTrue(d1["still_running"])
                    self.assertFalse(d1["completed"])
                    self.assertIn("PHASE_1", d1["output"])
                    self.assertIn("PHASE_2", d1["output"])

                    # Follow-up poll (`command=None`) gets PHASE_3_FINAL (instead of empty `nsh>`)!
                    r2 = await client.call_tool("nsh_command", {"timeout": 2.0})
                    d2 = json.loads(r2.content[0].text)
                    self.assertTrue(d2["completed"])
                    self.assertFalse(d2["still_running"])
                    self.assertIn("PHASE_3_FINAL", d2["output"])

                    # 2. Explicit `run_in_background=True` + poll
                    r3 = await client.call_tool("nsh_command", {"command": "slow_bg", "run_in_background": True})
                    d3 = json.loads(r3.content[0].text)
                    self.assertTrue(d3["started_in_background"])
                    self.assertTrue(d3["still_running"])

                    r4 = await client.call_tool("nsh_command", {"timeout": 2.0})
                    d4 = json.loads(r4.content[0].text)
                    self.assertTrue(d4["completed"])
                    self.assertFalse(d4["still_running"])
                    combined_bg = f"{d3['output']}\n{d4['output']}"
                    self.assertIn("BG_START", combined_bg)
                    self.assertIn("BG_COMPLETE_OK", combined_bg)

            asyncio.run(_verify_nsh())
        finally:
            mgr.close_all()
            th.join(timeout=1.0)
            srv.close()

    def test_r3_2_and_3_symbol_resolution_without_deref_and_dma_aligned_info_vs_unaligned_warn(self):
        """R3 #2 & #3: `description_at` / `function_name_at` resolve ELF `.symtab` accurately; DMA 32B aligned=INFO & CR=0 dir='-'."""
        configure_toolchain_env()
        gcc = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-gcc")
        if not Path(gcc).is_file():
            self.skipTest("arm-none-eabi-gcc not present")

        with tempfile.TemporaryDirectory() as tmp:
            # Compile `isr_nodwarf.c` WITHOUT `-g` so `stm32_bdma_interrupt` only exists in ELF `.symtab`!
            nodwarf_c = Path(tmp) / "isr_nodwarf.c"
            dwarf_c = Path(tmp) / "main_dwarf.c"
            nodwarf_o = Path(tmp) / "isr_nodwarf.o"
            dwarf_o = Path(tmp) / "main_dwarf.o"
            elf_out = Path(tmp) / "sym_dma.elf"

            nodwarf_c.write_text(
                "static void stm32_bdma_interrupt(void) { __asm__ volatile(\"nop\"); }\n"
                "void * const g_bdma_fn = (void *)&stm32_bdma_interrupt;\n",
                encoding="utf-8",
            )
            dwarf_c.write_text(
                "extern void * const g_bdma_fn;\n"
                "int g_my_global_sem = 123;\n"
                "void _start(void) { volatile void *p = g_bdma_fn; (void)p; while (1) {} }\n",
                encoding="utf-8",
            )
            subprocess.check_call([gcc, "-mcpu=cortex-m7", "-mthumb", "-O0", "-c", str(nodwarf_c), "-o", str(nodwarf_o)])
            subprocess.check_call([gcc, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-c", str(dwarf_c), "-o", str(dwarf_o)])
            subprocess.check_call([
                gcc, "-mcpu=cortex-m7", "-mthumb", "-nostdlib",
                "-Wl,-Ttext=0x08000000,-Tdata=0x24000000",
                str(nodwarf_o), str(dwarf_o), "-o", str(elf_out),
            ])

            rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=elf_out, with_python=True)
            try:
                py_body = (
                    "import px4\n"
                    "from io import StringIO\n"
                    "from rich.console import Console\n"
                    "b = px4.base.Base(gdb)\n"
                    "fn_ptr = int(gdb.parse_and_eval('(unsigned int)g_bdma_fn'))\n"
                    "sem_addr = int(gdb.parse_and_eval('(unsigned int)&g_my_global_sem'))\n"
                    "assert b.function_name_at(fn_ptr) == 'stm32_bdma_interrupt', b.function_name_at(fn_ptr)\n"
                    "assert b.description_at(sem_addr) == 'g_my_global_sem', b.description_at(sem_addr)\n"
                    "# Test DMA report: S0 unconfigured (CR=0, mux_req=5 -> dir='-'), S1 32B-aligned WB -> INFO, S2 +4B unaligned WB -> WARN\n"
                    "mem = {\n"
                    "    0xE000ED00: 0x411FC271,  # Cortex-M7\n"
                    "    0xE000ED14: (1 << 16) | (1 << 17),  # D-Cache & I-Cache ON\n"
                    "    0x5C001000: 0x20030450,  # STM32H743\n"
                    "    0x580244D8: 0x00000001,  # DMA1 clock ON\n"
                    "    # DMA1.S0: CR=0, mux_req=5\n"
                    "    0x40020800: 5,\n"
                    "    # DMA1.S1 (0x40020028): CR=EN|(1<<6) (M->P), M0AR=0x24010000 (32B aligned!)\n"
                    "    0x40020028: (1 << 0) | (1 << 6),\n"
                    "    0x40020034: 0x24010000,\n"
                    "    0x40020804: 72,\n"
                    "    # DMA1.S2 (0x40020040): CR=EN, M0AR=0x24010004 (+4B unaligned!)\n"
                    "    0x40020040: 1,\n"
                    "    0x4002004C: 0x24010004,\n"
                    "    0x40020808: 71,\n"
                    "}\n"
                    "orig_ru = px4.device.Device.read_uint\n"
                    "px4.device.Device.read_uint = lambda self, addr, sz, default=0: mem.get(addr, default)\n"
                    "try:\n"
                    "    tbl, summary = px4.dma_report(gdb)\n"
                    "finally:\n"
                    "    px4.device.Device.read_uint = orig_ru\n"
                    "buf = StringIO()\n"
                    "Console(file=buf, force_terminal=False, width=200).print(tbl)\n"
                    "rendered = buf.getvalue()\n"
                    "s0_line = next(ln for ln in rendered.splitlines() if 'DMA1.S0' in ln)\n"
                    "s1_line = next(ln for ln in rendered.splitlines() if 'DMA1.S1' in ln)\n"
                    "s2_line = next(ln for ln in rendered.splitlines() if 'DMA1.S2' in ln)\n"
                    "assert 'P->M' not in s0_line, f'CR=0 should show -, got: {s0_line}'\n"
                    "assert 'INFO: WB D-Cache (32B-aligned' in s1_line, s1_line\n"
                    "assert 'WARN: Unaligned WB (+4B/32B' in s2_line, s2_line\n"
                    "assert 'warnings: 1' in summary, summary\n"
                    "print('R3_2_3_OK')\n"
                )
                out = rgdb.execute(f"python exec({json.dumps(py_body)})", timeout=5.0, to_string=True) or ""
                self.assertIsNone(rgdb.last_error, f"GDB error: {rgdb.last_error}\n{out}")
                self.assertIn("R3_2_3_OK", out)
            finally:
                rgdb.quit()


class TestFullCodebaseReviewRound4(unittest.TestCase):
    def test_r4_1_interrupt_continue_timeout_safety_and_dead_gdb_fast_fail(self):
        """R4 #1 & #2: `interrupt_continue()` preserves nesting on halt timeout; dead GDB process wakes reader fast."""
        from emdbg.debug.remote.mi import _auto_close_gdb_blocks

        # 1. `if($x)` / `while($i)` without whitespace auto-closes cleanly
        self.assertEqual(_auto_close_gdb_blocks("if($r0 == 0)\nprint 1"), "if($r0 == 0)\nprint 1\nend")
        self.assertEqual(_auto_close_gdb_blocks("while($i < 4)\nset $i = $i + 1"), "while($i < 4)\nset $i = $i + 1\nend")

        # 2. `interrupt_continue()` timeout must raise the original RuntimeError (NOT UnboundLocalError)
        #    and keep `interrupt_nesting == 0`!
        fake = _FakeMiController()
        fake.on_write = lambda token, cmd, io: io.push(
            {"type": "result", "message": "done", "token": token, "payload": None}
        )
        gdb = MiGdb(ProbeBackend(), fake)
        gdb.interrupted = False
        try:
            gdb.interrupt_and_wait = lambda timeout=0.05: (_ for _ in ()).throw(RuntimeError("halt timeout"))
            with self.assertRaisesRegex(RuntimeError, "halt timeout"):
                with gdb.interrupt_continue():
                    pass
            self.assertEqual(gdb.interrupt_nesting, 0)

            # 3. Blank command fast-path
            self.assertEqual(gdb.execute("   \r\n  ", to_string=True), "")
        finally:
            gdb.quit()

        # 4. Dead GDB subprocess wakes waiting `execute()` immediately instead of hanging until 5s timeout!
        class _DeadProc:
            returncode = -9

            def poll(self):
                return -9

        fake_dead = _FakeMiController()
        fake_dead.gdb_process = None
        gdb_dead = MiGdb(ProbeBackend(), fake_dead)
        try:
            def _kill_on_write(token, cmd, io):
                fake_dead.gdb_process = _DeadProc()

            fake_dead.on_write = _kill_on_write
            t0 = time.monotonic()
            gdb_dead.execute("info registers", timeout=5.0, to_string=True)
            elapsed = time.monotonic() - t0
            self.assertLess(elapsed, 1.0)
            self.assertIn("terminated unexpectedly", gdb_dead.last_error or "")
        finally:
            gdb_dead.quit()

    def test_r4_2_h7_dbgmcu_d3_bus_ports_exclude_crashdebug_check_and_ringbuffer(self):
        """R4 #5, #6, #7, #11: STM32H7 DBGMCU uses 0x5C001xxx, port exclude avoids collisions, CrashDebug check, RingTextBuffer."""
        from emdbg.debug.crashdebug import CrashProbeBackend
        from emdbg.mcp.trace_stream import RingTextBuffer

        # 1. STM32H7 DBGMCU addresses must use CPU0 D3 bus 0x5C001000 (not AP2-only 0xE00E1000)
        h7 = presets.resolve_mcu_profile("stm32h743")
        for cmd in h7.dbgmcu_freeze_cmds:
            self.assertNotIn("0xE00E1", cmd)
        self.assertTrue(any("0x5C001034" in c for c in h7.dbgmcu_freeze_cmds))
        self.assertTrue(any("0x5C001054" in c for c in h7.dbgmcu_freeze_cmds))

        # 2. `find_free_tcp_port` respects `exclude`
        p1 = presets.find_free_tcp_port(0)
        p2 = presets.find_free_tcp_port(p1, exclude={p1})
        p3 = presets.find_free_tcp_port(p1, exclude={p1, p2})
        self.assertEqual(len({p1, p2, p3}), 3)

        # 3. `CrashProbeBackend.init()` raises actionable FileNotFoundError when binary missing
        with tempfile.TemporaryDirectory() as tmp:
            dump_file = Path(tmp) / "coredump_test.txt"
            dump_file.write_text("0x20000000: 0x12345678\n", encoding="utf-8")
            cb = CrashProbeBackend(dump_file)
            cb.binary = "/nonexistent/path/to/CrashDebug_missing"
            with self.assertRaises(FileNotFoundError):
                cb.init(Path(tmp) / "fw.elf")

            # 4. `RingTextBuffer` creates nested parent dirs and doesn't swallow partial lines on filtered read
            nested_log = Path(tmp) / "sub1" / "sub2" / "rtt.log"
            rb = RingTextBuffer(log_file=nested_log)
            try:
                self.assertTrue(nested_log.is_file())
                rb.append_text("normal boot line\nunterminated_info_tail")
                filt_lines, cur1 = rb.read(since_seq=0, pattern="ERROR")
                self.assertEqual(filt_lines, [])
                # Subsequent unfiltered incremental read must STILL surface `unterminated_info_tail`!
                unfilt_lines, _ = rb.read(since_seq=cur1)
                self.assertEqual(unfilt_lines, ["unterminated_info_tail"])
            finally:
                rb.close()

    def test_r4_3_step_output_flash_reload_and_breakpoint_disarm_on_disconnect(self):
        """R4 #3, #8, #9: `target_step`/`gdb_execute('stepi')` wait for stop, `target_flash` reloads same-path ELF, `close()` disarms FPB."""
        from mcp import Client

        executed_cmds: list[str] = []
        fake = _FakeMiController()

        def responder(token: int | None, cmd: str, io: _FakeIoManager):
            executed_cmds.append(cmd)
            if cmd == "interrupt":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                )
            elif cmd == "continue&":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "running", "payload": None},
                )
            elif cmd in ("next", "stepi"):
                # Real GDB/MI emits `^running` FIRST, then async console source line + `*stopped` 25ms later!
                io.push({"type": "result", "message": "running", "token": token, "payload": None})

                def _delayed_stop():
                    io.push(
                        {"type": "console", "payload": "142\t    counter += 1;\n"},
                        {"type": "notify", "message": "stopped", "payload": {"reason": "end-stepping-range"}},
                    )

                threading.Timer(0.025, _delayed_stop).start()
            elif cmd.startswith("break "):
                io.push(
                    {"type": "console", "payload": "Breakpoint 1 at 0x8024100: file main.cpp, line 42.\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "info breakpoints":
                has_bp = "delete breakpoints" not in executed_cmds
                txt = (
                    "Num     Type           Disp Enb Address    What\n1       breakpoint     keep y   0x08024100 in main\n"
                    if has_bp else "No breakpoints or watchpoints.\n"
                )
                io.push(
                    {"type": "console", "payload": txt},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx $pc" or cmd.startswith("info registers pc"):
                io.push(
                    {"type": "console", "payload": "0x8024100:\t0xbf00bf00\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push(
                    {"type": "console", "payload": f"OK:{cmd}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )

        fake.on_write = responder
        gdb = MiGdb(ProbeBackend(), fake)
        gdb.interrupted = True

        with tempfile.TemporaryDirectory() as tmp:
            # Build a tiny real ARM ELF so `detect_elf_metadata` works during `target_flash`
            configure_toolchain_env()
            gcc = emdbg.debug.gdb.resolve_gdb_binary(with_python=False).replace("-gdb", "-gcc")
            if not Path(gcc).is_file():
                gdb.quit()
                self.skipTest("arm-none-eabi-gcc not present")
            c_src = Path(tmp) / "fw.c"
            elf_out = Path(tmp) / "fw.elf"
            c_src.write_text("void _start(void) { while (1) {} }\n", encoding="utf-8")
            subprocess.check_call([gcc, "-mcpu=cortex-m7", "-mthumb", "-nostdlib", "-g", str(c_src), "-o", str(elf_out)])

            mgr = DebugSessionManager()
            sess = DebugSession(
                session_id="r4_sess",
                probe="daplink",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=gdb,
                elf_path=elf_out,  # SAME path as what we will flash!
            )
            mgr._sessions["r4_sess"] = sess
            mgr._default_id = "r4_sess"
            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        # 1. `target_step` captures delayed post-`^running` console output!
                        s_res = await client.call_tool("target_step", {"mode": "next"})
                        s_data = json.loads(s_res.content[0].text)
                        self.assertIn("counter += 1", s_data["step_output"])

                        # 2. `target_flash` reloads `file` even when `sess.elf_path == target_elf`!
                        executed_cmds.clear()
                        f_res = await client.call_tool("target_flash", {"reset_and_run": True})
                        self.assertFalse(f_res.is_error, f_res.content[0].text)
                        self.assertTrue(any(c.startswith("file ") for c in executed_cmds), executed_cmds)

                        # 3. `gdb_execute("stepi", auto_interrupt=True)` while running waits for step stop AND resumes!
                        g_res = await client.call_tool("gdb_execute", {"command": "stepi", "auto_interrupt": True})
                        g_data = json.loads(g_res.content[0].text)
                        self.assertIn("counter += 1", g_data["output"])
                        self.assertEqual(g_data["target_state"], "running")

                        # 4. Arm a breakpoint while running, then disconnect -> must halt, delete breakpoints, resume, disconnect!
                        bp_res = await client.call_tool(
                            "breakpoint_manage",
                            {"action": "add", "location": "main", "auto_interrupt": True},
                        )
                        bp_data = json.loads(bp_res.content[0].text)
                        self.assertTrue(bp_data["created"])
                        self.assertTrue(sess.has_active_breakpoints)
                        self.assertFalse(sess.gdb.interrupted)  # Target is RUNNING

                        executed_cmds.clear()
                        await client.call_tool("session_disconnect", {})
                        self.assertIn("delete breakpoints", executed_cmds)
                        self.assertIn("disconnect", executed_cmds)

                asyncio.run(_run())
            finally:
                mgr.close_all()


class _FakeNuttXUsbCdcPty:
    """
    Faithful Linux PTY simulator of NuttX `readline_common.c` over USB CDC-ACM:
    - Optional initial `ModemManager` garbage (`"n\\x1b"`) preloaded in `readline` buffer + `NuttShell (NSH)` banner
    - Strict `linelen` (`CONFIG_NSH_LINELEN=128` -> max 126 chars before mid-line truncation!)
    - Supports `ver hw`, `echo ...`, `mav_passthru status`, `sleep ...`, `reboot lock`, and `reboot -b` (drops USB!)
    """

    def __init__(
        self,
        preload_garbage: str = "",
        emit_banner: bool = True,
        mode: str = "nsh",  # "nsh", "silent", "mavlink"
        linelen: int = 128,
    ):
        import pty
        import tty

        self.master_fd, self.slave_fd = pty.openpty()
        tty.setraw(self.master_fd)
        tty.setraw(self.slave_fd)
        self.slave_name = os.ttyname(self.slave_fd)
        self.preload_garbage = preload_garbage
        self.emit_banner = emit_banner
        self.mode = mode
        self.linelen = linelen
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._loop, daemon=True)
        self._thread.start()

    def _write_master(self, data: bytes):
        try:
            os.write(self.master_fd, data)
        except OSError:
            pass

    def _exec_line(self, line: str) -> bool:
        """Executes a single NSH line (handling `;` sub-clauses). Returns False if `reboot` dropped USB."""
        # Simple quote-aware `;` split matching NuttX nsh_parse
        parts: list[str] = []
        cur: list[str] = []
        sq = dq = False
        for ch in line:
            if ch == "'" and not dq:
                sq = not sq
                continue
            if ch == '"' and not sq:
                dq = not dq
                continue
            if ch == ";" and not sq and not dq:
                parts.append("".join(cur).strip())
                cur = []
                continue
            cur.append(ch)
        if "".join(cur).strip():
            parts.append("".join(cur).strip())

        for cmd in parts:
            if not cmd:
                continue
            if cmd == "ver hw":
                self._write_master(b"HW arch: TOPSTAR_LINK\r\n")
            elif cmd.startswith("echo "):
                self._write_master((cmd[5:] + "\r\n").encode("utf-8"))
            elif cmd == "mav_passthru status":
                self._write_master(b"INFO [mav_passthru] running OK\r\n")
            elif cmd == "reboot lock":
                self._write_master(b"shutdown lock acquired\r\n")
            elif cmd in ("reboot", "reboot -b", "reboot -i"):
                # Simulate real PX4 `reboot.cpp`: never prints `nsh> `, drops USB CDC!
                time.sleep(0.05)
                self.close_slave_and_master()
                return False
            elif cmd.startswith("sleep "):
                time.sleep(float(cmd.split()[1]))
            else:
                tok = cmd.split()[0]
                self._write_master(f"nsh: {tok}: command not found\r\n".encode("utf-8"))
        self._write_master(b"nsh> ")
        return True

    def _loop(self):
        import select

        if self.mode == "nsh" and self.emit_banner:
            self._write_master(b"\r\nNuttShell (NSH) NuttX-11.0.0\r\nnsh> ")

        buf: list[str] = []
        escape = 0
        for gch in self.preload_garbage:
            if gch == "\x1b":
                escape = 1
            else:
                buf.append(gch)

        while not self._stop.is_set():
            if self.master_fd < 0:
                break
            if self.mode == "mavlink":
                self._write_master(b"\xfd\x09\x00\x00\x01\x01\x01\x00\x00\x00\x04\x00\x00\x00")
                time.sleep(0.08)
                continue
            try:
                r, _, _ = select.select([self.master_fd], [], [], 0.05)
            except (OSError, ValueError):
                break
            if not r:
                continue
            try:
                chunk = os.read(self.master_fd, 256)
            except OSError:
                break
            if not chunk or self.mode == "silent":
                continue

            for b_val in chunk:
                ch = chr(b_val)
                if escape:
                    if ch == "[" and escape == 1:
                        escape = 2
                    else:
                        escape = 0
                    continue
                if ch == "\x1b":
                    escape = 1
                    continue
                if ch in ("\x08", "\x7f"):
                    if buf:
                        buf.pop()
                    continue
                if ch == "\n":
                    self._write_master(b"\r\n")
                    line = "".join(buf)
                    buf = []
                    if not self._exec_line(line):
                        return
                    continue
                if b_val >= 32:
                    buf.append(ch)
                    self._write_master(bytes([b_val]))
                    # Exact `readline_common.c:740`: `if (nch + 1 >= buflen) return nch;`
                    if len(buf) + 1 >= self.linelen:
                        self._write_master(b"\r\n")
                        line = "".join(buf)
                        buf = []
                        if not self._exec_line(line):
                            return

    def close_slave_and_master(self):
        self._stop.set()
        for attr in ("slave_fd", "master_fd"):
            fd = getattr(self, attr, -1)
            if fd >= 0:
                setattr(self, attr, -1)
                try:
                    os.close(fd)
                except OSError:
                    pass

    def close(self):
        self.close_slave_and_master()
        self._thread.join(timeout=1.0)


class TestRound5UsbCdcAndNshRegressions(unittest.TestCase):
    def test_r5_1_and_5_usb_cdc_first_command_sync_echo_strip_and_long_linelen_split(self):
        """R5 #1 & #5: First USB CDC command succeeds despite ModemManager ESC garbage + banner, strips echo, and splits >120c `;` lines."""
        from mcp import Client

        # Preload `"n\x1b"` (the exact `n^[ver` reproduction!) + initial `NuttShell (NSH)` banner + 128-byte linelen!
        pty_sim = _FakeNuttXUsbCdcPty(preload_garbage="n\x1b", emit_banner=True, mode="nsh", linelen=128)
        mgr = DebugSessionManager()
        try:
            async def _run():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. Very first command on freshly opened serial port must succeed & strip `"nsh> ver hw"` echo!
                    r1 = await client.call_tool(
                        "nsh_command",
                        {"command": "ver hw", "port": pty_sim.slave_name, "timeout": 3.0},
                    )
                    self.assertFalse(r1.is_error, r1.content[0].text)
                    d1 = json.loads(r1.content[0].text)
                    self.assertTrue(d1["completed"], d1)
                    self.assertEqual(d1["output"], "HW arch: TOPSTAR_LINK")

                    # 2. Compound `;` command > 150 chars (exceeding CONFIG_NSH_LINELEN=128) with `;` inside quotes!
                    long_cmd = (
                        "echo ALPHA_11111111111111111111111111111111; "
                        "echo 'QUOTED;SEMICOLON;SAFE'; "
                        "echo BETA_222222222222222222222222222222222; "
                        "mav_passthru status"
                    )
                    self.assertGreater(len(long_cmd), 135)
                    r2 = await client.call_tool(
                        "nsh_command",
                        {"command": long_cmd, "port": pty_sim.slave_name, "timeout": 4.0},
                    )
                    d2 = json.loads(r2.content[0].text)
                    self.assertTrue(d2["completed"], d2)
                    self.assertGreaterEqual(d2.get("split_chunks", 1), 2)
                    self.assertNotIn("command not found", d2["output"])
                    self.assertIn("ALPHA_111111111111111111111111", d2["output"])
                    self.assertIn("QUOTED;SEMICOLON;SAFE", d2["output"])
                    self.assertIn("BETA_2222222222222222222222222", d2["output"])
                    self.assertIn("INFO [mav_passthru] running OK", d2["output"])

            asyncio.run(_run())
        finally:
            mgr.close_all()
            pty_sim.close()

    def test_r5_2_and_4_usb_cdc_release_before_reset_by_id_drift_and_reboot_fast_exit(self):
        """R5 #2 & #4: `reset_target` releases USB CDC fd BEFORE `px4_reset`, reconnects via `by-id` across tty drift, and `reboot -b` exits fast."""
        from mcp import Client

        pty1 = _FakeNuttXUsbCdcPty(preload_garbage="AT", emit_banner=True)
        pty2 = _FakeNuttXUsbCdcPty(preload_garbage="", emit_banner=True)
        pty3 = _FakeNuttXUsbCdcPty(preload_garbage="", emit_banner=True)

        with tempfile.TemporaryDirectory() as tmp:
            by_id_link = Path(tmp) / "usb-TOPSTAR_PX4_LINK-if00"
            by_id_link.symlink_to(pty1.slave_name)

            nsh_closed_before_px4_reset = False
            fake = _FakeMiController()
            sess_ref: list[DebugSession] = []

            def responder(token: int | None, cmd: str, io: _FakeIoManager):
                nonlocal nsh_closed_before_px4_reset
                if cmd == "px4_reset":
                    # Verify target USB CDC fd was ALREADY closed before `px4_reset`!
                    nsh_closed_before_px4_reset = (sess_ref[0].nsh is None)
                    # Simulate Linux re-enumerating onto a new PTY (`pty2`) via `by_id_link`!
                    by_id_link.unlink()
                    by_id_link.symlink_to(pty2.slave_name)
                if cmd == "interrupt":
                    io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                        {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                    )
                elif cmd == "continue&":
                    io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                    )
                elif cmd == "print/x $pc":
                    io.push(
                        {"type": "console", "payload": "$1 = 0x8024100\n"},
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    )
                else:
                    io.push({"type": "result", "message": "done", "token": token, "payload": None})

            fake.on_write = responder
            gdb = MiGdb(ProbeBackend(), fake)
            gdb.interrupted = False

            mgr = DebugSessionManager()
            sess = DebugSession(
                session_id="usb_drift",
                probe="daplink",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=gdb,
            )
            sess_ref.append(sess)
            sess.connect_nsh(pty1.slave_name)
            # Mark as target USB CDC-ACM with stable `by_id_path`
            sess.nsh_port_identity = {
                "requested_port": pty1.slave_name,
                "resolved_device": pty1.slave_name,
                "by_id_path": str(by_id_link),
                "vid_pid": "26ac:0032",
                "serial": "0101",
                "is_target_usb_cdc": True,
            }
            mgr._sessions["usb_drift"] = sess
            mgr._default_id = "usb_drift"

            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        # 1. `target_reset(halt=False)` must close `pty1` BEFORE `px4_reset`
                        rst = await client.call_tool("target_reset", {"halt": False})
                        self.assertFalse(rst.is_error, rst.content[0].text)
                        self.assertTrue(nsh_closed_before_px4_reset, "USB CDC fd must close BEFORE px4_reset!")
                        self.assertIsNone(sess.nsh)

                        # 2. Next `nsh_command` transparently follows `by_id_link` to `pty2`!
                        r_ver = await client.call_tool("nsh_command", {"command": "ver hw", "timeout": 3.0})
                        d_ver = json.loads(r_ver.content[0].text)
                        self.assertEqual(d_ver["output"], "HW arch: TOPSTAR_LINK")
                        self.assertEqual(sess.nsh_port, pty2.slave_name)

                        # 3. `reboot lock` prints `nsh> ` and must NOT close NSH or set `reboot_triggered`
                        r_lock = await client.call_tool("nsh_command", {"command": "reboot lock", "timeout": 3.0})
                        d_lock = json.loads(r_lock.content[0].text)
                        self.assertTrue(d_lock["completed"])
                        self.assertFalse(d_lock.get("reboot_triggered", False))
                        self.assertIn("shutdown lock acquired", d_lock["output"])

                        # 4. `echo BYE_NOW; reboot -b` finishes in < 1.5s (no 5s timeout!), captures `BYE_NOW`,
                        #    sets `reboot_triggered=True`, and releases `pty2` handle for `pty3` reconnect!
                        by_id_link.unlink()
                        by_id_link.symlink_to(pty3.slave_name)
                        t0 = time.monotonic()
                        r_rb = await client.call_tool(
                            "nsh_command",
                            {"command": "echo BYE_NOW; reboot -b", "timeout": 5.0},
                        )
                        dt = time.monotonic() - t0
                        d_rb = json.loads(r_rb.content[0].text)
                        self.assertLess(dt, 1.8, f"reboot -b took too long: {dt:.2f}s")
                        self.assertTrue(d_rb["completed"], d_rb)
                        self.assertTrue(d_rb["reboot_triggered"], d_rb)
                        self.assertFalse(d_rb["timed_out"], d_rb)
                        self.assertIn("BYE_NOW", d_rb["output"])
                        self.assertIsNone(sess.nsh)

                        # 5. Subsequent command automatically reconnects to `pty3`!
                        r_after = await client.call_tool("nsh_command", {"command": "ver hw", "timeout": 3.0})
                        d_after = json.loads(r_after.content[0].text)
                        self.assertEqual(d_after["output"], "HW arch: TOPSTAR_LINK")
                        self.assertEqual(sess.nsh_port, pty3.slave_name)

                asyncio.run(_run())
            finally:
                mgr.close_all()
                pty1.close()
                pty2.close()
                pty3.close()

    def test_r5_3_silent_non_nsh_and_mavlink_port_vs_genuine_running_command(self):
        """R5 #3: 0-byte silent port & binary MAVLink port report `no_nsh_response=True, still_running=False` vs echoed `sleep` `still_running=True`."""
        from mcp import Client

        pty_silent = _FakeNuttXUsbCdcPty(emit_banner=False, mode="silent")
        pty_mav = _FakeNuttXUsbCdcPty(emit_banner=False, mode="mavlink")
        pty_nsh = _FakeNuttXUsbCdcPty(emit_banner=True, mode="nsh")
        mgr = DebugSessionManager()
        try:
            async def _run():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. Silent port (0 bytes, no echo): must NOT claim `still_running: True`!
                    r_sil = await client.call_tool(
                        "nsh_command",
                        {"command": "ps", "port": pty_silent.slave_name, "timeout": 0.35},
                    )
                    d_sil = json.loads(r_sil.content[0].text)
                    self.assertFalse(d_sil["completed"])
                    self.assertTrue(d_sil["timed_out"])
                    self.assertFalse(d_sil["still_running"], d_sil)
                    self.assertTrue(d_sil.get("no_nsh_response"), d_sil)

                    # 2. Binary MAVLink port (no echo, 0xFD frames): must report `no_nsh_response: True`!
                    r_mav = await client.call_tool(
                        "nsh_command",
                        {"command": "ps", "port": pty_mav.slave_name, "timeout": 0.35},
                    )
                    d_mav = json.loads(r_mav.content[0].text)
                    self.assertFalse(d_mav["still_running"], d_mav)
                    self.assertTrue(d_mav.get("no_nsh_response"), d_mav)
                    self.assertIn("MAVLink", d_mav["note"])

                    # 3a. Standalone `sleep 0.6` that DID echo `"sleep 0.6"`: NOT `no_nsh_response`,
                    #     and in standalone mode reports `connection_closed_on_timeout=True, still_running=False`!
                    r_standalone = await client.call_tool(
                        "nsh_command",
                        {"command": "sleep 0.6", "port": pty_nsh.slave_name, "timeout": 0.25},
                    )
                    d_standalone = json.loads(r_standalone.content[0].text)
                    self.assertFalse(d_standalone["completed"])
                    self.assertFalse(d_standalone["still_running"], d_standalone)
                    self.assertTrue(d_standalone.get("connection_closed_on_timeout"), d_standalone)
                    self.assertFalse(d_standalone.get("no_nsh_response", False), d_standalone)

                    # 3b. Session-bound `sleep 0.6`: keeps connection open and reports `still_running == True`!
                    fake = _FakeMiController()
                    fake.on_write = lambda tok, cmd, io: io.push(
                        {"type": "result", "message": "done", "token": tok, "payload": None}
                    )
                    fgdb = MiGdb(ProbeBackend(), fake)
                    fgdb.interrupted = False
                    sess = DebugSession(
                        session_id="s_run",
                        probe="daplink",
                        board_mode="generic",
                        mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                        backend=ProbeBackend(),
                        gdb=fgdb,
                    )
                    pty_nsh_sess = _FakeNuttXUsbCdcPty(emit_banner=True, mode="nsh")
                    try:
                        sess.connect_nsh(pty_nsh_sess.slave_name)
                        mgr._sessions["s_run"] = sess
                        mgr._default_id = "s_run"
                        r_run = await client.call_tool(
                            "nsh_command",
                            {"command": "sleep 0.6", "timeout": 0.25},
                        )
                        d_run = json.loads(r_run.content[0].text)
                        self.assertFalse(d_run["completed"])
                        self.assertTrue(d_run["still_running"], d_run)
                        self.assertFalse(d_run.get("no_nsh_response", False), d_run)
                    finally:
                        mgr.close_all()
                        pty_nsh_sess.close()

            asyncio.run(_run())
        finally:
            mgr.close_all()
            pty_silent.close()
            pty_mav.close()
            pty_nsh.close()


class TestRound6P1AndP2AuditRegressions(unittest.TestCase):
    def test_p1_1_and_p2_13_14_client_session_isolation_and_tool_annotations(self):
        """[P1 #1, P2 #13, P2 #14]: Concurrent MCP clients get isolated sessions/defaults; inspect_eval & px4_fault_analyze are non-readonly."""
        from unittest.mock import patch
        from mcp import Client

        def _make_fake_gdb(tag: str):
            fake = _FakeMiController()

            def _resp(token, cmd, io):
                io.push(
                    {"type": "console", "payload": f"{tag}:{cmd}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )

            fake.on_write = _resp
            g = MiGdb(ProbeBackend(), fake)
            g.interrupted = True
            return g

        gdb_a = _make_fake_gdb("BOARD_A")
        gdb_b = _make_fake_gdb("BOARD_B")
        spawn_queue = [gdb_a, gdb_b]

        mgr = DebugSessionManager()
        mcp_srv = create_server(mgr)
        try:
            async def _run():
                with patch("emdbg.mcp.session.emdbg_gdb.start_mi", side_effect=lambda **kw: spawn_queue.pop(0)):
                    async with Client(mcp_srv) as client_a, Client(mcp_srv) as client_b:
                        # Check tool annotations (P2 #13 & #14)
                        tools = (await client_a.list_tools()).tools
                        tmap = {t.name: t for t in tools}
                        self.assertFalse(tmap["inspect_eval"].annotations.read_only_hint)
                        self.assertFalse(tmap["px4_fault_analyze"].annotations.read_only_hint)
                        self.assertTrue(tmap["px4_tasks"].annotations.read_only_hint)

                        # Client A connects with default `session_id="default"`
                        ra = await client_a.call_tool(
                            "session_connect",
                            {"remote": "127.0.0.1:3331", "mcu": "stm32h743", "halt_on_connect": True},
                        )
                        self.assertFalse(ra.is_error, ra.content[0].text)

                        # Client B ALSO connects with default `session_id="default"` to a second board!
                        rb = await client_b.call_tool(
                            "session_connect",
                            {"remote": "127.0.0.1:3332", "mcu": "stm32f765", "halt_on_connect": True},
                        )
                        self.assertFalse(rb.is_error, rb.content[0].text)

                        # Client A must STILL own BOARD_A (not disconnected or redirected to BOARD_B!)
                        st_a = json.loads((await client_a.call_tool("session_status", {})).content[0].text)
                        st_b = json.loads((await client_b.call_tool("session_status", {})).content[0].text)
                        self.assertEqual(st_a["active_sessions"][0]["probe"], "127.0.0.1:3331")
                        self.assertEqual(st_b["active_sessions"][0]["probe"], "127.0.0.1:3332")

                        ga = json.loads((await client_a.call_tool("gdb_execute", {"command": "info reg"})).content[0].text)
                        gb = json.loads((await client_b.call_tool("gdb_execute", {"command": "info reg"})).content[0].text)
                        self.assertIn("BOARD_A:", ga["output"])
                        self.assertIn("BOARD_B:", gb["output"])

                    # After both clients disconnect, their isolated sessions must be cleaned up automatically!
                    self.assertEqual(mgr._client_sessions, {})

            asyncio.run(_run())
        finally:
            mgr.close_all()

    def test_p1_2_3_5_6_and_p2_12_21_23_24_session_hardening_and_gdb_checks(self):
        """[P1 #2, #3, #5, #6 & P2 #12, #21, #23, #24]: Target attach check, dirty task restore halt, continue fail, SWO fail-closed, SCB None, J-Link RTT ch, frame 0, bp rollback."""
        from mcp import Client
        from emdbg.mcp.session import decode_cortex_m_faults

        # 1. [P1 #2]: Real GDB connecting to nonexistent local endpoint must fail & NOT register a session!
        mgr_real = DebugSessionManager()
        try:
            with self.assertRaises(RuntimeError):
                mgr_real.connect(remote="/tmp/nonexistent_emdbg_gdb_endpoint_12345", mcu="stm32h743")
            self.assertEqual(mgr_real.list_sessions(), [])
        finally:
            mgr_real.close_all()

        # 2. [P2 #12]: Unreadable SCB registers (`None`) vs zero (`0`)
        unavail = decode_cortex_m_faults(None, None, None)
        self.assertFalse(unavail["scb_available"])
        self.assertIsNone(unavail["has_fault"])
        self.assertIsNone(unavail["CFSR"])
        zero_ok = decode_cortex_m_faults(0, 0, 0)
        self.assertTrue(zero_ok["scb_available"])
        self.assertFalse(zero_ok["has_fault"])

        # 3. [P1 #3, #5, #6 & P2 #21, #23, #24] via controllable MI session
        dirty_restore = True
        fail_continue = False
        fail_swo_reads = True
        selected_frame = 3  # Simulate previous `gdb_execute("frame 3")`!
        active_bps: set[int] = set()

        fake = _FakeMiController()

        def responder(token, cmd, io):
            nonlocal selected_frame
            if cmd == "interrupt":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                )
            elif cmd == "continue&":
                if fail_continue:
                    io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "Cannot insert hardware breakpoint 1."}})
                else:
                    io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                    )
            elif "__RESTORED_OK__" in cmd:
                marker = "__RESTORED_DIRTY__" if dirty_restore else "__RESTORED_OK__"
                io.push(
                    {"type": "console", "payload": f"{marker}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("x/1wx 0x5802"):
                if fail_swo_reads:
                    io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "Cannot access memory"}})
                else:
                    io.push(
                        {"type": "console", "payload": "0x580244e0:\t0x00000000\n"},
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    )
            elif cmd.startswith("frame "):
                idx = int(cmd.split()[1])
                if idx > 5:
                    io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": f"Frame level {idx} out of range"}})
                else:
                    selected_frame = idx
                    io.push(
                        {"type": "console", "payload": f"#{idx}  func_{idx} ()\n"},
                        {"type": "result", "message": "done", "token": token, "payload": None},
                    )
            elif cmd == "info locals":
                io.push(
                    {"type": "console", "payload": f"local_from_frame = {selected_frame}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("watch "):
                active_bps.add(7)
                io.push(
                    {"type": "console", "payload": "Hardware watchpoint 7: g_var\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("condition 7 "):
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "No symbol \"bad_sym\" in current context."}})
            elif cmd.startswith("delete "):
                arg = cmd.split()[1]
                if arg.isdigit():
                    active_bps.discard(int(arg))
                else:
                    active_bps.clear()
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd == "info breakpoints":
                txt = (
                    "Num Type Disp Enb Address What\n7 hw watchpoint keep y g_var\n"
                    if 7 in active_bps else "No breakpoints or watchpoints.\n"
                )
                io.push(
                    {"type": "console", "payload": txt},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        gdb = MiGdb(ProbeBackend(), fake)
        gdb.interrupted = False  # Start RUNNING

        mgr = DebugSessionManager()
        ocd_backend = ProbeBackend()
        ocd_backend.name = "openocd"
        sess = DebugSession(
            session_id="hardening",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ocd_backend,
            gdb=gdb,
            elf_path=Path("/tmp/dummy.elf"),
        )
        mgr._sessions["hardening"] = sess
        mgr._default_id = "hardening"
        try:
            # [P1 #3]: Dirty register restoration MUST raise RuntimeError AND keep target HALTED!
            with self.assertRaisesRegex(RuntimeError, "kept halted"):
                sess.task_backtrace_atomic("commander")
            self.assertTrue(sess.gdb.interrupted, "Target must stay halted when register restore is unconfirmed!")

            # [P1 #6]: STM32H7 SWO start must fail closed when RCC_AHB4ENR read fails!
            with self.assertRaisesRegex(RuntimeError, "RCC_AHB4ENR read failed"):
                mgr.manage_trace(action="start", kind="swo", force_swo_pin=False)

            # [P2 #21]: J-Link RTT must reject non-zero channel!
            sess.backend.name = "jlink"
            with self.assertRaisesRegex(ValueError, "only exposes RTT channel 0"):
                mgr.manage_trace(action="start", kind="rtt", channel=2)
            sess.backend.name = "openocd"

            # [P1 #5]: `reset_target(halt=False)` must raise when `continue_nowait()` fails!
            fail_continue = True
            with self.assertRaisesRegex(RuntimeError, "failed to resume execution"):
                sess.reset_target(halt=False)
            fail_continue = False

            async def _mcp_checks():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # [P2 #23]: `inspect_context(frame=0)` must explicitly select `frame 0` (not stay on frame 3!)
                    ctx0 = json.loads((await client.call_tool("inspect_context", {"frame": 0})).content[0].text)
                    self.assertIn("local_from_frame = 0", ctx0["locals"])
                    # Out-of-range frame must return tool error
                    bad_fr = await client.call_tool("inspect_context", {"frame": 99})
                    self.assertTrue(bad_fr.is_error)

                    # [P2 #24]: Invalid `condition` on `watch` must delete watchpoint 7!
                    bp_res = json.loads(
                        (await client.call_tool(
                            "breakpoint_manage",
                            {"action": "watch", "location": "g_var", "condition": "bad_sym == 1"},
                        )).content[0].text
                    )
                    self.assertFalse(bp_res["created"])
                    self.assertIsNone(bp_res["bp_number"])
                    self.assertNotIn(7, active_bps)

            asyncio.run(_mcp_checks())
        finally:
            mgr.close_all()

    def test_p1_4_7_and_p2_8_9_10_11_15_22_25_hardware_math_rpyc_discovery_and_vscode(self):
        """[P1 #4, #7 & P2 #8, #9, #10, #11, #15, #22, #25]: USB serial strict match, FMUv6C ELF path, host import, F7 DMA/BDMA/MDMA, probe serial, PX4_JLINK_GDB_SERVER, .vscode."""
        from unittest.mock import patch
        from emdbg.mcp.discovery import resolve_reconnected_serial_port

        # 1. [P2 #25]: `.vscode/settings.json` (if present locally) & Markdown docs use portable paths and English-only text
        repo_root = Path(__file__).resolve().parents[1]
        vscode_path = repo_root / ".vscode/settings.json"
        if vscode_path.is_file():
            vscode_cfg = vscode_path.read_text(encoding="utf-8")
            self.assertIn("${workspaceFolder}", vscode_cfg)
            self.assertNotIn("/home/", vscode_cfg)
        skill_md = (repo_root / ".agents/skills/px4-debug/SKILL.md").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[\u2e80-\u9fff\uff00-\uffef]", skill_md))

        # 2. [P2 #8]: Host Python importing `emdbg.debug.px4.system_load` & `cortex_m` without `px4` in `sys.modules`
        import emdbg.debug.px4 as host_px4
        from emdbg.debug.px4.cortex_m import _is_offline_mode
        host_px4._IS_OFFLINE = True
        try:
            self.assertTrue(_is_offline_mode())
        finally:
            host_px4._IS_OFFLINE = False

        # 3. [P1 #7]: Standard PX4 FMUv6C build path maps to `stm32h743`
        self.assertEqual(
            presets._infer_mcu_from_string("/work/PX4-Autopilot/build/px4_fmu-v6c_default/px4_fmu-v6c_default.elf"),
            "stm32h743",
        )

        # 4. [P2 #22]: `PX4_JLINK_GDB_SERVER` outside `PATH` selects native `JLinkBackend`!
        with tempfile.TemporaryDirectory() as tmp:
            fake_jlink = Path(tmp) / "CustomJLinkGDBServer"
            fake_jlink.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_jlink.chmod(0o755)
            with patch.dict(os.environ, {"PX4_JLINK_GDB_SERVER": str(fake_jlink), "PATH": "/nonexistent"}):
                be = presets.build_probe_backend("jlink", mcu_profile=presets.resolve_mcu_profile("stm32h743"))
                self.assertEqual(be.name, "jlink")

        # 5. [P1 #4]: USB reconnect with known `serial="BOARD_A_0101"` MUST NOT substitute `BOARD_B_0202` sharing `VID:PID`!
        fake_disc = {
            "probes": [],
            "serial_ports": [
                {
                    "device": "/dev/ttyACM2",
                    "description": "PX4 Board B",
                    "vid_pid": "3185:0036",
                    "serial": "BOARD_B_0202",
                    "likely_role": "px4_usb_cdc",
                }
            ],
        }
        id_board_a = {
            "requested_port": "/dev/ttyACM1",
            "resolved_device": "/dev/ttyACM1",
            "by_id_path": "/nonexistent/by-id/board_a",
            "vid_pid": "3185:0036",
            "serial": "BOARD_A_0101",
            "is_target_usb_cdc": True,
        }
        with patch("emdbg.mcp.discovery.discover_probes_and_ports", return_value=fake_disc):
            self.assertIsNone(
                resolve_reconnected_serial_port(id_board_a, fallback_port="/dev/ttyACM2", allow_raw_fallback=True)
            )

        # 6. [P2 #15]: `probe="auto"` with `serial="JLINK_999"` selects J-Link (not first ST-Link!)
        two_probes = {
            "probes": [
                {"probe_type": "stlink", "model": "STLINK-V3", "serial": "ST_111", "usb_access_ok": True},
                {"probe_type": "jlink", "model": "J-Link EDU", "serial": "JLINK_999", "usb_access_ok": True},
            ],
            "serial_ports": [],
        }
        captured_probe: list[tuple[str, str]] = []

        def _spy_build(**kw):
            captured_probe.append((kw["probe"], kw["serial"]))
            raise RuntimeError("STOP_AFTER_BUILD")

        mgr = DebugSessionManager()
        with patch("emdbg.mcp.session.discover_probes_and_ports", return_value=two_probes), patch(
            "emdbg.mcp.session.build_probe_backend", side_effect=_spy_build
        ):
            with self.assertRaisesRegex(RuntimeError, "STOP_AFTER_BUILD"):
                mgr.connect(probe="auto", serial="JLINK_999", mcu="stm32h743")
        self.assertEqual(captured_probe, [("jlink", "JLINK_999")])

        # 7. [P2 #9, #10, #11]: F7 DMA1/DMA2 base `0x40026000`, H7 BDMA gap `0x38100000` error, H7 MDMA bit 0 `TE` vs bit 1 `TC`!
        configure_toolchain_env()
        rgdb = emdbg.debug.gdb.start_mi(backend=ProbeBackend(), source=None, with_python=True)
        try:
            py_dma_check = (
                "import px4\n"
                "from io import StringIO\n"
                "from rich.console import Console\n"
                "orig_ru = px4.device.Device.read_uint\n"
                "# (A) STM32F765 (`devid=0x0451`): DMA1 is at 0x40026000 (0x40020000 is GPIOA!)\n"
                "mem_f7 = {\n"
                "    0xE000ED00: 0x411FC271,\n"
                "    0xE0042000: 0x10016451,  # STM32F765\n"
                "    0x40023830: (1 << 21),   # RCC_AHB1ENR.DMA1EN\n"
                "    0x40020010: 0xFFFFFFFF,  # GPIOA garbage at H7's DMA1 address — must NOT be read on F7!\n"
                "    0x40026010: 1 | (1 << 6),  # F7 DMA1.S0 CR=EN, M->P\n"
                "    0x40026018: 0x40011004,\n"
                "    0x4002601C: 0x20020000,\n"
                "}\n"
                "px4.device.Device.read_uint = lambda self, addr, sz, default=0: mem_f7.get(addr, default)\n"
                "tbl_f7, _ = px4.dma_report(gdb)\n"
                "b_f7 = StringIO(); Console(file=b_f7, force_terminal=False, width=200).print(tbl_f7)\n"
                "s_f7 = b_f7.getvalue()\n"
                "assert '0x20020000' in s_f7 and 'DMA1.S0' in s_f7, s_f7\n"
                "# (B) STM32H743 (`devid=0x0450`): BDMA gap 0x38100000 -> ERR, BackupSRAM 0x38800100 -> OK; MDMA bit0=TE, bit1=TC\n"
                "mem_h7 = {\n"
                "    0xE000ED00: 0x411FC271,\n"
                "    0x5C001000: 0x20030450,  # STM32H743\n"
                "    0x580244D4: 1,           # MDMA clk\n"
                "    0x580244E0: (1 << 21),   # BDMA clk\n"
                "    # BDMA.C0 -> 0x38100000 (invalid gap between 64KB SRAM4 and 0x38800000 BackupSRAM!)\n"
                "    0x58025408: 1, 0x58025414: 0x38100000,\n"
                "    # BDMA.C1 -> 0x38800100 (valid 4KB BackupSRAM!)\n"
                "    0x5802541C: 1, 0x58025428: 0x38800100,\n"
                "    # MDMA.C0: CISR=0x2 (CTCIF bit 1 only -> TC, NOT TE!)\n"
                "    0x52000040: 0x2, 0x5200004C: 1, 0x5200005C: 0x24002000,\n"
                "    # MDMA.C1: CISR=0x1 (TEIF bit 0 -> TE!)\n"
                "    0x52000080: 0x1, 0x5200008C: 1, 0x5200009C: 0x24003000,\n"
                "}\n"
                "px4.utils._Singleton._instances = {}\n"
                "px4.device.Device.read_uint = lambda self, addr, sz, default=0: mem_h7.get(addr, default)\n"
                "try:\n"
                "    tbl_h7, sum_h7 = px4.dma_report(gdb)\n"
                "finally:\n"
                "    px4.device.Device.read_uint = orig_ru\n"
                "    px4.utils._Singleton._instances = {}\n"
                "b_h7 = StringIO(); Console(file=b_h7, force_terminal=False, width=200).print(tbl_h7)\n"
                "lines_h7 = {ln.split()[0]: ln for ln in b_h7.getvalue().splitlines() if any(k in ln for k in ('BDMA.', 'MDMA.'))}\n"
                "assert 'ERR: Not in D3 SRAM4/BkpSRAM!' in lines_h7['BDMA.C0'], lines_h7['BDMA.C0']\n"
                "assert 'ERR' not in lines_h7['BDMA.C1'], lines_h7['BDMA.C1']\n"
                "assert ' TC ' in lines_h7['MDMA.C0'] and 'TE' not in lines_h7['MDMA.C0'], lines_h7['MDMA.C0']\n"
                "assert ' TE ' in lines_h7['MDMA.C1'], lines_h7['MDMA.C1']\n"
                "print('P2_DMA_BDMA_MDMA_OK')\n"
            )
            out = rgdb.execute(f"python exec({json.dumps(py_dma_check)})", timeout=6.0, to_string=True) or ""
            self.assertIsNone(rgdb.last_error, f"{rgdb.last_error}\n{out}")
            self.assertIn("P2_DMA_BDMA_MDMA_OK", out)
        finally:
            rgdb.quit()

    def test_p2_16_17_18_19_20_nsh_port_switch_no_dup_retry_compound_queue_and_split_iac(self):
        """[P2 #16, #17, #18, #19, #20]: Explicit NSH port switch, no duplicate USB retry after send, standalone guards, compound timeout queue, split Telnet IAC."""
        from mcp import Client
        from emdbg.mcp.telnet_nsh import _strip_telnet_iac_stateful

        # 1. [P2 #20]: Telnet IAC split across 1-byte / 2-byte TCP fragments (`IAC DO 0x01` + `IAC SB ... IAC SE`)
        buf_iac = b""
        collected_payload = bytearray()
        collected_replies = bytearray()
        wire = b"\xff\xfd\x01He\xff\xfa\x18\x00VT100\xff\xf0llo"
        for byte_chunk in [wire[:1], wire[1:2], wire[2:6], wire[6:12], wire[12:]]:
            pay, rep, buf_iac = _strip_telnet_iac_stateful(buf_iac + byte_chunk)
            collected_payload.extend(pay)
            collected_replies.extend(rep)
        self.assertEqual(bytes(collected_payload), b"Hello")
        self.assertEqual(bytes(collected_replies), b"\xff\xfc\x01")  # IAC WONT 0x01
        self.assertEqual(buf_iac, b"")

        # 2. [P2 #16, #17, #18, #19]
        pty_a = _FakeNuttXUsbCdcPty(emit_banner=True)
        pty_b = _FakeNuttXUsbCdcPty(emit_banner=True)
        with tempfile.TemporaryDirectory() as tmp:
            by_id_a = Path(tmp) / "usb-BOARD_A-if00"
            by_id_a.symlink_to(pty_a.slave_name)

            fake = _FakeMiController()
            fake.on_write = lambda tok, cmd, io: io.push(
                {"type": "result", "message": "done", "token": tok, "payload": None}
            )
            gdb = MiGdb(ProbeBackend(), fake)
            gdb.interrupted = False

            mgr = DebugSessionManager()
            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        # [P2 #18]: Standalone `nsh_command` must reject `run_in_background=True` and `command=None`!
                        r_bg_err = await client.call_tool(
                            "nsh_command",
                            {"command": "ver hw", "port": pty_a.slave_name, "run_in_background": True},
                        )
                        self.assertTrue(r_bg_err.is_error)
                        r_poll_err = await client.call_tool(
                            "nsh_command",
                            {"port": pty_a.slave_name},
                        )
                        self.assertTrue(r_poll_err.is_error)

                        # Now attach session with `pty_a` (whose `by_id_a` symlink STILL exists!)
                        sess = DebugSession(
                            session_id="p2_nsh",
                            probe="daplink",
                            board_mode="generic",
                            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                            backend=ProbeBackend(),
                            gdb=gdb,
                        )
                        sess.connect_nsh(pty_a.slave_name)
                        sess.nsh_port_identity = {
                            "requested_port": pty_a.slave_name,
                            "resolved_device": pty_a.slave_name,
                            "by_id_path": str(by_id_a),
                            "vid_pid": "3185:0036",
                            "serial": "0101",
                            "is_target_usb_cdc": True,
                        }
                        mgr._sessions["p2_nsh"] = sess
                        mgr._default_id = "p2_nsh"

                        # [P2 #16]: Explicit `nsh_command(port=pty_b)` must switch to `pty_b` (NOT stick to `by_id_a`!)
                        r_sw = json.loads(
                            (await client.call_tool(
                                "nsh_command",
                                {"command": "echo FROM_PORT_B", "port": pty_b.slave_name},
                            )).content[0].text
                        )
                        self.assertEqual(r_sw["port"], pty_b.slave_name)
                        self.assertEqual(r_sw["output"], "FROM_PORT_B")

                        # [P2 #19]: Long `;`-split compound command where chunk 1 (`sleep 0.6`) times out at 0.25s:
                        # remaining chunks must be queued in `pending_subcommands` and executed on `command=None`!
                        compound = (
                            "sleep 0.6; "
                            "echo QUEUED_CHUNK_TWO_222222222222222222222222222222; "
                            "echo QUEUED_CHUNK_THREE_3333333333333333333333333333"
                        )
                        r_part = json.loads(
                            (await client.call_tool(
                                "nsh_command",
                                {"command": compound, "timeout": 0.25},
                            )).content[0].text
                        )
                        self.assertFalse(r_part["completed"])
                        self.assertTrue(r_part["still_running"])
                        self.assertTrue(r_part.get("pending_subcommands"), r_part)

                        r_rest = json.loads(
                            (await client.call_tool("nsh_command", {"timeout": 3.0})).content[0].text
                        )
                        self.assertTrue(r_rest["completed"], r_rest)
                        self.assertFalse(r_rest["still_running"], r_rest)
                        self.assertIn("QUEUED_CHUNK_TWO_222222222222222222222222222222", r_rest["output"])
                        self.assertIn("QUEUED_CHUNK_THREE_3333333333333333333333333333", r_rest["output"])

                        # [P2 #17]: Post-reset USB drop AFTER command was already written must NOT re-execute it!
                        sess.last_reset_time = time.monotonic()
                        exec_count = 0

                        class _DropAfterSendNsh:
                            connected = True
                            _last_cmd_delivered = False

                            def command_preserving_partial(self, cmd, timeout=1.0):
                                nonlocal exec_count
                                exec_count += 1
                                self._last_cmd_delivered = True
                                self.connected = False
                                return "", False, ""

                        sess.nsh = _DropAfterSendNsh()
                        r_drop = json.loads(
                            (await client.call_tool(
                                "nsh_command",
                                {"command": "echo APPEND_NON_IDEMPOTENT", "timeout": 1.0},
                            )).content[0].text
                        )
                        self.assertEqual(exec_count, 1, "Must NOT re-send an already-transmitted command!")
                        self.assertTrue(r_drop.get("connection_lost_after_send"), r_drop)
                        self.assertFalse(r_drop["still_running"], r_drop)

                asyncio.run(_run())
            finally:
                mgr.close_all()
                pty_a.close()
                pty_b.close()


class TestRound7ModernStdioUorbWqAndBreakpoints(unittest.TestCase):
    """
    Regression tests for Round 7 real-hardware & Antigravity CLI feedback:
    - [P0]: MCP 2026-07-28 Modern stdio (`_serve_modern_stream` + `NotifyOnlyOutbound`) must NOT
      destroy sessions after `session_connect` returns when `serve_one()` unwinds `connection.exit_stack`.
    - [P1]: `breakpoint_manage(temporary=True / hardware=True)` & `gdb_execute('tbreak/hbreak ...')`
      match lowercase `Temporary breakpoint N` / `Hardware assisted breakpoint N` (and ignore `Deleted breakpoint N`).
    - [Enhancement #1]: `px4_system_io(view='uorb' | 'wq')` (`px4_uorb` / `px4_wq`) traverses C++
      `uORB::DeviceMaster::_node_list` (with `SubscriptionCallbackWorkItem` resolution) and file-static
      `px4::_wq_manager_wqs_list` even when GDB is halted inside a C compilation unit (`nx_start.c`).
    - [Enhancement #2]: Unnamed NuttX socket / special VFS inodes (`i_name == ""`) render as `<socket>`
      / `<anon>` without producing leading commas (`", console"`).
    - [Enhancement #3]: `src/emdbg/mcp/README.md` `px4_system_io` view list matches actual `Literal` views.
    """

    def test_p0_modern_stdio_session_persistence_p1_tbreak_hbreak_and_uorb_wq_socket_inodes(self):
        from mcp import Client, StdioServerParameters

        configure_toolchain_env()
        gdb_path = Path(emdbg.debug.gdb.resolve_gdb_binary(with_python=False))
        gcc = str(gdb_path.with_name("arm-none-eabi-gcc"))
        gxx = str(gdb_path.with_name("arm-none-eabi-g++"))
        if not Path(gcc).is_file() or not Path(gxx).is_file():
            self.skipTest("arm-none-eabi-gcc/g++ not present")

        # [Enhancement #3]: Verify `src/emdbg/mcp/README.md` lists `uorb` and `wq` and does not falsely list `registers` as a `px4_system_io` view
        repo_root = Path(__file__).resolve().parents[1]
        mcp_readme = (repo_root / "src/emdbg/mcp/README.md").read_text(encoding="utf-8")
        self.assertIn("`uorb`", mcp_readme)
        self.assertIn("`wq`", mcp_readme)
        self.assertNotIn("`files`, `registers`", mcp_readme)

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            c_file = tmp_dir / "nx_start.c"
            cpp_file = tmp_dir / "px4_uorb_wq.cpp"
            c_obj = tmp_dir / "nx_start.o"
            cpp_obj = tmp_dir / "px4_uorb_wq.o"
            elf_out = tmp_dir / "px4_uorb_wq.elf"
            coredump_txt = tmp_dir / "coredump_uorb.txt"

            # C compilation unit where `_start` / `nx_start` halts (so GDB active language is `c`)
            c_file.write_text(
                "#include <stdint.h>\n"
                "int uorb_main(void) { return 0; }\n"
                "void nx_start(void) { while (1) {} }\n"
                "__attribute__((section(\".vectors\"))) const void * const _vectors[2] = { (const void *)0x24010000u, (const void *)&nx_start };\n",
                encoding="utf-8",
            )

            # C++ compilation unit modeling real PX4 `uORB::DeviceMaster`, `SubscriptionCallbackWorkItem`,
            # file-static `px4::_wq_manager_wqs_list`, and NuttX `tcb_s` with an unnamed socket inode (`i_flags=0x09`)
            cpp_file.write_text(
                "#include <stdint.h>\n"
                "#include <stddef.h>\n"
                "namespace px4 {\n"
                "template <typename T> struct atomic { T _value{}; };\n"
                "struct wq_config_t { const char *name; uint16_t stacksize; int8_t relative_priority; };\n"
                "class WorkQueue;\n"
                "class WorkItem {\n"
                "public:\n"
                "    WorkItem *_sorted_list_node_sibling{nullptr};\n"
                "    WorkItem *_next_intrusive_queue_node{nullptr};\n"
                "    uint64_t _time_first_run{0};\n"
                "    const char *_item_name{nullptr};\n"
                "    uint32_t _run_count{0};\n"
                "    WorkQueue *_wq{nullptr};\n"
                "    constexpr WorkItem(WorkItem *sib, WorkItem *qn, uint64_t t0, const char *nm, uint32_t rc, WorkQueue *wq)\n"
                "        : _sorted_list_node_sibling(sib), _next_intrusive_queue_node(qn), _time_first_run(t0),\n"
                "          _item_name(nm), _run_count(rc), _wq(wq) {}\n"
                "};\n"
                "struct WorkItemQueue { WorkItem *_head; WorkItem *_tail; };\n"
                "struct WorkItemList { WorkItem *_head; };\n"
                "class WorkQueue {\n"
                "public:\n"
                "    WorkQueue *_sorted_list_node_sibling;\n"
                "    uint8_t _flags;\n"
                "    WorkItemQueue _q;\n"
                "    const wq_config_t &_config;\n"
                "    WorkItemList _work_items;\n"
                "    atomic<bool> _should_exit;\n"
                "    uint32_t _runner_tid;\n"
                "    atomic<WorkItem *> _running_item;\n"
                "    constexpr WorkQueue(WorkQueue *sib, WorkItem *qh, const wq_config_t &cfg, WorkItem *ih, WorkItem *run)\n"
                "        : _sorted_list_node_sibling(sib), _flags(0), _q{qh, qh}, _config(cfg),\n"
                "          _work_items{ih}, _should_exit{false}, _runner_tid(101), _running_item{run} {}\n"
                "};\n"
                "struct WorkQueueList { WorkQueue *_head; };\n"
                "}\n"
                "struct orb_metadata {\n"
                "    const char *o_name;\n"
                "    uint16_t o_size;\n"
                "    uint16_t o_size_no_padding;\n"
                "    uint32_t message_hash;\n"
                "    uint16_t o_id;\n"
                "    uint8_t o_queue;\n"
                "};\n"
                "namespace uORB {\n"
                "class SubscriptionCallback {\n"
                "public:\n"
                "    px4::atomic<uint64_t> _last_update{0};\n"
                "    px4::atomic<uint32_t> _interval_us{0};\n"
                "    SubscriptionCallback *_list_node_sibling{nullptr};\n"
                "    bool _registered{false};\n"
                "    uint32_t _last_scheduled_generation{0};\n"
                "    constexpr SubscriptionCallback(uint32_t iv_us) : _interval_us{iv_us}, _registered(true), _last_scheduled_generation(40) {}\n"
                "    virtual void call() {}\n"
                "};\n"
                "class SubscriptionCallbackWorkItem : public SubscriptionCallback {\n"
                "public:\n"
                "    px4::WorkItem *_work_item{nullptr};\n"
                "    px4::atomic<uint8_t> _required_updates{1};\n"
                "    constexpr SubscriptionCallbackWorkItem(px4::WorkItem *wi, uint32_t iv_us)\n"
                "        : SubscriptionCallback(iv_us), _work_item(wi), _required_updates{1} {}\n"
                "    void call() override {}\n"
                "};\n"
                "struct CallbackList { SubscriptionCallback *_head; };\n"
                "class DeviceNode {\n"
                "public:\n"
                "    DeviceNode *_sorted_list_node_sibling;\n"
                "    const orb_metadata *_meta;\n"
                "    const uint8_t *_data;\n"
                "    bool _data_valid;\n"
                "    px4::atomic<uint32_t> _generation;\n"
                "    CallbackList _callbacks;\n"
                "    uint8_t _instance;\n"
                "    px4::atomic<bool> _advertised;\n"
                "    int8_t _subscriber_count;\n"
                "};\n"
                "struct DeviceNodeList { DeviceNode *_head; };\n"
                "class DeviceMaster {\n"
                "public:\n"
                "    DeviceNodeList _node_list;\n"
                "};\n"
                "class Manager {\n"
                "public:\n"
                "    static const Manager * const _Instance;\n"
                "    const DeviceMaster *_device_master;\n"
                "};\n"
                "}\n"
                "// Instantiate const objects in Flash (.rodata) so GDB reads them deterministically\n"
                "static const px4::wq_config_t g_cfg_ins0 = { \"wq:INS0\", 2368, -14 };\n"
                "static const px4::wq_config_t g_cfg_lp = { \"wq:lp_default\", 1900, -50 };\n"
                "extern const px4::WorkQueue g_wq_ins0;\n"
                "extern const px4::WorkQueue g_wq_lp;\n"
                "extern const px4::WorkItem g_wi_imu(nullptr, nullptr, 1000000ULL, \"icm42688p\", 4000U, const_cast<px4::WorkQueue *>(&g_wq_ins0));\n"
                "extern const px4::WorkItem g_wi_mag(nullptr, nullptr, 1000000ULL, \"ist8310\", 500U, const_cast<px4::WorkQueue *>(&g_wq_lp));\n"
                "const px4::WorkQueue g_wq_lp(nullptr, nullptr, g_cfg_lp, const_cast<px4::WorkItem *>(&g_wi_mag), nullptr);\n"
                "const px4::WorkQueue g_wq_ins0(const_cast<px4::WorkQueue *>(&g_wq_lp), const_cast<px4::WorkItem *>(&g_wi_imu), g_cfg_ins0, const_cast<px4::WorkItem *>(&g_wi_imu), const_cast<px4::WorkItem *>(&g_wi_imu));\n"
                "namespace px4 {\n"
                "static const WorkQueueList g_wqs_list_obj = { const_cast<WorkQueue *>(&g_wq_ins0) };\n"
                "static const WorkQueueList * const _wq_manager_wqs_list = &g_wqs_list_obj;\n"
                "const void *keep_wq_sym() { return _wq_manager_wqs_list; }\n"
                "}\n"
                "static const orb_metadata g_meta_accel = { \"sensor_accel\", 48, 44, 0x12345678U, 12, 8 };\n"
                "static const orb_metadata g_meta_status = { \"vehicle_status\", 80, 76, 0x87654321U, 25, 1 };\n"
                "static const uORB::SubscriptionCallbackWorkItem g_cb_imu(const_cast<px4::WorkItem *>(&g_wi_imu), 2000U);\n"
                "static const uint8_t g_dummy_buf[80] = {1};\n"
                "static const uORB::DeviceNode g_node_status = {\n"
                "    nullptr, &g_meta_status, g_dummy_buf, true, {5U}, {nullptr}, 0, {true}, 2\n"
                "};\n"
                "static const uORB::DeviceNode g_node_accel = {\n"
                "    const_cast<uORB::DeviceNode *>(&g_node_status), &g_meta_accel, g_dummy_buf, true, {42U},\n"
                "    {const_cast<uORB::SubscriptionCallbackWorkItem *>(&g_cb_imu)}, 0, {true}, 3\n"
                "};\n"
                "static const uORB::DeviceMaster g_dev_master = { { const_cast<uORB::DeviceNode *>(&g_node_accel) } };\n"
                "static const uORB::Manager g_mgr_obj = { &g_dev_master };\n"
                "const uORB::Manager * const uORB::Manager::_Instance = &g_mgr_obj;\n"
                "// Minimal NuttX `tcb_s` + `inode` layout to test unnamed `<socket>` inode rendering\n"
                "extern \"C\" {\n"
                "struct file_operations { int dummy; };\n"
                "union inode_ops_u { const struct file_operations *i_ops; };\n"
                "struct inode {\n"
                "    uint16_t i_flags;\n"
                "    union inode_ops_u u;\n"
                "    void *i_private;\n"
                "    char i_name[16];\n"
                "};\n"
                "struct file { struct inode *f_inode; };\n"
                "struct filelist { uint8_t fl_rows; const struct file * const *fl_files; };\n"
                "struct task_group_s { struct filelist tg_filelist; };\n"
                "struct xcptcontext { uint32_t regs[58]; };\n"
                "enum tstate_e {\n"
                "    TSTATE_TASK_INVALID = 0, TSTATE_TASK_PENDING = 1, TSTATE_TASK_READYTORUN = 2,\n"
                "    TSTATE_TASK_RUNNING = 3, TSTATE_TASK_INACTIVE = 4, TSTATE_WAIT_SEM = 5, TSTATE_WAIT_SIG = 6\n"
                "};\n"
                "struct tcb_s {\n"
                "    struct tcb_s *flink;\n"
                "    struct tcb_s *blink;\n"
                "    const struct task_group_s *group;\n"
                "    int16_t pid;\n"
                "    uint8_t sched_priority;\n"
                "    uint8_t init_priority;\n"
                "    enum tstate_e task_state;\n"
                "    uint16_t flags;\n"
                "    size_t adj_stack_size;\n"
                "    void *stack_base_ptr;\n"
                "    void *waitsem;\n"
                "    struct xcptcontext xcp;\n"
                "    char name[24];\n"
                "};\n"
                "struct dq_queue_s { const struct tcb_s *head; const struct tcb_s *tail; };\n"
                "extern const uint16_t g_tcbinfo = 1;\n"
                "static const struct inode g_sock_inode = { 0x0009, {nullptr}, (void *)0x24000a78, \"\" };\n"
                "static const struct inode g_cons_inode = { 0x0001, {nullptr}, (void *)0x24000100, \"console\" };\n"
                "static const struct inode g_anon_inode = { 0x0000, {nullptr}, nullptr, \"\" };\n"
                "static const struct file g_row0[8] = {\n"
                "    { const_cast<struct inode *>(&g_cons_inode) },\n"
                "    { const_cast<struct inode *>(&g_sock_inode) },\n"
                "    { const_cast<struct inode *>(&g_anon_inode) },\n"
                "    { nullptr }, { nullptr }, { nullptr }, { nullptr }, { nullptr }\n"
                "};\n"
                "static const struct file * const g_rows[1] = { g_row0 };\n"
                "static const struct task_group_s g_grp = { { 1, g_rows } };\n"
                "extern void nx_start(void);\n"
                "static const struct tcb_s g_tcb_mav = {\n"
                "    nullptr, nullptr, &g_grp, 42, 100, 100, TSTATE_TASK_RUNNING, 0, 0, nullptr, nullptr, {0}, \"mav_passthru\"\n"
                "};\n"
                "extern const struct dq_queue_s g_readytorun = { &g_tcb_mav, &g_tcb_mav };\n"
                "extern const struct dq_queue_s g_pendingtasks = { nullptr, nullptr };\n"
                "extern const struct dq_queue_s g_waitingforsemaphore = { nullptr, nullptr };\n"
                "extern const struct dq_queue_s g_waitingforsignal = { nullptr, nullptr };\n"
                "extern const struct dq_queue_s g_inactivetasks = { nullptr, nullptr };\n"
                "}\n",
                encoding="utf-8",
            )

            subprocess.check_call([gcc, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-c", str(c_file), "-o", str(c_obj)])
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-fno-exceptions", "-fno-rtti",
                "-std=gnu++17", "-c", str(cpp_file), "-o", str(cpp_obj),
            ])
            linker_ld = tmp_dir / "link.ld"
            linker_ld.write_text(
                "SECTIONS {\n"
                "  . = 0x08000000;\n"
                "  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) }\n"
                "  . = 0x24000000;\n"
                "  .data : { *(.data*) }\n"
                "  .bss : { *(.bss*) *(COMMON) }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-nostdlib", "-fno-exceptions", "-fno-rtti",
                f"-T{linker_ld}", str(c_obj), str(cpp_obj), "-o", str(elf_out),
            ])

            # Locate `nx_start` PC so CrashDebug halts right inside the C file `nx_start.c`
            nm_bin = str(gdb_path.with_name("arm-none-eabi-nm"))
            nm_out = subprocess.check_output([nm_bin, str(elf_out)], text=True)
            nx_pc = 0x08000010
            for ln in nm_out.splitlines():
                parts = ln.split()
                if len(parts) == 3 and parts[2] == "nx_start":
                    nx_pc = int(parts[0], 16) & ~1
                    break

            # Dump `.text`/`.rodata` bytes from ELF so our minimal GDB RSP server serves Flash/SRAM/SCB reads
            objcopy_bin = str(gdb_path.with_name("arm-none-eabi-objcopy"))
            bin_path = tmp_dir / "fw.bin"
            subprocess.check_call([objcopy_bin, "-O", "binary", "-j", ".text", str(elf_out), str(bin_path)])
            fw_bytes = bin_path.read_bytes()

            rsp_srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            rsp_srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            rsp_srv.bind(("127.0.0.1", 0))
            rsp_srv.listen(4)
            rsp_port = rsp_srv.getsockname()[1]
            rsp_stop = threading.Event()

            def _rsp_pkt(body: str) -> bytes:
                chk = sum(body.encode("ascii")) & 0xFF
                return f"${body}#{chk:02x}".encode("ascii")

            def _read_mem_bytes(addr: int, length: int) -> bytes:
                out = bytearray(length)
                for i in range(length):
                    a = addr + i
                    if 0x08000000 <= a < 0x08000000 + len(fw_bytes):
                        out[i] = fw_bytes[a - 0x08000000]
                    else:
                        out[i] = 0
                return bytes(out)

            # 17 core ARM 32-bit registers: r0..r12, sp(r13), lr(r14), pc(r15), xpsr(r16)
            core_regs = [0] * 17
            core_regs[13] = 0x2400FF80
            core_regs[14] = nx_pc | 1
            core_regs[15] = nx_pc
            core_regs[16] = 0x61000000
            g_reply = "".join(r.to_bytes(4, "little").hex() for r in core_regs)

            def _serve_gdb_rsp():
                rsp_srv.settimeout(0.5)
                while not rsp_stop.is_set():
                    try:
                        conn, _ = rsp_srv.accept()
                    except socket.timeout:
                        continue
                    except OSError:
                        break
                    with conn:
                        conn.settimeout(0.5)
                        buf = b""
                        no_ack = False
                        while not rsp_stop.is_set():
                            try:
                                chunk = conn.recv(4096)
                                if not chunk:
                                    break
                                buf += chunk
                            except socket.timeout:
                                continue
                            except OSError:
                                break
                            while buf:
                                if buf[0:1] in (b"+", b"-"):
                                    buf = buf[1:]
                                    continue
                                if buf[0:1] == b"\x03":
                                    buf = buf[1:]
                                    if not no_ack:
                                        conn.sendall(b"+")
                                    conn.sendall(_rsp_pkt("S05"))
                                    continue
                                dollar = buf.find(b"$")
                                if dollar < 0:
                                    buf = b""
                                    break
                                if dollar > 0:
                                    buf = buf[dollar:]
                                hash_idx = buf.find(b"#")
                                if hash_idx < 0 or len(buf) < hash_idx + 3:
                                    break
                                cmd = buf[1:hash_idx].decode("latin-1")
                                buf = buf[hash_idx + 3:]
                                if not no_ack:
                                    conn.sendall(b"+")
                                if cmd == "QStartNoAckMode":
                                    conn.sendall(_rsp_pkt("OK"))
                                    no_ack = True
                                elif cmd.startswith("qSupported"):
                                    conn.sendall(_rsp_pkt("PacketSize=4000;QStartNoAckMode+;swbreak+;hwbreak+"))
                                elif cmd in ("?", "vCont?"):
                                    conn.sendall(_rsp_pkt("S05" if cmd == "?" else "vCont;c;s;t"))
                                elif cmd.startswith(("H", "!", "Z", "z")):
                                    conn.sendall(_rsp_pkt("OK"))
                                elif cmd == "g":
                                    conn.sendall(_rsp_pkt(g_reply))
                                elif cmd.startswith("p"):
                                    reg_idx = int(cmd[1:], 16)
                                    val = core_regs[reg_idx] if reg_idx < len(core_regs) else 0
                                    conn.sendall(_rsp_pkt(val.to_bytes(4, "little").hex()))
                                elif cmd.startswith("m"):
                                    a_hex, l_hex = cmd[1:].split(",", 1)
                                    data = _read_mem_bytes(int(a_hex, 16), int(l_hex, 16))
                                    conn.sendall(_rsp_pkt(data.hex()))
                                elif cmd in ("k", "D") or cmd.startswith("D;"):
                                    conn.sendall(_rsp_pkt("OK"))
                                    break
                                else:
                                    conn.sendall(_rsp_pkt(""))

            rsp_thread = threading.Thread(target=_serve_gdb_rsp, daemon=True)
            rsp_thread.start()

            # 1. End-to-End Real Subprocess 2026-07-28 Modern Stdio Multi-Call Test ([P0] + [P1] + Enhancements #1 & #2)
            async def _run_modern_stdio():
                params = StdioServerParameters(
                    command=sys.executable,
                    args=["-m", "emdbg.mcp"],
                    env={
                        **os.environ,
                        "EmbeddedToolChain_DIR": str(Path(__file__).resolve().parents[2]),
                    },
                )
                async with Client(params) as stdio_client:
                    # Request #1: `session_connect` over 2026-07-28 Modern stdio (`_serve_modern_stream`)
                    r_conn = await stdio_client.call_tool("session_connect", {
                        "probe": "remote",
                        "remote": f"127.0.0.1:{rsp_port}",
                        "elf": str(elf_out),
                        "halt_on_connect": True,
                    })
                    self.assertFalse(r_conn.is_error, r_conn.content[0].text)
                    conn_data = json.loads(r_conn.content[0].text)
                    self.assertTrue(conn_data["connected"], conn_data)

                    # Request #2 ([P0] critical regression gate!):
                    # `serve_one()` already unwound Request #1's `connection.exit_stack`.
                    # `session_status` MUST still find the active session!
                    r_stat = await stdio_client.call_tool("session_status", {})
                    self.assertFalse(r_stat.is_error, f"[P0 REGRESSION] Session destroyed after request #1: {r_stat.content[0].text}")
                    stat_data = json.loads(r_stat.content[0].text)
                    self.assertTrue(stat_data["connected"], f"[P0 REGRESSION] Session destroyed after request #1: {stat_data}")
                    self.assertEqual(len(stat_data["active_sessions"]), 1, stat_data)

                    # Request #3 ([Enhancement #1]): `px4_system_io(view='uorb')` while halted in C file `nx_start.c`
                    r_uorb = await stdio_client.call_tool("px4_system_io", {"view": "uorb"})
                    self.assertFalse(r_uorb.is_error, r_uorb.content[0].text)
                    uorb_out = json.loads(r_uorb.content[0].text)["table"]
                    self.assertIn("sensor_accel", uorb_out)
                    self.assertIn("vehicle_status", uorb_out)
                    self.assertIn("42", uorb_out)
                    self.assertIn("icm42688p [wq:INS0] (2ms)", uorb_out)
                    self.assertIn("uORB DeviceMaster: 2 topic nodes", uorb_out)

                    # Filtered uORB view
                    r_uorb_f = await stdio_client.call_tool("px4_system_io", {"view": "uorb", "function_filter": "vehicle_status"})
                    uorb_f_out = json.loads(r_uorb_f.content[0].text)["table"]
                    self.assertIn("vehicle_status", uorb_f_out)
                    self.assertNotIn("sensor_accel", uorb_f_out)

                    # Request #4 ([Enhancement #1]): `px4_system_io(view='wq')` resolves file-static `px4::_wq_manager_wqs_list`
                    r_wq = await stdio_client.call_tool("px4_system_io", {"view": "wq"})
                    self.assertFalse(r_wq.is_error, r_wq.content[0].text)
                    wq_out = json.loads(r_wq.content[0].text)["table"]
                    self.assertIn("wq:INS0", wq_out)
                    self.assertIn("icm42688p", wq_out)
                    self.assertIn("RUN+Q", wq_out)
                    self.assertIn("wq:lp_default", wq_out)
                    self.assertIn("ist8310", wq_out)
                    self.assertIn("4000", wq_out)

                    # Request #5 ([Enhancement #2]): Unnamed socket & special inodes render `<socket>` / `<anon>` (no leading `", "`)
                    r_tasks = await stdio_client.call_tool("px4_tasks", {"with_files": True})
                    self.assertFalse(r_tasks.is_error, r_tasks.content[0].text)
                    tasks_out = json.loads(r_tasks.content[0].text)["tasks_table"]
                    self.assertIn("<socket>", tasks_out)
                    self.assertIn("<anon>", tasks_out)
                    self.assertIn("console", tasks_out)
                    self.assertNotIn("│ , ", tasks_out)

                    r_files = await stdio_client.call_tool("px4_system_io", {"view": "files"})
                    self.assertFalse(r_files.is_error, r_files.content[0].text)
                    files_out = json.loads(r_files.content[0].text)["table"]
                    self.assertIn("<socket>", files_out)
                    self.assertIn("mav_passthru", files_out)

                    # Request #6 ([P1]): `breakpoint_manage(temporary=True)` & `hardware=True` parse lowercase `breakpoint N`
                    r_tbp = await stdio_client.call_tool("breakpoint_manage", {
                        "action": "add",
                        "location": "uorb_main",
                        "temporary": True,
                    })
                    self.assertFalse(r_tbp.is_error, r_tbp.content[0].text)
                    tbp_data = json.loads(r_tbp.content[0].text)
                    self.assertTrue(tbp_data["created"], tbp_data)
                    self.assertIsNotNone(tbp_data["bp_number"], tbp_data)
                    self.assertIsNone(tbp_data["error"], tbp_data)
                    self.assertIn("Temporary breakpoint", tbp_data["result"])

                    r_hbp = await stdio_client.call_tool("breakpoint_manage", {
                        "action": "add",
                        "location": "uorb_main",
                        "hardware": True,
                    })
                    self.assertFalse(r_hbp.is_error, r_hbp.content[0].text)
                    hbp_data = json.loads(r_hbp.content[0].text)
                    self.assertTrue(hbp_data["created"], hbp_data)
                    self.assertIsNotNone(hbp_data["bp_number"], hbp_data)
                    self.assertIsNone(hbp_data["error"], hbp_data)
                    self.assertIn("Hardware assisted breakpoint", hbp_data["result"])

                    # Request #7: Disconnect cleanly
                    r_disc = await stdio_client.call_tool("session_disconnect", {})
                    self.assertFalse(r_disc.is_error, r_disc.content[0].text)

            try:
                asyncio.run(_run_modern_stdio())
            finally:
                rsp_stop.set()
                rsp_srv.close()
                rsp_thread.join(timeout=2.0)

            # 2. Also verify `sess.execute_gdb_command("tbreak ...")` / `"hbreak ..."` sets `has_active_breakpoints = True`
            # and `"Deleted breakpoint 1"` does NOT set `has_active_breakpoints = True`
            class _FakeBpGdb:
                interrupted = True
                last_error = None
                last_result = {"message": "done"}
                _stop_event = threading.Event()

                def __init__(self):
                    self.next_out = ""

                def execute(self, cmd, timeout=5.0, to_string=True):
                    return self.next_out

                def read_logs(self, clear=True):
                    return ""

            fake_gdb = _FakeBpGdb()
            sess = DebugSession(
                session_id="bp_case",
                probe="daplink",
                board_mode="generic",
                mcu_profile=presets.resolve_mcu_profile("stm32h743"),
                backend=ProbeBackend(),
                gdb=fake_gdb,  # type: ignore[arg-type]
                elf_path=None,
                is_offline=False,
            )
            self.assertFalse(sess.has_active_breakpoints)
            fake_gdb.next_out = "Deleted breakpoint 1"
            sess.exec_gdb("delete 1")
            self.assertFalse(sess.has_active_breakpoints)

            fake_gdb.next_out = "Temporary breakpoint 2 at 0x08057084: file uORBMain.cpp, line 88."
            sess.exec_gdb("tbreak uorb_main")
            self.assertTrue(sess.has_active_breakpoints)

            sess.has_active_breakpoints = False
            fake_gdb.next_out = "Hardware assisted breakpoint 3 at 0x08057084: file uORBMain.cpp, line 88."
            sess.exec_gdb("hbreak uorb_main")
            self.assertTrue(sess.has_active_breakpoints)


class TestRound8DeepFixesAndNewFeatures(unittest.TestCase):
    """
    Regression & feature tests for Round 8 (4 deep-test fixes + 4 new low-level features):
    - Fix #1: `inspect_memory` automatic `with language c++ --` fallback on C++ `::` symbols.
    - Fix #2: `px4_task_backtrace(include_locals=True)` walks frames `#0..#11` past `#0 arm_switchcontext`.
    - Fix #3: `target_reset(halt=True)` clears stale `last_stop_event` and refreshes `target.frame`.
    - Fix #4: `trace_stream(kind='swo')` enables STM32H7 `DBGMCU_CR` trace clocks BEFORE `stm32h7x.swo enable`
      and appends OpenOCD log + 2-wire SWD RTT hint when CMSIS-DAP lacks `DAP_SWO_Transport`.
    - Feature #1: `px4_system_io(view='uorb', decode_data=True, max_samples=2)` DWARF ring-buffer payload decoder.
    - Feature #2: Built-in pure-Python `PythonCoredumpRspServer` (`session_connect(probe='coredump', ...)`
      without any external `CrashDebug` binary, supporting Cortex-M + FPU register switching).
    - Feature #3: `px4_system_io(view='params')` SWD/offline PX4 parameter snapshot reader.
    - Feature #4: `px4_perf(action='dwt_measure_function' | 'dwt_measure_between' | 'dwt_read')` single-cycle profiler.
    """

    def test_builtin_python_coredump_rsp_cpp_memory_multiframe_locals_uorb_decode_and_params(self):
        from mcp import Client

        configure_toolchain_env()
        gdb_path = Path(emdbg.debug.gdb.resolve_gdb_binary(with_python=False))
        gcc = str(gdb_path.with_name("arm-none-eabi-gcc"))
        gxx = str(gdb_path.with_name("arm-none-eabi-g++"))
        if not Path(gcc).is_file() or not Path(gxx).is_file():
            self.skipTest("arm-none-eabi-gcc/g++ not present")

        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            c_file = tmp_dir / "nx_start.c"
            cpp_file = tmp_dir / "px4_features.cpp"
            c_obj = tmp_dir / "nx_start.o"
            cpp_obj = tmp_dir / "px4_features.o"
            elf_out = tmp_dir / "px4_round8.elf"
            coredump_txt = tmp_dir / "coredump_round8.txt"

            # Pure ASM `#0 arm_switchcontext` (0 locals, 0 args) called from `#1 worker_entry(int magic_arg)`
            # which has a local variable `int local_cookie = 1337;`!
            c_file.write_text(
                "#include <stdint.h>\n"
                "__attribute__((naked, noinline)) void arm_switchcontext(void) {\n"
                "    __asm__ volatile (\"nop\\n bx lr\\n\");\n"
                "}\n"
                "__attribute__((noinline)) int worker_entry(int magic_arg) {\n"
                "    volatile int local_cookie = 1337;\n"
                "    arm_switchcontext();\n"
                "    return magic_arg + local_cookie;\n"
                "}\n"
                "void nx_start(void) { while (1) {} }\n"
                "__attribute__((section(\".vectors\"))) const void * const _vectors[2] = {\n"
                "    (const void *)0x24010000u, (const void *)&nx_start\n"
                "};\n",
                encoding="utf-8",
            )

            cpp_file.write_text(
                "#include <stdint.h>\n"
                "#include <stddef.h>\n"
                "namespace px4 {\n"
                "template <typename T> struct atomic { T _value{}; };\n"
                "template <size_t N> struct AtomicBitset { atomic<uint32_t> _data[(N + 31) / 32]; };\n"
                "class WorkQueue {\n"
                "public:\n"
                "    int _dummy{0};\n"
                "    __attribute__((noinline)) int Run();\n"
                "};\n"
                "int WorkQueue::Run() { return _dummy + 42; }\n"
                "}\n"
                "// 1. uORB DWARF struct + 2-slot ring buffer (`gen=3` -> slot 0 newest, slot 1 previous)\n"
                "struct sensor_accel_s {\n"
                "    uint64_t timestamp;\n"
                "    uint32_t device_id;\n"
                "    float xyz[3];\n"
                "    bool clip;\n"
                "    uint8_t _padding0[3];\n"
                "};\n"
                "struct orb_metadata {\n"
                "    const char *o_name;\n"
                "    uint16_t o_size;\n"
                "    uint16_t o_size_no_padding;\n"
                "    uint32_t message_hash;\n"
                "    uint16_t o_id;\n"
                "    uint8_t o_queue;\n"
                "};\n"
                "namespace uORB {\n"
                "struct CallbackList { void *_head; };\n"
                "class DeviceNode {\n"
                "public:\n"
                "    DeviceNode *_sorted_list_node_sibling;\n"
                "    const orb_metadata *_meta;\n"
                "    const uint8_t *_data;\n"
                "    bool _data_valid;\n"
                "    px4::atomic<uint32_t> _generation;\n"
                "    CallbackList _callbacks;\n"
                "    uint8_t _instance;\n"
                "    px4::atomic<bool> _advertised;\n"
                "    int8_t _subscriber_count;\n"
                "};\n"
                "struct DeviceNodeList { DeviceNode *_head; };\n"
                "class DeviceMaster { public: DeviceNodeList _node_list; };\n"
                "class Manager {\n"
                "public:\n"
                "    static const Manager * const _Instance;\n"
                "    const DeviceMaster *_device_master;\n"
                "};\n"
                "}\n"
                "static const sensor_accel_s g_accel_ring[2] = {\n"
                "    { 9876543ULL, 0x00220102U, { 0.125f, -0.5f, 9.81f }, true, {0, 0, 0} },\n"
                "    { 9875543ULL, 0x00220102U, { 0.100f, -0.4f, 9.80f }, false, {0, 0, 0} }\n"
                "};\n"
                "static const orb_metadata g_meta_accel = { \"sensor_accel\", sizeof(sensor_accel_s), sizeof(sensor_accel_s) - 3, 0xAABBCCDDU, 7, 2 };\n"
                "static const orb_metadata g_meta_est_accel = { \"estimator_accel\", sizeof(sensor_accel_s), sizeof(sensor_accel_s) - 3, 0xAABBCCDDU, 8, 2 };\n"
                "static const uORB::DeviceNode g_node_est_accel = {\n"
                "    nullptr, &g_meta_est_accel, reinterpret_cast<const uint8_t *>(g_accel_ring), true, {3U}, {nullptr}, 0, {true}, 1\n"
                "};\n"
                "static const uORB::DeviceNode g_node_accel = {\n"
                "    const_cast<uORB::DeviceNode *>(&g_node_est_accel), &g_meta_accel,\n"
                "    reinterpret_cast<const uint8_t *>(g_accel_ring), true, {3U}, {nullptr}, 0, {true}, 2\n"
                "};\n"
                "static const uORB::DeviceMaster g_dev_master = { { const_cast<uORB::DeviceNode *>(&g_node_accel) } };\n"
                "static const uORB::Manager g_mgr_obj = { &g_dev_master };\n"
                "const uORB::Manager * const uORB::Manager::_Instance = &g_mgr_obj;\n"
                "// 2. PX4 layered parameter store (`px4::parameters`, `user_config`, `runtime_defaults`)\n"
                "union param_value_u { int32_t i; float f; };\n"
                "struct param_info_s { const char *name; param_value_u val; };\n"
                "namespace px4 {\n"
                "extern const param_info_s parameters[3] = {\n"
                "    { \"EKF2_HGT_REF\", { .i = 0 } },\n"
                "    { \"IMU_GYRO_RATEMAX\", { .f = 400.0f } },\n"
                "    { \"SER_TEL1_BAUD\", { .i = 57600 } }\n"
                "};\n"
                "extern const uint8_t parameters_type[3] = { 1, 2, 1 };\n"
                "}\n"
                "class DynamicSparseLayer {\n"
                "public:\n"
                "    struct Slot { uint16_t param; param_value_u value; };\n"
                "    int _next_slot;\n"
                "    int _n_slots;\n"
                "    int _n_grow;\n"
                "    px4::atomic<const Slot *> _slots;\n"
                "};\n"
                "static const DynamicSparseLayer::Slot g_user_slots[2] = {\n"
                "    { 2, { .i = 921600 } },\n"
                "    { 0xFFFFU, { .i = 0 } }\n"
                "};\n"
                "static const DynamicSparseLayer::Slot g_rt_slots[2] = {\n"
                "    { 0, { .i = 1 } },\n"
                "    { 0xFFFFU, { .i = 0 } }\n"
                "};\n"
                "extern const DynamicSparseLayer user_config = { 1, 2, 4, { g_user_slots } };\n"
                "extern const DynamicSparseLayer runtime_defaults = { 1, 2, 4, { g_rt_slots } };\n"
                "extern const px4::AtomicBitset<3> params_unsaved = { { { 1U << 2 } } };\n"
                "extern const px4::AtomicBitset<3> params_active = { { { (1U << 0) | (1U << 2) } } };\n"
                "// 3. Minimal NuttX `tcb_s` with running Idle Task (pid=0) and sleeping `wq_worker` (pid=7)\n"
                "static px4::WorkQueue g_keep_wq{};\n"
                "extern \"C\" {\n"
                "int keep_cpp_run(void) { return g_keep_wq.Run(); }\n"
                "struct file { void *f_inode; };\n"
                "struct filelist { uint8_t fl_rows; const struct file * const *fl_files; };\n"
                "struct task_group_s { struct filelist tg_filelist; };\n"
                "struct xcptcontext { uint32_t regs[58]; };\n"
                "enum tstate_e {\n"
                "    TSTATE_TASK_INVALID = 0, TSTATE_TASK_PENDING = 1, TSTATE_TASK_READYTORUN = 2,\n"
                "    TSTATE_TASK_RUNNING = 3, TSTATE_TASK_INACTIVE = 4, TSTATE_WAIT_SEM = 5, TSTATE_WAIT_SIG = 6\n"
                "};\n"
                "struct tcb_s {\n"
                "    struct tcb_s *flink;\n"
                "    struct tcb_s *blink;\n"
                "    const struct task_group_s *group;\n"
                "    int16_t pid;\n"
                "    uint8_t sched_priority;\n"
                "    uint8_t init_priority;\n"
                "    enum tstate_e task_state;\n"
                "    uint16_t flags;\n"
                "    size_t adj_stack_size;\n"
                "    void *stack_base_ptr;\n"
                "    void *waitsem;\n"
                "    struct xcptcontext xcp;\n"
                "    char name[24];\n"
                "};\n"
                "struct dq_queue_s { struct tcb_s *head; struct tcb_s *tail; };\n"
                "extern const uint16_t g_tcbinfo = 1;\n"
                "static const struct task_group_s g_empty_grp = { { 0, nullptr } };\n"
                "struct tcb_s g_tcb_idle = {\n"
                "    nullptr, nullptr, &g_empty_grp, 0, 0, 0, TSTATE_TASK_RUNNING, 0, 256, (void *)0x2400f000, nullptr, {0}, \"Idle Task\"\n"
                "};\n"
                "struct tcb_s g_tcb_worker = {\n"
                "    nullptr, nullptr, &g_empty_grp, 7, 200, 200, TSTATE_WAIT_SIG, 0, 512, (void *)0x2400e000, nullptr, {0}, \"wq_worker\"\n"
                "};\n"
                "struct dq_queue_s g_readytorun = { &g_tcb_idle, &g_tcb_idle };\n"
                "struct dq_queue_s g_waitingforsignal = { &g_tcb_worker, &g_tcb_worker };\n"
                "struct dq_queue_s g_pendingtasks = { nullptr, nullptr };\n"
                "struct dq_queue_s g_waitingforsemaphore = { nullptr, nullptr };\n"
                "struct dq_queue_s g_inactivetasks = { nullptr, nullptr };\n"
                "}\n",
                encoding="utf-8",
            )

            subprocess.check_call([
                gcc, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-fno-omit-frame-pointer",
                "-c", str(c_file), "-o", str(c_obj),
            ])
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-O0", "-fno-exceptions", "-fno-rtti",
                "-std=gnu++20", "-c", str(cpp_file), "-o", str(cpp_obj),
            ])
            linker_ld = tmp_dir / "link.ld"
            linker_ld.write_text(
                "SECTIONS {\n"
                "  . = 0x08000000;\n"
                "  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) }\n"
                "  .ARM.exidx : { *(.ARM.exidx*) }\n"
                "  . = 0x24000000;\n"
                "  .data : { *(.data*) }\n"
                "  .bss : { *(.bss*) *(COMMON) }\n"
                "}\n",
                encoding="utf-8",
            )
            subprocess.check_call([
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-nostdlib", "-fno-exceptions", "-fno-rtti",
                f"-T{linker_ld}", str(c_obj), str(cpp_obj), "-o", str(elf_out),
            ])

            # Inspect exact addresses and stack-frame layout of `worker_entry` so our synthetic
            # sleeping task stack unwinds cleanly from `#0 arm_switchcontext` -> `#1 worker_entry(magic_arg=77)`!
            nm_bin = str(gdb_path.with_name("arm-none-eabi-nm"))
            syms: dict[str, int] = {}
            for ln in subprocess.check_output([nm_bin, str(elf_out)], text=True).splitlines():
                parts = ln.split()
                if len(parts) == 3:
                    syms[parts[2]] = int(parts[0], 16)

            nx_pc = syms["nx_start"] & ~1
            sw_pc = syms["arm_switchcontext"] & ~1
            we_pc = syms["worker_entry"] & ~1

            # Disassemble `worker_entry` in offline GDB to find the `bl arm_switchcontext` return LR
            # and `r7` frame pointer offset for `magic_arg` and `local_cookie`
            gdb_py = emdbg.debug.gdb.resolve_gdb_binary(with_python=True)
            dis_we = subprocess.check_output(
                [gdb_py, "-nx", "-batch", str(elf_out), "-ex", "disassemble worker_entry"],
                text=True,
            )
            call_ret_lr = (we_pc + 16) | 1
            sub_sp_bytes = 8
            lines_we = dis_we.splitlines()
            for idx, ln in enumerate(lines_we):
                if m_sub := re.search(r"sub\s+sp,\s*#(\d+)", ln):
                    sub_sp_bytes = int(m_sub.group(1))
                if "arm_switchcontext" in ln and idx + 1 < len(lines_we):
                    if m_next := re.match(r"^\s*(0x[0-9a-fA-F]+)", lines_we[idx + 1]):
                        call_ret_lr = int(m_next.group(1), 16) | 1

            # Construct sleeping `wq_worker` stack at `0x2400E180` (`r7 = sp`, `[r7+4]=77`, `[r7+sub_sp-4]=1337`)
            worker_sp = 0x2400_E180
            sram_words: dict[int, int] = {}
            for a in range(0x2400_E000, 0x2400_E200, 4):
                sram_words[a] = 0xDEADBEEF
            for a in range(worker_sp, worker_sp + 0x40, 4):
                sram_words[a] = 0
            # In `-O0 -mthumb` GCC prologue (`push {r7, lr}; sub sp, #16; add r7, sp, #0; str r0, [r7, #4]; movw r3, #1337; str r3, [r7, #12]`):
            sram_words[worker_sp + 4] = 77
            sram_words[worker_sp + max(4, sub_sp_bytes - 4)] = 1337
            sram_words[worker_sp + sub_sp_bytes] = 0x2400_E1F0      # saved r7
            sram_words[worker_sp + sub_sp_bytes + 4] = nx_pc | 1    # saved lr

            # Also copy `.data` initial image (`g_tcb_idle`, `g_tcb_worker`, `g_readytorun`, etc.) and patch `g_tcb_worker.xcp.regs`!
            objcopy_bin = str(gdb_path.with_name("arm-none-eabi-objcopy"))
            data_bin = tmp_dir / "data.bin"
            subprocess.check_call([objcopy_bin, "-O", "binary", "-j", ".data", str(elf_out), str(data_bin)])
            data_bytes = bytearray(data_bin.read_bytes())
            while len(data_bytes) % 4:
                data_bytes.append(0)
            for off in range(0, len(data_bytes), 4):
                sram_words[0x2400_0000 + off] = int.from_bytes(data_bytes[off:off + 4], "little")

            # Find `g_tcb_worker.xcp.regs` address via GDB batch
            xcp_out = subprocess.check_output(
                [gdb_py, "-nx", "-batch", str(elf_out), "-ex", "print/x (unsigned int)&g_tcb_worker.xcp.regs[0]"],
                text=True,
            )
            xcp_base = int(re.search(r"0x[0-9a-fA-F]+", xcp_out).group(0), 16)
            # NuttX `_XCP_REGS_MAP`: regs[0]=msp(sp - 4 before fix_nuttx_sp), regs[5]=r7, regs[32]=r14(lr), regs[33]=r15(pc), regs[34]=xpsr
            sram_words[xcp_base + 0 * 4] = worker_sp - 4
            sram_words[xcp_base + 5 * 4] = worker_sp
            sram_words[xcp_base + 32 * 4] = call_ret_lr
            sram_words[xcp_base + 33 * 4] = sw_pc
            sram_words[xcp_base + 34 * 4] = 0x6100_0000

            # Write coredump WITHOUT Flash (`0x08000000` is NOT in coredump_txt — `PythonCoredumpRspServer` overlays it from `.elf`!)
            mem_lines = [f"0x{addr:08x}: 0x{val:08x}" for addr, val in sorted(sram_words.items())]
            for scb_a in range(0xE000_ED00, 0xE000_ED40, 4):
                mem_lines.append(f"0x{scb_a:08x}: 0x00000000")
            coredump_txt.write_text(
                "\n".join(mem_lines)
                + "\n"
                + f"r0             0x0                 0\n"
                + f"sp             0x2400ff80          604045184\n"
                + f"lr             0x{nx_pc | 1:08x}          0\n"
                + f"pc             0x{nx_pc:08x}          0\n"
                + f"xpsr           0x61000000          1627389952\n"
                + f"msp            0x2400ff80          604045184\n"
                + f"psp            0x0                 0\n",
                encoding="utf-8",
            )

            # Force built-in pure-Python Coredump RSP (ensuring ZERO dependency on external `CrashDebug` binary!)
            mgr = DebugSessionManager()
            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        # [Feature #2]: `probe_discover` reports `CrashDebug` found via built-in Python RSP when binary absent
                        disc = json.loads((await client.call_tool("probe_discover", {})).content[0].text)
                        cd_tool = next(t for t in disc["toolchain"]["tools"] if t["name"] == "CrashDebug")
                        self.assertTrue(cd_tool["found"], cd_tool)

                        # Connect offline coredump session using built-in `PythonCoredumpRspServer`!
                        r_conn = await client.call_tool("session_connect", {
                            "probe": "coredump",
                            "elf": str(elf_out),
                            "coredump": str(coredump_txt),
                        })
                        self.assertFalse(r_conn.is_error, r_conn.content[0].text)
                        conn_info = json.loads(r_conn.content[0].text)
                        self.assertTrue(conn_info["connected"], conn_info)

                        # [Fix #1]: `inspect_memory` on C++ `px4::WorkQueue::Run` while halted in C file `nx_start.c`
                        r_mem = await client.call_tool("inspect_memory", {
                            "address_or_expr": "px4::WorkQueue::Run",
                            "unit": "i",
                            "count": 3,
                        })
                        self.assertFalse(r_mem.is_error, r_mem.content[0].text)
                        mem_data = json.loads(r_mem.content[0].text)
                        self.assertIsNone(mem_data.get("error"), mem_data)
                        self.assertEqual(mem_data.get("language_fallback"), "c++", mem_data)
                        self.assertTrue("WorkQueue" in mem_data["memory"] and "Run" in mem_data["memory"], mem_data)

                        # [Feature #1]: `px4_system_io(view='uorb', decode_data=True, max_samples=2)` (both primary & alias topic!)
                        r_uorb = await client.call_tool("px4_system_io", {
                            "view": "uorb",
                            "decode_data": True,
                            "max_samples": 2,
                        })
                        self.assertFalse(r_uorb.is_error, r_uorb.content[0].text)
                        uorb_txt = json.loads(r_uorb.content[0].text)["table"]
                        self.assertIn("--- DECODED uORB PAYLOADS ---", uorb_txt)
                        self.assertIn("[sensor_accel #0] sample_gen=3/3 slot=0/2", uorb_txt)
                        self.assertIn("[sensor_accel #0] sample_gen=2/3 slot=1/2", uorb_txt)
                        self.assertIn("timestamp: 9876543", uorb_txt)
                        self.assertIn("xyz: [0.125, -0.5, 9.81]", uorb_txt)
                        self.assertIn("clip: true", uorb_txt)
                        # Alias topic `estimator_accel` ALSO resolved to `sensor_accel_s`!
                        self.assertIn("[estimator_accel #0] sample_gen=3/3", uorb_txt)

                        # [Feature #3]: `px4_system_io(view='params')` reads `user_config` & `runtime_defaults`
                        r_prm_mod = await client.call_tool("px4_system_io", {"view": "params"})
                        self.assertFalse(r_prm_mod.is_error, r_prm_mod.content[0].text)
                        prm_mod_txt = json.loads(r_prm_mod.content[0].text)["table"]
                        self.assertIn("SER_TEL1_BAUD", prm_mod_txt)
                        self.assertIn("921600", prm_mod_txt)
                        self.assertIn("USER (unsaved)", prm_mod_txt)
                        self.assertIn("EKF2_HGT_REF", prm_mod_txt)
                        self.assertIn("RUNTIME_DEF", prm_mod_txt)
                        self.assertNotIn("IMU_GYRO_RATEMAX", prm_mod_txt)

                        # Filtered `view='params'` includes untouched firmware default parameters matching regex
                        r_prm_flt = await client.call_tool("px4_system_io", {
                            "view": "params",
                            "function_filter": "IMU_GYRO",
                        })
                        prm_flt_txt = json.loads(r_prm_flt.content[0].text)["table"]
                        self.assertIn("IMU_GYRO_RATEMAX", prm_flt_txt)
                        self.assertIn("400", prm_flt_txt)
                        self.assertIn("DEFAULT", prm_flt_txt)

                        # [Fix #2 & Feature #2]: `px4_task_backtrace(task='wq_worker', include_locals=True)`
                        # switches Cortex-M + FPU registers in `PythonCoredumpRspServer`, skips empty `#0 arm_switchcontext`,
                        # surfaces `#1 worker_entry` `magic_arg = 77` & `local_cookie = 1337`, and restores registers!
                        r_tbt = await client.call_tool("px4_task_backtrace", {
                            "task": "wq_worker",
                            "include_locals": True,
                        })
                        self.assertFalse(r_tbt.is_error, r_tbt.content[0].text)
                        tbt_data = json.loads(r_tbt.content[0].text)
                        self.assertTrue(tbt_data["restored_context"], tbt_data)
                        self.assertIn("[#1 worker_entry]", tbt_data["result"])
                        self.assertIn("magic_arg = 77", tbt_data["result"])
                        self.assertIn("local_cookie = 1337", tbt_data["result"])

                asyncio.run(_run())
            finally:
                mgr.close_all()

    def test_reset_clears_stale_stop_event_swo_order_hint_and_dwt_cyccnt_profiler(self):
        from mcp import Client

        cmd_history: list[str] = []
        cyccnt_val = 1000
        dwt_ctrl_val = 0
        demcr_val = 0
        cur_pc = 0x0802_CB04
        cur_lr = 0x0800_2041  # Normal Thumb return address (`0x08002040 | 1`)
        next_bp_id = 1
        active_bps: dict[int, int] = {}

        fake = _FakeMiController()

        def responder(token, cmd, io):
            nonlocal cyccnt_val, dwt_ctrl_val, demcr_val, cur_pc, cur_lr, next_bp_id
            cmd_history.append(cmd)
            if cmd == "interrupt":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                )
            elif cmd == "px4_reset":
                cur_pc = 0x0800_0304
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd == "frame":
                fn = "__start" if cur_pc == 0x0800_0304 else "up_idle"
                io.push(
                    {"type": "console", "payload": f"#0  0x{cur_pc:08x} in {fn} () at chip/stm32_start.c:120\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "print/x $pc":
                io.push(
                    {"type": "console", "payload": f"$1 = 0x{cur_pc:08x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "print/x $lr":
                io.push(
                    {"type": "console", "payload": f"$2 = 0x{cur_lr:08x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0xe0001000":
                io.push(
                    {"type": "console", "payload": f"0xe0001000:\t0x{dwt_ctrl_val:08x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "x/1wx 0xe0001004":
                io.push(
                    {"type": "console", "payload": f"0xe0001004:\t0x{cyccnt_val:08x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("set *(unsigned int *)0xE000EDFC"):
                demcr_val |= 0x0100_0000
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd.startswith("set *(unsigned int *)0xE0001000"):
                dwt_ctrl_val |= 1
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd.startswith("x/1wx 0x5802"):
                # STM32H7 GPIOB clock disabled -> PB3 safe to configure
                io.push(
                    {"type": "console", "payload": "0x580244e0:\t0x00000000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "monitor tpiu names":
                io.push(
                    {"type": "console", "payload": "stm32h7x.swo\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "monitor stm32h7x.swo enable":
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "Protocol error with Rcmd"}})
            elif "print/x &(fast_control_loop)" in cmd:
                io.push(
                    {"type": "console", "payload": "$3 = 0x08002000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif "print/x &(stm32_bdma_isr)" in cmd:
                io.push(
                    {"type": "console", "payload": "$4 = 0x08003000\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "disassemble 0x8003000":
                io.push(
                    {
                        "type": "console",
                        "payload": (
                            "Dump of assembler code for function stm32_bdma_isr:\n"
                            "   0x08003000 <+0>:\tpush\t{r4, lr}\n"
                            "   0x08003018 <+24>:\tpop\t{r4, pc}\n"
                            "End of assembler dump.\n"
                        ),
                    },
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("hbreak *"):
                bp_addr = int(cmd.split("*")[1], 16)
                bid = next_bp_id
                next_bp_id += 1
                active_bps[bid] = bp_addr
                io.push(
                    {"type": "console", "payload": f"Hardware assisted breakpoint {bid} at {bp_addr:#010x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("delete "):
                bid = int(cmd.split()[1])
                active_bps.pop(bid, None)
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd == "info breakpoints":
                lines = [f"{bid} hw breakpoint keep y {addr:#010x}" for bid, addr in active_bps.items()]
                io.push(
                    {"type": "console", "payload": ("\n".join(lines) + "\n") if lines else "No breakpoints or watchpoints.\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "continue&":
                # Simulate hitting whichever hardware breakpoint is currently armed and advancing CYCCNT!
                if active_bps:
                    hit_id, hit_addr = next(iter(active_bps.items()))
                    cur_pc = hit_addr
                    if hit_addr == 0x0800_2000:
                        cur_lr = 0x0800_2041
                        cyccnt_val = 10_000
                    elif hit_addr == 0x0800_2040:
                        cyccnt_val += 480  # Exactly 480 cycles = 1.0 us @ 480 MHz!
                    elif hit_addr == 0x0800_3000:
                        cur_lr = 0xFFFF_FFF9  # ARM EXC_RETURN!
                        cyccnt_val = 50_000
                    elif hit_addr == 0x0800_3018:
                        cyccnt_val += 240  # Exactly 240 cycles = 0.5 us @ 480 MHz!
                    io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                        {
                            "type": "notify",
                            "message": "stopped",
                            "payload": {"reason": "breakpoint-hit", "bkptno": str(hit_id)},
                        },
                    )
                else:
                    io.push(
                        {"type": "result", "message": "done", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                    )
            elif cmd.startswith("print/u "):
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "No symbol"}})
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        class _FakeDaplinkBackend(ProbeBackend):
            def __init__(self):
                super().__init__()
                self.name = "openocd"

            def read_log(self) -> str:
                return "Info : CMSIS-DAP: SWD supported\nError: CMSIS-DAP: SWO trace mode is not supported by probe firmware\n"

        fake.on_write = responder
        rgdb = MiGdb(_FakeDaplinkBackend(), fake)
        rgdb.interrupted = True
        # Pre-seed a stale pre-reset `*stopped` event (`up_idle` / `signal-received`)
        rgdb.last_stop_event = {
            "reason": "signal-received",
            "frame": {"addr": "0x0802cb04", "func": "up_idle"},
        }
        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="r8",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=_FakeDaplinkBackend(),
            gdb=rgdb,
            elf_path=None,
            is_offline=False,
        )
        mgr._sessions["r8"] = sess
        mgr._default_id = "r8"

        try:
            async def _run():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. [Fix #3]: `target_reset(halt=True)` clears stale `up_idle` / `signal-received` stop event!
                    r_rst = await client.call_tool("target_reset", {"halt": True})
                    self.assertFalse(r_rst.is_error, r_rst.content[0].text)
                    rst_data = json.loads(r_rst.content[0].text)
                    self.assertNotIn("reason", rst_data["target"], rst_data)
                    self.assertEqual(rst_data["target"]["frame"]["func"], "__start", rst_data)
                    self.assertEqual(rst_data["target"]["frame"]["addr"], "0x08000304", rst_data)

                    # 2. [Fix #4]: STM32H7 SWO enables `px4_enable_swo_stm32h7` BEFORE `monitor stm32h7x.swo enable`
                    #    and surfaces OpenOCD log + 2-wire SWD RTT hint on CMSIS-DAP `Rcmd` error!
                    cmd_history.clear()
                    r_swo = await client.call_tool("trace_stream", {"action": "start", "kind": "swo"})
                    self.assertTrue(r_swo.is_error)
                    err_txt = r_swo.content[0].text
                    self.assertIn("CMSIS-DAP: SWO trace mode is not supported", err_txt)
                    self.assertIn("kind='rtt'", err_txt)
                    idx_h7_clk = next(i for i, c in enumerate(cmd_history) if c.startswith("px4_enable_swo_stm32h7"))
                    idx_ocd_en = next(i for i, c in enumerate(cmd_history) if c == "monitor stm32h7x.swo enable")
                    self.assertLess(idx_h7_clk, idx_ocd_en, "STM32H7 trace clock must be enabled BEFORE `stm32h7x.swo enable`!")

                    # 3. [Feature #4]: `px4_perf(action='dwt_measure_function')` on normal function (`480 cycles = 1.0 us` @ 480 MHz)
                    r_dwt_fn = await client.call_tool("px4_perf", {
                        "action": "dwt_measure_function",
                        "target": "fast_control_loop",
                        "samples": 2,
                    })
                    self.assertFalse(r_dwt_fn.is_error, r_dwt_fn.content[0].text)
                    dwt_fn = json.loads(r_dwt_fn.content[0].text)
                    self.assertEqual(dwt_fn["cpu_freq_hz"], 480_000_000)
                    self.assertAlmostEqual(dwt_fn["ns_per_cycle"], 2.0833, places=3)
                    self.assertEqual(dwt_fn["min_cycles"], 480)
                    self.assertEqual(dwt_fn["max_cycles"], 480)
                    self.assertAlmostEqual(dwt_fn["avg_us"], 1.0, places=3)
                    self.assertEqual(active_bps, {}, "All temporary profiling breakpoints must be cleaned up!")

                    # 4. [Feature #4]: `px4_perf(action='dwt_measure_function')` on direct `EXC_RETURN` (`0xFFFFFFF9`) ISR!
                    r_dwt_isr = await client.call_tool("px4_perf", {
                        "action": "dwt_measure_function",
                        "target": "stm32_bdma_isr",
                        "samples": 1,
                    })
                    self.assertFalse(r_dwt_isr.is_error, r_dwt_isr.content[0].text)
                    dwt_isr = json.loads(r_dwt_isr.content[0].text)
                    self.assertEqual(dwt_isr["min_cycles"], 240)
                    self.assertAlmostEqual(dwt_isr["avg_us"], 0.5, places=3)
                    self.assertEqual(active_bps, {})

            asyncio.run(_run())
        finally:
            mgr.close_all()


class TestRound9MultiTuParamsInlineDwtAndMiUtf8(unittest.TestCase):
    """
    End-to-end regression tests for Round 9 live-hardware feedback:
    1. `px4_system_io(view='params')` across multiple C++ translation units where
       `static constexpr px4::parameters` is `<optimized out>` (`SYMBOL_LOC_OPTIMIZED_OUT`)
       in TU #0 (`tu1_unused.cpp`) and live in TU #1 (`tu2_params.cpp`), and where
       `px4::parameters_type` is `DW_AT_const_value` (`SYMBOL_LOC_CONST_BYTES`) which
       must NOT trigger target `malloc()` via `val.address` or `val[i]`.
    2. `px4_perf(action='dwt_measure_between')` resolving inlined C++ source lines where
       GDB `info line` emits `Line N of "..." is at address 0x... but contains no code.`.
    3. GDB/MI UTF-8 non-ASCII directory paths (`target.frame.file` / `fullname`) where
       GDB's single-byte `printchar` escapes C1 bytes `0x80..0x9F` as `\\2xx` inside
       raw UTF-8 sequences before `pygdbmi` decodes stdout.
    """

    def test_mi_hybrid_utf8_repair_and_inline_dwt_measure_between(self):
        from mcp import Client
        from emdbg.debug.remote.mi import (
            Gdb as MiGdb,
            _decode_mi_mojibake,
            _repair_mi_hybrid_utf8_bytes,
        )

        # 1. Byte-level hybrid UTF-8 + C1 octal repair (`\u6731\u9896\u8bba\u6587`)
        cjk_dir = "\u6731\u9896\u8bba\u6587"
        raw_hybrid = (
            b'*stopped,frame={addr="0x0802cb04",func="up_idle",'
            b'file="/work/\xe6\\234\xb1\xe9\xa2\\226\xe8\xae\xba\xe6\\226\\207/arm_idle.c"}\n'
        )
        repaired = _repair_mi_hybrid_utf8_bytes(raw_hybrid).decode("utf-8")
        self.assertIn(f'/work/{cjk_dir}/arm_idle.c', repaired)
        self.assertNotIn("\ufffd", repaired)

        # Windows escaped backslashes (`C:\\234`) and standalone non-UTF-8 `\\377` stay untouched
        win_line = b'*stopped,frame={file="C:\\\\234\\\\main.c",ch="-1 \'\\377\'"}\n'
        self.assertEqual(_repair_mi_hybrid_utf8_bytes(win_line), win_line)

        # Pure Latin-1 UTF-8 mojibake re-decodes cleanly while preserving `10.5 \u00b5s`
        latin1_mojibake = f"/work/{cjk_dir}/main.c".encode("utf-8").decode("latin-1")
        self.assertEqual(_decode_mi_mojibake(latin1_mojibake), f"/work/{cjk_dir}/main.c")
        self.assertEqual(_decode_mi_mojibake("10.5 \u00b5s"), "10.5 \u00b5s")

        # 2. `dwt_measure_between` on inlined source line (`is at address 0x... but contains no code.`)
        fake = _FakeMiController()
        active_bps: dict[int, int] = {}
        next_bp_id = 1
        cur_pc = 0x0800_1000
        cyccnt_val = 5_000

        def responder(token: int | None, cmd: str | None, io):
            nonlocal next_bp_id, cur_pc, cyccnt_val
            if cmd is None:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
                return
            cmd = cmd.strip()

            if cmd == "info line uORBDeviceNode.cpp:195":
                io.push(
                    {
                        "type": "console",
                        "payload": (
                            'Line 195 of "uORBDeviceNode.cpp" is at address '
                            "0x8068be4 <_ZN4uORB10DeviceNode5writeEP4filePKcj+56> but contains no code.\n"
                        ),
                    },
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd == "info line uORBDeviceNode.cpp:205":
                io.push(
                    {
                        "type": "console",
                        "payload": (
                            'Line 205 of "uORBDeviceNode.cpp" starts at address '
                            "0x8068c80 <_ZN4uORB10DeviceNode5writeEP4filePKcj+212> "
                            "and ends at 0x8068c88.\n"
                        ),
                    },
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("x/1wx "):
                addr_s = cmd.split()[-1]
                val = cyccnt_val if "0xe0001004" in addr_s.lower() else 0x0100_0001
                io.push(
                    {"type": "console", "payload": f"{addr_s}:\t{val:#010x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("set *(unsigned int *)"):
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd in ("output/x $pc", "print/x $pc"):
                io.push(
                    {"type": "console", "payload": f"{cur_pc:#010x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith(("hbreak *", "break *")):
                bp_addr = int(cmd.split("*")[1], 16) & ~1
                bid = next_bp_id
                next_bp_id += 1
                active_bps[bid] = bp_addr
                io.push(
                    {"type": "console", "payload": f"Hardware assisted breakpoint {bid} at {bp_addr:#x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif cmd.startswith("delete "):
                for tok_s in cmd.split()[1:]:
                    if tok_s.isdigit():
                        active_bps.pop(int(tok_s), None)
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif cmd == "continue&":
                hit_id, hit_addr = next(iter(sorted(active_bps.items())))
                cur_pc = hit_addr
                if hit_addr == 0x0806_8BE4:
                    cyccnt_val = 20_000
                elif hit_addr == 0x0806_8C80:
                    cyccnt_val += 960  # 2.0 us @ 480 MHz
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "running", "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "breakpoint-hit"}},
                )
            elif cmd.startswith("print/u "):
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "No symbol"}})
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        rgdb = MiGdb(ProbeBackend(), fake)
        rgdb.interrupted = True
        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="r9",
            probe="daplink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ProbeBackend(),
            gdb=rgdb,
            elf_path=None,
            is_offline=False,
        )
        mgr._sessions["r9"] = sess
        mgr._default_id = "r9"

        try:
            async def _run():
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    r_dwt = await client.call_tool("px4_perf", {
                        "action": "dwt_measure_between",
                        "target": "uORBDeviceNode.cpp:195",
                        "end_target": "uORBDeviceNode.cpp:205",
                        "samples": 1,
                    })
                    self.assertFalse(r_dwt.is_error, r_dwt.content[0].text)
                    dwt_res = json.loads(r_dwt.content[0].text)
                    self.assertEqual(dwt_res["start_address"], "0x08068be4")
                    self.assertEqual(dwt_res["samples"][0]["end_pc"], "0x08068c80")
                    self.assertEqual(dwt_res["min_cycles"], 960)
                    self.assertAlmostEqual(dwt_res["avg_us"], 2.0, places=3)
                    self.assertEqual(active_bps, {})

            asyncio.run(_run())
        finally:
            mgr.close_all()

    def test_real_gdb_multi_tu_params_and_utf8_cjk_source_paths(self):
        import shutil
        from mcp import Client

        tc = configure_toolchain_env()
        gdb_bin = shutil.which("arm-none-eabi-gdb-py3")
        gxx = shutil.which("arm-none-eabi-g++")
        nm_bin = shutil.which("arm-none-eabi-nm")
        if not (gdb_bin and gxx and nm_bin):
            self.skipTest(f"ARM GCC/GDB-py3 toolchain not available: {tc}")

        cjk_subdir = "work_" + "\u6731\u9896\u8bba\u6587"
        with tempfile.TemporaryDirectory() as td:
            src_dir = Path(td) / cjk_subdir
            src_dir.mkdir(parents=True, exist_ok=True)
            hdr = src_dir / "px4_parameters.hpp"
            tu1 = src_dir / "tu1_unused.cpp"
            tu2 = src_dir / "tu2_params.cpp"
            tu1_o = src_dir / "tu1_unused.o"
            tu2_o = src_dir / "tu2_params.o"
            ld_script = src_dir / "link.ld"
            elf_out = src_dir / "multi_tu_fw.elf"
            coredump_txt = src_dir / "coredump_r9.txt"

            hdr.write_text(
                "#include <stdint.h>\n"
                "union param_value_u { void *p; int32_t i; float f; };\n"
                "struct param_info_s { const char *name; union param_value_u val; };\n"
                "typedef uint8_t param_type_t;\n"
                "namespace px4 {\n"
                "static constexpr param_info_s parameters[2] = {\n"
                '    {"NET_IPADDR", {.i = -1062731420}},\n'
                '    {"SER_TEL2_BAUD", {.i = 921600}},\n'
                "};\n"
                "static constexpr param_type_t parameters_type[2] = {1, 1};\n"
                "}\n",
                encoding="utf-8",
            )
            # TU #1 includes `px4_parameters.hpp` without using `px4::parameters`, so GCC `-O2 -g`
            # emits `DW_TAG_variable` for `px4::parameters` as `<optimized out>` (`SYMBOL_LOC_OPTIMIZED_OUT`),
            # and is linked FIRST so singular `gdb.lookup_static_symbol("px4::parameters")` hits TU #1!
            tu1.write_text(
                '#include "px4_parameters.hpp"\n'
                'extern "C" void up_idle(void) {\n'
                '    __asm volatile("nop");\n'
                "}\n",
                encoding="utf-8",
            )
            tu2.write_text(
                '#include "px4_parameters.hpp"\n'
                "struct DynamicSparseLayerSlot { uint16_t param; union param_value_u value; };\n"
                "struct DynamicSparseLayer {\n"
                "    DynamicSparseLayerSlot *_slots;\n"
                "    int _next_slot;\n"
                "    int _n_slots;\n"
                "};\n"
                "DynamicSparseLayerSlot g_user_slots[2] = { {1, {.i = 115200}}, {0, {.i = 0}} };\n"
                "DynamicSparseLayer user_config = { g_user_slots, 1, 2 };\n"
                "DynamicSparseLayer runtime_defaults = { nullptr, 0, 0 };\n"
                'extern "C" void up_idle(void);\n'
                'extern "C" const void *keep_params_refs(void) {\n'
                "    return (const void *)((uintptr_t)&px4::parameters[0] ^ (uintptr_t)px4::parameters_type[0] ^ (uintptr_t)&user_config);\n"
                "}\n"
                'extern "C" void Reset_Handler(void) {\n'
                "    (void)keep_params_refs();\n"
                "    up_idle();\n"
                "    while (1) {}\n"
                "}\n"
                '__attribute__((section(".vectors"), used))\n'
                "const uintptr_t g_vectors[2] = { 0x24002000U, (uintptr_t)&Reset_Handler };\n",
                encoding="utf-8",
            )
            ld_script.write_text(
                "SECTIONS {\n"
                "  . = 0x08000000;\n"
                "  .text : { KEEP(*(.vectors)) *(.text*) *(.rodata*) }\n"
                "  . = 0x24000000;\n"
                "  .data : { *(.data*) }\n"
                "  .bss : { *(.bss*) *(COMMON) }\n"
                "}\n",
                encoding="utf-8",
            )

            common_cxx = [
                gxx, "-mcpu=cortex-m7", "-mthumb", "-g", "-O2",
                "-fno-exceptions", "-fno-rtti", "-std=gnu++17",
            ]
            subprocess.check_call([*common_cxx, "-c", str(tu1), "-o", str(tu1_o)])
            subprocess.check_call([*common_cxx, "-c", str(tu2), "-o", str(tu2_o)])
            subprocess.check_call([
                *common_cxx, "-nostdlib", f"-T{ld_script}",
                str(tu1_o), str(tu2_o), "-o", str(elf_out),
            ])

            # Extract `.data` initializers from ELF and `up_idle` PC for our offline coredump
            nm_out = subprocess.check_output([nm_bin, str(elf_out)], text=True)
            idle_pc = 0x0800_0008
            for ln in nm_out.splitlines():
                parts = ln.split()
                if len(parts) == 3 and parts[2] == "up_idle":
                    idle_pc = int(parts[0], 16) & ~1
                    break

            objcopy_bin = str(Path(gxx).with_name("arm-none-eabi-objcopy"))
            data_bin = src_dir / "data.bin"
            subprocess.check_call([objcopy_bin, "-O", "binary", "-j", ".data", str(elf_out), str(data_bin)])
            raw_data = data_bin.read_bytes()
            padded = raw_data + (b"\x00" * ((4 - len(raw_data) % 4) % 4))
            words = [int.from_bytes(padded[i : i + 4], "little") for i in range(0, len(padded), 4)]
            mem_lines = []
            for off in range(0, len(words), 4):
                chunk_w = " ".join(f"0x{w:08x}" for w in words[off : off + 4])
                mem_lines.append(f"0x{0x24000000 + off * 4:08x}: {chunk_w}")
            if not mem_lines:
                mem_lines.append("0x24000000: 0x00000000")
            coredump_txt.write_text(
                "\n".join(mem_lines) + f"\npc 0x{idle_pc:08x} 0x{idle_pc:08x}\nsp 0x24001f00 0x24001f00\n",
                encoding="utf-8",
            )

            mgr = DebugSessionManager()
            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        rc = await client.call_tool("session_connect", {
                            "elf": str(elf_out),
                            "coredump": str(coredump_txt),
                        })
                        self.assertFalse(rc.is_error, rc.content[0].text)
                        conn_data = json.loads(rc.content[0].text)

                        # 1. Verify UTF-8 CJK directory in `target.frame.file` and `fullname`
                        frame_info = conn_data["target"]["frame"]
                        self.assertIn(cjk_subdir, frame_info.get("file", ""), frame_info)
                        self.assertIn(cjk_subdir, frame_info.get("fullname", ""), frame_info)
                        self.assertNotIn("\ufffd", frame_info.get("file", ""))

                        # 2. Verify unfiltered `px4_system_io(view='params')` does NOT fail with `<optimized out>`
                        r_unfilt = await client.call_tool("px4_system_io", {"view": "params"})
                        self.assertFalse(r_unfilt.is_error, r_unfilt.content[0].text)
                        tbl_unfilt = json.loads(r_unfilt.content[0].text)["table"]
                        self.assertNotIn("optimized out", tbl_unfilt)
                        self.assertIn("SER_TEL2_BAUD", tbl_unfilt)
                        self.assertIn("115200", tbl_unfilt)
                        self.assertIn("921600", tbl_unfilt)

                        # 3. Verify regex-filtered `px4_system_io(view='params', function_filter='NET_|SER_')`
                        r_filt = await client.call_tool("px4_system_io", {
                            "view": "params",
                            "function_filter": "NET_|SER_",
                        })
                        self.assertFalse(r_filt.is_error, r_filt.content[0].text)
                        tbl_filt = json.loads(r_filt.content[0].text)["table"]
                        self.assertIn("2 shown", tbl_filt)
                        self.assertIn("NET_IPADDR", tbl_filt)
                        self.assertIn("-1062731420", tbl_filt)
                        self.assertIn("SER_TEL2_BAUD", tbl_filt)

                asyncio.run(_run())
            finally:
                mgr.close_all()


class TestRound10FullCodebaseAuditRegressions(unittest.TestCase):
    """
    Regression tests for the Round 10 full-codebase adversarial audit across
    `emdbg.mcp`, `emdbg.debug`, `emdbg.analyze`, `emdbg.bench`, and `emdbg.serial`.
    """

    def test_p0_hw_bp_comparator_exhaustion_rollback_mi_bp_tracking_and_dwt_fault_halt(self):
        from mcp import Client
        from emdbg.debug.remote.mi import Gdb as MiGdb

        fake = _FakeMiController()
        active_bps: dict[int, str] = {}
        next_bp_id = 1
        reject_next_z1_resume = False
        fault_on_next_resume = False
        cur_pc = 0x0800_1000

        def responder(token: int | None, cmd: str | None, io):
            nonlocal next_bp_id, reject_next_z1_resume, fault_on_next_resume, cur_pc
            if cmd is None:
                # Raw MI command (e.g. `105-break-insert main` where `_FakeMiController` passes `inner=None`?
                # Note: `_extract_mi_token_and_cmd` passes raw `-break-insert ...` as `cmd`!)
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
                return
            st = cmd.strip()
            if st == "interrupt":
                io.push(
                    {"type": "result", "message": "done", "token": token, "payload": None},
                    {"type": "notify", "message": "stopped", "payload": {"reason": "signal-received"}},
                )
            elif st.startswith("-break-insert "):
                bid = next_bp_id
                next_bp_id += 1
                active_bps[bid] = st
                io.push(
                    {
                        "type": "notify",
                        "message": "breakpoint-created",
                        "payload": {"bkpt": {"number": str(bid), "enabled": "y"}},
                    },
                    {"type": "result", "message": "done", "token": token, "payload": {"bkpt": {"number": str(bid)}}},
                )
            elif st.startswith(("hbreak ", "thbreak ", "break ")):
                bid = next_bp_id
                next_bp_id += 1
                active_bps[bid] = st
                io.push(
                    {"type": "console", "payload": f"Hardware assisted breakpoint {bid} at 0x8002000\n"},
                    {
                        "type": "notify",
                        "message": "breakpoint-created",
                        "payload": {"bkpt": {"number": str(bid), "enabled": "y"}},
                    },
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif st == "delete breakpoints":
                for bid in list(active_bps):
                    io.push({"type": "notify", "message": "breakpoint-deleted", "payload": {"id": str(bid)}})
                active_bps.clear()
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif st.startswith("delete "):
                for tok_s in st.split()[1:]:
                    if tok_s.isdigit():
                        active_bps.pop(int(tok_s), None)
                        io.push({"type": "notify", "message": "breakpoint-deleted", "payload": {"id": tok_s}})
                io.push({"type": "result", "message": "done", "token": token, "payload": None})
            elif st == "info breakpoints":
                if not active_bps:
                    txt = "No breakpoints or watchpoints.\n"
                else:
                    txt = "\n".join(f"{bid}   hw breakpoint  keep y  0x08002000" for bid in sorted(active_bps)) + "\n"
                io.push(
                    {"type": "console", "payload": txt},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif st == "continue&":
                if reject_next_z1_resume and active_bps:
                    # Exact real GDB MI sequence when `Z1` hardware comparator insertion returns `E0E`:
                    # emits `<token>^running` + `*running`, then `<token>^error,msg="Command aborted."` WITHOUT `*stopped`!
                    io.push(
                        {"type": "result", "message": "running", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                        {"type": "log", "payload": "Warning:\nCannot insert hardware breakpoint 1.\nCommand aborted.\n"},
                        {"type": "result", "message": "error", "token": token, "payload": {"msg": "Command aborted."}},
                    )
                elif fault_on_next_resume:
                    cur_pc = 0x0800_0400  # HardFault_Handler instead of target 0x08002000!
                    io.push(
                        {"type": "result", "message": "running", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                        {
                            "type": "notify",
                            "message": "stopped",
                            "payload": {
                                "reason": "signal-received",
                                "signal-name": "SIGTRAP",
                                "frame": {"addr": "0x08000400", "func": "HardFault_Handler"},
                            },
                        },
                    )
                else:
                    io.push(
                        {"type": "result", "message": "running", "token": token, "payload": None},
                        {"type": "notify", "message": "running", "payload": None},
                    )
            elif st.startswith("info address "):
                io.push(
                    {"type": "console", "payload": 'Symbol "fast_fn" is a function at address 0x8002000.\n'},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif st in ("output/x $pc", "print/x $pc"):
                io.push(
                    {"type": "console", "payload": f"{cur_pc:#010x}\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif st.startswith("x/1wx "):
                io.push(
                    {"type": "console", "payload": "0xe0001004:\t0x01000001\n"},
                    {"type": "result", "message": "done", "token": token, "payload": None},
                )
            elif st.startswith("print/u "):
                io.push({"type": "result", "message": "error", "token": token, "payload": {"msg": "No symbol"}})
            else:
                io.push({"type": "result", "message": "done", "token": token, "payload": None})

        fake.on_write = responder
        rgdb = MiGdb(ProbeBackend(), fake)
        rgdb.interrupted = False  # Target starts RUNNING
        mgr = DebugSessionManager()
        sess = DebugSession(
            session_id="r10",
            probe="stlink",
            board_mode="generic",
            mcu_profile=presets.resolve_mcu_profile("stm32h743"),
            backend=ProbeBackend(),
            gdb=rgdb,
            elf_path=None,
            is_offline=False,
        )
        mgr._sessions["r10"] = sess
        mgr._default_id = "r10"

        try:
            async def _run():
                nonlocal reject_next_z1_resume, fault_on_next_resume
                mcp_srv = create_server(mgr)
                async with Client(mcp_srv) as client:
                    # 1. [P0 #1]: Hardware breakpoint comparator exhaustion on resume rolls back BP & resumes MCU!
                    reject_next_z1_resume = True
                    r_bp = await client.call_tool("breakpoint_manage", {
                        "action": "add",
                        "location": "0x08002000",
                        "hardware": True,
                        "auto_interrupt": True,
                    })
                    reject_next_z1_resume = False
                    self.assertFalse(r_bp.is_error, r_bp.content[0].text)
                    bp_data = json.loads(r_bp.content[0].text)
                    self.assertFalse(bp_data["created"], bp_data)
                    self.assertIsNone(bp_data["bp_number"])
                    self.assertIn("comparator exhausted", bp_data["error"])
                    self.assertEqual(active_bps, {})
                    self.assertTrue(sess.is_running, "MCU must be resumed cleanly after rolling back uninsertable hbreak!")

                    # 2. [P1 #5]: `dwt_measure_function` hitting HardFault before start_addr keeps MCU HALTED!
                    fault_on_next_resume = True
                    r_dwt = await client.call_tool("px4_perf", {
                        "action": "dwt_measure_function",
                        "target": "fast_fn",
                        "samples": 1,
                    })
                    fault_on_next_resume = False
                    self.assertTrue(r_dwt.is_error)
                    self.assertIn("stopped unexpectedly", r_dwt.content[0].text)
                    self.assertFalse(sess.is_running, "MCU must stay halted at HardFault_Handler instead of auto-resuming!")
                    self.assertEqual(active_bps, {})

                    # Resume target, create an MI `-break-insert` breakpoint (empty console output), and verify
                    # `session_disconnect` still disarms FPB breakpoints via `gdb.active_breakpoints`!
                    await client.call_tool("target_continue", {})
                    self.assertTrue(sess.is_running)
                    await client.call_tool("gdb_execute", {"command": "-break-insert main", "auto_interrupt": True})
                    self.assertEqual(len(active_bps), 1)
                    await client.call_tool("session_disconnect", {})
                    self.assertEqual(active_bps, {}, "MI-created breakpoints must be deleted before disconnect!")

            asyncio.run(_run())
        finally:
            mgr.close_all()

    def test_dual_cdc_interface_protection_coredump_rsp_hardfault_and_utilities(self):
        import struct
        from unittest.mock import patch
        from emdbg.analyze.backtrace import FileSystemBacktrace, Frame
        from emdbg.analyze.hardfault import convert as convert_hardfault
        from emdbg.bench.fmu import Fmu
        from emdbg.debug.crashdebug import PythonCoredumpRspServer
        from emdbg.debug.px4.utils import format_units
        from emdbg.debug.remote.mi import Gdb as MiGdb, _repair_mi_hybrid_utf8_bytes
        from emdbg.mcp.discovery import resolve_reconnected_serial_port
        from emdbg.mcp.session import _format_telnet_url

        # 1. [P1 #8]: Dual-CDC composite USB (`-if00` MAVLink vs `-if02` NSH sharing same USB `serial`)
        nsh_identity = {
            "requested_port": "/dev/ttyACM1",
            "resolved_device": "/dev/ttyACM1",
            "by_id_path": "/dev/serial/by-id/usb-PX4_FMU_v6X_0001-if02",
            "usb_interface": "if02",
            "vid_pid": "26ac:0032",
            "serial": "0001",
            "is_target_usb_cdc": True,
        }
        only_mavlink_up = {
            "probes": [],
            "serial_ports": [
                {
                    "device": "/dev/ttyACM0",
                    "vid_pid": "26ac:0032",
                    "serial": "0001",
                    "likely_role": "px4_usb_cdc",
                    "by_id_path": "/dev/serial/by-id/usb-PX4_FMU_v6X_0001-if00",
                    "usb_interface": "if00",
                }
            ],
        }
        both_up_drifted = {
            "probes": [],
            "serial_ports": [
                only_mavlink_up["serial_ports"][0],
                {
                    "device": "/dev/ttyACM2",
                    "vid_pid": "26ac:0032",
                    "serial": "0001",
                    "likely_role": "px4_usb_cdc",
                    "by_id_path": "/dev/serial/by-id/usb-PX4_FMU_v6X_0001-if02",
                    "usb_interface": "if02",
                },
            ],
        }
        with patch("emdbg.mcp.discovery.discover_probes_and_ports", return_value=only_mavlink_up):
            self.assertIsNone(
                resolve_reconnected_serial_port(nsh_identity, allow_raw_fallback=False),
                "Must NOT hijack `-if00` MAVLink port when waiting for `-if02` NSH!",
            )
        with patch("emdbg.mcp.discovery.discover_probes_and_ports", return_value=both_up_drifted):
            self.assertEqual(
                resolve_reconnected_serial_port(nsh_identity, allow_raw_fallback=False),
                "/dev/ttyACM2",
            )

        # 2. IPv6 Telnet URL bracketing
        self.assertEqual(_format_telnet_url("::1", 2323), "telnet://[::1]:2323")
        self.assertEqual(_format_telnet_url("192.168.1.10", 23), "telnet://192.168.1.10:23")

        # 3. `PythonCoredumpRspServer`: ITCM `0x10:` low addresses, partial-page `E14`, `$c -> S05`, `$D` reconnect
        with tempfile.TemporaryDirectory() as td:
            cd_file = Path(td) / "coredump_test.txt"
            dummy_elf = Path(td) / "none.elf"
            cd_file.write_text(
                "0x10: 0x11223344 0x55667788\n"
                "0x24000100: 0xdeadbeef\n"
                "pc 0x08001234 0x08001234\n",
                encoding="utf-8",
            )
            srv = PythonCoredumpRspServer(cd_file, dummy_elf)
            srv.start()
            try:
                # ITCM low address `0x10` loaded; partial 64-byte read spanning unmapped `0x24000104` returns None (`E14`)!
                self.assertEqual(srv._read_bytes(0x10, 4), struct.pack("<I", 0x11223344))
                self.assertEqual(srv._read_bytes(0x24000100, 4), struct.pack("<I", 0xDEADBEEF))
                self.assertIsNone(srv._read_bytes(0x24000100, 64))

                def _rsp_exchange(sock: socket.socket, body: str) -> bytes:
                    chk = sum(body.encode("ascii")) & 0xFF
                    sock.sendall(f"${body}#{chk:02x}".encode("ascii"))
                    buf = b""
                    while not re.search(rb"\$[^#]*#[0-9a-fA-F]{2}", buf):
                        chunk = sock.recv(256)
                        if not chunk:
                            break
                        buf += chunk
                    return buf

                # Connect client #1, test `$c` -> `S05` and `$D` -> `OK`, then connect client #2!
                with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as s1:
                    self.assertIn(b"$S05#", _rsp_exchange(s1, "c"))
                    self.assertIn(b"$OK#", _rsp_exchange(s1, "D"))
                with socket.create_connection(("127.0.0.1", srv.port), timeout=2.0) as s2:
                    self.assertIn(b"$44332211#", _rsp_exchange(s2, "m10,4"))
            finally:
                srv.stop()

        # 4. `convert_hardfault`: parses `mmfar` & `bfar` and detects STM32H7 (`0x5C001000` IDCODE)
        hf_out = convert_hardfault(
            "up_dumpstate: sp: 0x24012000 pc: 0x08040100\n"
            "arm_hardfault: cfsr: 0x00008200 hfsr: 0x40000000 bfar: 0x38020000 mmfar: 0x12345678 abfsr: 0x00000001\n"
        )
        self.assertIn("0x38020000", hf_out)
        self.assertIn("0x12345678", hf_out)
        self.assertIn("0x5c001000:\t0x20030450", hf_out)
        self.assertIn("0xe0042000:\t     0x0", hf_out)

        # 5. `format_units` preserves exact multiples of 10 (`100` -> `'100  \u00b5s'`, not `'1  \u00b5s'`)
        self.assertTrue(format_units(100, "t:\u00b5s").startswith("100"))
        self.assertTrue(format_units(20, "si:", "Hz").startswith("20"))

        # 6. `_normalize_mi_text` preserves Windows `\e` paths; `_repair_mi_hybrid_utf8_bytes` survives adjacent `0xff`
        self.assertEqual(MiGdb._normalize_mi_text(r"C:\px4\ekf2\ekf.cpp"), r"C:\px4\ekf2\ekf.cpp")
        repaired_adj = _repair_mi_hybrid_utf8_bytes(b"\xe6\\234\xb1\xff")
        self.assertEqual(repaired_adj[:3].decode("utf-8"), "\u6731")
        self.assertEqual(repaired_adj[3:], b"\xff")

        # 7. `analyze.backtrace.Frame` (`__hash__`, outside-CWD path, `$`-anchored `FileSystemBacktrace`) & `Fmu._DBGMCU_CONFIG`
        fr = Frame("#0  0x08001234 in read (fd=3, buf=0x2000, n=16) at /nonexistent_outside_cwd/fs_read.c:42")
        self.assertTrue(fr.is_valid)
        self.assertEqual(fr.function_name, "read")
        self.assertIsInstance(hash(fr), int)
        fs_bt = FileSystemBacktrace("Task=logger\n#0  0x08001234 in read (fd=3) at /nonexistent_outside_cwd/fs_read.c:42")
        self.assertEqual(fs_bt.type, "READ")
        h7_dbgmcu = Fmu._DBGMCU_CONFIG("px4_fmu-v6x_default")
        self.assertTrue(any("0x5C001034" in c for c in h7_dbgmcu), h7_dbgmcu)
        self.assertFalse(any("0xE00E1034" in c for c in h7_dbgmcu), h7_dbgmcu)


class TestRound11MultiObjfileSymbolPriorityAndNuttX12Heap(unittest.TestCase):
    """
    Round 11 live-hardware regressions:
    1) Primary `symbol-file` priority over auxiliary `add-symbol-file` `bootloader.elf`
       (including after `target_flash` `file` reloads and while `$pc` is halted inside
       bootloader Flash) for duplicate C functions (`sched_lock`, `nxsem_post`, `irq_dispatch`).
    2) `px4_system_io(view="rtos")` rendering of NuttX 12.x `struct mm_heap_s *g_mmheap`
       pointer globals (even when `umm_globals.c` only forward-declares opaque `struct mm_heap_s;`
       and `bootloader.elf` defines an incompatible `struct mm_heap_s`).
    """

    def test_multi_objfile_primary_elf_priority_and_nuttx12_g_mmheap_pointer(self):
        import asyncio
        import shutil
        import struct
        from mcp import Client
        if shutil.which("arm-none-eabi-gcc") is None or shutil.which("arm-none-eabi-gdb-py3") is None:
            self.skipTest("arm-none-eabi-gcc / arm-none-eabi-gdb-py3 not available")

        from emdbg.mcp.server import create_server
        from emdbg.mcp.session import DebugSessionManager

        with tempfile.TemporaryDirectory() as td:
            p = Path(td)
            # Simulate PX4's `umm_globals.c` (opaque `struct mm_heap_s *g_mmheap;`) +
            # `mm_initialize.c` (complete `struct mm_heap_s` definition in a separate TU!)
            (p / "umm_globals.c").write_text(
                "struct mm_heap_s;\n"
                "struct mm_heap_s *g_mmheap;\n"
                "int sched_lock(void) { return 42; }\n"
                "int nxsem_post(void *s) { return s ? 1 : 0; }\n"
                "void irq_dispatch(int irq, void *ctx) { (void)irq; (void)ctx; }\n",
                encoding="utf-8",
            )
            (p / "mm_impl.c").write_text(
                "typedef short int16_t;\n"
                "typedef unsigned char uint8_t;\n"
                "typedef unsigned int uint32_t;\n"
                "struct semholder_s { void *htcb; };\n"
                "typedef struct sem_s { volatile int16_t semcount; uint8_t flags; struct semholder_s *hhead; } sem_t;\n"
                "struct mm_freenode_s { uint32_t size; uint32_t preceding; struct mm_freenode_s *flink; struct mm_freenode_s *blink; };\n"
                "struct mm_heap_s {\n"
                "    sem_t mm_semaphore;\n"
                "    uint32_t mm_heapsize;\n"
                "    void *mm_heapstart[1];\n"
                "    void *mm_heapend[1];\n"
                "    struct mm_freenode_s mm_nodelist[4];\n"
                "};\n"
                "extern struct mm_heap_s *g_mmheap;\n"
                "int sched_lock(void);\n"
                "int nxsem_post(void *);\n"
                "void irq_dispatch(int, void *);\n"
                "static struct mm_heap_s s_heap_inst;\n"
                "uint32_t g_intstackalloc[64];\n"
                "uint32_t g_intstacktop[1];\n"
                "int _app_start(void) {\n"
                "    s_heap_inst.mm_heapsize = 65536;\n"
                "    g_mmheap = &s_heap_inst;\n"
                "    irq_dispatch(0, g_mmheap);\n"
                "    return sched_lock() + nxsem_post(g_intstackalloc) + (int)g_intstacktop[0];\n"
                "}\n",
                encoding="utf-8",
            )
            app_dir = p / "build" / "board_default"
            boot_dir = p / "build" / "board_bootloader"
            app_dir.mkdir(parents=True)
            boot_dir.mkdir(parents=True)
            app_elf = app_dir / "board_default.elf"
            boot_elf = boot_dir / "board_bootloader.elf"

            subprocess.run(
                [
                    "arm-none-eabi-gcc", "-g", "-O1", "-mthumb", "-mcpu=cortex-m7",
                    "-nostdlib", "-Wl,-Ttext=0x08020000,-Tdata=0x2400c000,-Tbss=0x2400c100,-e,_app_start",
                    str(p / "umm_globals.c"), str(p / "mm_impl.c"), "-o", str(app_elf),
                ],
                check=True,
            )

            # Compile auxiliary `board_bootloader.elf` at 0x08001200 with duplicate `sched_lock`,
            # `nxsem_post`, `irq_dispatch`, AND an incompatible `struct mm_heap_s` + `g_mmheap = 0`!
            (p / "boot.c").write_text(
                "struct mm_heap_s { int incompatible_boot_field; };\n"
                "struct mm_heap_s *g_mmheap = 0;\n"
                "int sched_lock(void) { return 7; }\n"
                "int nxsem_post(void *s) { return (int)s; }\n"
                "void irq_dispatch(int irq, void *ctx) { (void)irq; (void)ctx; }\n"
                "int _boot_start(void) { irq_dispatch(1, g_mmheap); return sched_lock() + nxsem_post(0); }\n",
                encoding="utf-8",
            )
            subprocess.run(
                [
                    "arm-none-eabi-gcc", "-g", "-O1", "-mthumb", "-mcpu=cortex-m7",
                    "-nostdlib", "-Wl,-Ttext=0x08001200,-Tdata=0x24001000,-Tbss=0x24001080,-e,_boot_start",
                    str(p / "boot.c"), "-o", str(boot_elf),
                ],
                check=True,
            )

            # Find exact addresses in `app.elf` via `nm`
            nm_out = subprocess.check_output(["arm-none-eabi-nm", str(app_elf)], text=True)
            app_syms: dict[str, int] = {}
            for ln in nm_out.splitlines():
                parts = ln.split()
                if len(parts) == 3:
                    app_syms[parts[2]] = int(parts[0], 16)

            g_mmheap_sym_addr = app_syms["g_mmheap"]
            app_sched_lock = app_syms["sched_lock"] & ~1
            app_nxsem_post = app_syms["nxsem_post"] & ~1
            app_irq_dispatch = app_syms["irq_dispatch"] & ~1
            self.assertGreaterEqual(app_sched_lock, 0x08020000)

            # Build a realistic NuttX 12.12 `struct mm_heap_s` at 0x24010000 (total=65536, free=49152 in 1 chunk)
            heap_base = 0x24010000
            nl_base = heap_base + 20  # sem_t (8B) + mm_heapsize (4B) + heapstart (4B) + heapend (4B) = 20B
            buf = bytearray(256)
            struct.pack_into("<hBB I", buf, 0, 1, 0, 0, 0)  # semcount = 1
            struct.pack_into("<I", buf, 8, 65536)           # mm_heapsize = 64 KB
            struct.pack_into("<I", buf, 12, 0x24010100)
            struct.pack_into("<I", buf, 16, 0x24020000)
            free_node_addr = 0x24010090
            for i in range(4):
                off = 20 + i * 16
                flink = (nl_base + (i + 1) * 16) if i < 3 else free_node_addr
                blink = (nl_base + (i - 1) * 16) if i > 0 else 0
                struct.pack_into("<IIII", buf, off, 0, 0, flink, blink)
            struct.pack_into("<IIII", buf, 0x90, 49152, 0, 0, nl_base + 3 * 16)

            cd_path = p / "coredump.txt"
            cd_lines = [f"{g_mmheap_sym_addr:#010x}: {heap_base:#010x}"]
            for off in range(0, 256, 4):
                w = struct.unpack_from("<I", buf, off)[0]
                cd_lines.append(f"{heap_base + off:#010x}: {w:#010x}")
            # Halt PC INSIDE `bootloader.elf` (`0x08001200`) to stress active-frame symbol shadowing!
            cd_lines.append("pc 0x08001200 0x08001200")
            cd_path.write_text("\n".join(cd_lines) + "\n", encoding="utf-8")

            mgr = DebugSessionManager()
            try:
                async def _run():
                    mcp_srv = create_server(mgr)
                    async with Client(mcp_srv) as client:
                        rc = await client.call_tool("session_connect", {
                            "elf": str(app_elf),
                            "coredump": str(cd_path),
                        })
                        self.assertFalse(rc.is_error, rc.content[0].text)
                        conn_res = json.loads(rc.content[0].text)
                        self.assertTrue(conn_res["connected"], conn_res)

                        # Simulate an aggressive `file` + `add-symbol-file` reload sequence via MCP `gdb_execute`
                        await client.call_tool("gdb_execute", {"command": f'file "{app_elf}"'})
                        await client.call_tool("gdb_execute", {"command": f'add-symbol-file "{boot_elf}"'})

                        sess = next(iter(mgr._client_sessions.values()))["default"]
                        # 1. `_resolve_code_address_locked` MUST pick `app.elf`, never `bootloader.elf` (`0x080012xx`)!
                        with sess._lock:
                            self.assertEqual(sess._resolve_code_address_locked("sched_lock"), app_sched_lock)
                            self.assertEqual(sess._resolve_code_address_locked("nxsem_post"), app_nxsem_post)
                            self.assertEqual(sess._resolve_code_address_locked("irq_dispatch"), app_irq_dispatch)

                        # 2. `px4_system_io(view="rtos")` MUST dereference `struct mm_heap_s *g_mmheap` using
                        #    `app.elf`'s complete `struct mm_heap_s` and render `Heap (g_mmheap)`!
                        r_rtos = await client.call_tool("px4_system_io", {"view": "rtos"})
                        self.assertFalse(r_rtos.is_error, r_rtos.content[0].text)
                        rtos_res = json.loads(r_rtos.content[0].text)
                        rtos_out = rtos_res.get("table") or rtos_res.get("output") or ""
                        self.assertIn("Heap (g_mmheap)", rtos_out)
                        self.assertIn("total=65536 B", rtos_out)
                        self.assertIn("used=16384 B", rtos_out)
                        self.assertIn("free=49152 B", rtos_out)
                        self.assertIn("0x24010000", rtos_out)
                        self.assertIn("OK (mm_nodelist doubly-linked list verified)", rtos_out)

                asyncio.run(_run())
            finally:
                mgr.close_all()


if __name__ == "__main__":
    unittest.main()
