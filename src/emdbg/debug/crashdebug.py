# Copyright (c) 2020-2022, Niklas Hauser
# Copyright (c) 2023, Auterion AG
# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: crashdebug.md
"""

from __future__ import annotations

import os
import platform
import re
import shlex
import shutil
import socket
import struct
import tempfile
import threading
from pathlib import Path

from .backend import ProbeBackend

# Standard GDB ARMv7-M + FPv5-D16 target description XML (`r0..r12, sp, lr, pc, xpsr`,
# system registers `msp, psp, primask, basepri, faultmask, control`, and `d0..d15, fpscr`
# from which GDB automatically synthesizes `s0..s31`).
_CORTEX_M_TARGET_XML = """<?xml version="1.0"?>
<!DOCTYPE target SYSTEM "gdb-target.dtd">
<target version="1.0">
  <architecture>arm</architecture>
  <feature name="org.gnu.gdb.arm.m-profile">
    <reg name="r0" bitsize="32" type="uint32" regnum="0"/>
    <reg name="r1" bitsize="32" type="uint32" regnum="1"/>
    <reg name="r2" bitsize="32" type="uint32" regnum="2"/>
    <reg name="r3" bitsize="32" type="uint32" regnum="3"/>
    <reg name="r4" bitsize="32" type="uint32" regnum="4"/>
    <reg name="r5" bitsize="32" type="uint32" regnum="5"/>
    <reg name="r6" bitsize="32" type="uint32" regnum="6"/>
    <reg name="r7" bitsize="32" type="uint32" regnum="7"/>
    <reg name="r8" bitsize="32" type="uint32" regnum="8"/>
    <reg name="r9" bitsize="32" type="uint32" regnum="9"/>
    <reg name="r10" bitsize="32" type="uint32" regnum="10"/>
    <reg name="r11" bitsize="32" type="uint32" regnum="11"/>
    <reg name="r12" bitsize="32" type="uint32" regnum="12"/>
    <reg name="sp" bitsize="32" type="data_ptr" regnum="13"/>
    <reg name="lr" bitsize="32" type="int" regnum="14"/>
    <reg name="pc" bitsize="32" type="code_ptr" regnum="15"/>
    <reg name="xpsr" bitsize="32" type="uint32" regnum="16"/>
  </feature>
  <feature name="org.gnu.gdb.arm.m-system">
    <reg name="msp" bitsize="32" type="data_ptr" regnum="17"/>
    <reg name="psp" bitsize="32" type="data_ptr" regnum="18"/>
    <reg name="primask" bitsize="32" type="uint32" regnum="19"/>
    <reg name="basepri" bitsize="32" type="uint32" regnum="20"/>
    <reg name="faultmask" bitsize="32" type="uint32" regnum="21"/>
    <reg name="control" bitsize="32" type="uint32" regnum="22"/>
  </feature>
  <feature name="org.gnu.gdb.arm.vfp">
    <reg name="d0" bitsize="64" type="ieee_double" regnum="23"/>
    <reg name="d1" bitsize="64" type="ieee_double" regnum="24"/>
    <reg name="d2" bitsize="64" type="ieee_double" regnum="25"/>
    <reg name="d3" bitsize="64" type="ieee_double" regnum="26"/>
    <reg name="d4" bitsize="64" type="ieee_double" regnum="27"/>
    <reg name="d5" bitsize="64" type="ieee_double" regnum="28"/>
    <reg name="d6" bitsize="64" type="ieee_double" regnum="29"/>
    <reg name="d7" bitsize="64" type="ieee_double" regnum="30"/>
    <reg name="d8" bitsize="64" type="ieee_double" regnum="31"/>
    <reg name="d9" bitsize="64" type="ieee_double" regnum="32"/>
    <reg name="d10" bitsize="64" type="ieee_double" regnum="33"/>
    <reg name="d11" bitsize="64" type="ieee_double" regnum="34"/>
    <reg name="d12" bitsize="64" type="ieee_double" regnum="35"/>
    <reg name="d13" bitsize="64" type="ieee_double" regnum="36"/>
    <reg name="d14" bitsize="64" type="ieee_double" regnum="37"/>
    <reg name="d15" bitsize="64" type="ieee_double" regnum="38"/>
    <reg name="fpscr" bitsize="32" type="int" group="float" regnum="39"/>
  </feature>
</target>
"""

_REG_SCHEMA: list[tuple[str, int]] = [
    *[(f"r{i}", 4) for i in range(13)],
    ("sp", 4),
    ("lr", 4),
    ("pc", 4),
    ("xpsr", 4),
    ("msp", 4),
    ("psp", 4),
    ("primask", 4),
    ("basepri", 4),
    ("faultmask", 4),
    ("control", 4),
    *[(f"d{i}", 8) for i in range(16)],
    ("fpscr", 4),
]
_REG_INDEX = {name: idx for idx, (name, _) in enumerate(_REG_SCHEMA)}
_REG_ALIASES = {"r13": "sp", "r14": "lr", "r15": "pc", "cpsr": "xpsr"}
_PAGE_SIZE = 4096


def _rsp_escape_binary(payload: bytes) -> bytes:
    out = bytearray()
    for b in payload:
        if b in (0x23, 0x24, 0x7D, 0x2A):  # '#', '$', '}', '*'
            out.append(0x7D)
            out.append(b ^ 0x20)
        else:
            out.append(b)
    return bytes(out)


def _rsp_packet_bytes(body: bytes) -> bytes:
    chk = sum(body) & 0xFF
    return b"$" + body + f"#{chk:02x}".encode("ascii")


def _rsp_packet(text: str) -> bytes:
    return _rsp_packet_bytes(text.encode("latin-1"))


class PythonCoredumpRspServer:
    """
    Pure-Python read-only memory + mutable-register GDB Remote Serial Protocol (RSP)
    server for replaying `px4_coredump` (`coredump*.txt`), CrashDebug `[Registers]` /
    `[Memories]` dumps, and converted PX4 `hardfault.log` files alongside an ARM `.elf`
    without requiring an external `CrashDebug` binary.

    In-memory register writes (`G` / `P`) are supported so `px4_task_backtrace` /
    `px4_switch_task` can unwind any sleeping NuttX task and restore registers cleanly.
    """

    def __init__(self, coredump_path: Path, elf_path: Path):
        self.coredump_path = Path(coredump_path)
        self.elf_path = Path(elf_path)
        self._pages: dict[int, bytearray] = {}
        self._valid: dict[int, bytearray] = {}
        self._regs: list[int] = [0] * len(_REG_SCHEMA)
        self._regs[_REG_INDEX["xpsr"]] = 0x0100_0000  # Thumb bit default
        self._s_regs: dict[int, int] = {}

        self._load_elf_segments()
        self._load_coredump_text(self.coredump_path.read_text(errors="replace"))

        self._srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._srv.bind(("127.0.0.1", 0))
        self._srv.listen(2)
        self.port: int = self._srv.getsockname()[1]
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None

    def _write_bytes(self, addr: int, data: bytes | memoryview):
        mv = memoryview(data)
        n = len(mv)
        pos = 0
        while pos < n:
            cur = (addr + pos) & 0xFFFF_FFFF
            pbase = cur & ~(_PAGE_SIZE - 1)
            poff = cur & (_PAGE_SIZE - 1)
            chunk = min(n - pos, _PAGE_SIZE - poff)
            page = self._pages.get(pbase)
            vmap = self._valid.get(pbase)
            if page is None:
                page = bytearray(_PAGE_SIZE)
                vmap = bytearray(_PAGE_SIZE)
                self._pages[pbase] = page
                self._valid[pbase] = vmap
            page[poff:poff + chunk] = mv[pos:pos + chunk]
            vmap[poff:poff + chunk] = b"\x01" * chunk  # type: ignore[index]
            pos += chunk

    def _read_bytes(self, addr: int, length: int) -> bytes | None:
        if length <= 0:
            return b""
        if length > 0x10_0000:
            return None
        out = bytearray(length)
        pos = 0
        while pos < length:
            cur = (addr + pos) & 0xFFFF_FFFF
            pbase = cur & ~(_PAGE_SIZE - 1)
            poff = cur & (_PAGE_SIZE - 1)
            chunk = min(length - pos, _PAGE_SIZE - poff)
            page = self._pages.get(pbase)
            vmap = self._valid.get(pbase)
            if page is None or vmap is None:
                return None
            # Every requested byte must be mapped so GDB's 64-byte `dcache` fetches
            # never cache fabricated zeros on partially mapped peripheral/stack pages!
            if b"\x00" in vmap[poff:poff + chunk]:
                return None
            out[pos:pos + chunk] = page[poff:poff + chunk]
            pos += chunk
        return bytes(out)

    def _load_elf_segments(self):
        if not self.elf_path.is_file():
            return
        try:
            from elftools.elf.elffile import ELFFile
            with self.elf_path.open("rb") as f:
                elf = ELFFile(f)
                for seg in elf.iter_segments():
                    if seg["p_type"] != "PT_LOAD":
                        continue
                    filesz = int(seg["p_filesz"])
                    memsz = int(seg["p_memsz"])
                    if memsz <= 0:
                        continue
                    blob = seg.data() if filesz > 0 else b""
                    vaddr = int(seg["p_vaddr"])
                    paddr = int(seg["p_paddr"])
                    if len(blob) > 0:
                        self._write_bytes(vaddr, blob)
                        if paddr != vaddr and 0x0800_0000 <= paddr < 0x0900_0000:
                            self._write_bytes(paddr, blob)
                    # Map `.bss` (`memsz - filesz`, capped at 8 MB) as zero-initialized RAM
                    # before overlaying coredump words so partial coredumps don't fault on `.bss` globals
                    bss_len = min(max(0, memsz - len(blob)), 8 * 1024 * 1024)
                    if bss_len > 0:
                        self._write_bytes(vaddr + len(blob), b"\x00" * bss_len)
        except Exception:
            pass

    def _set_reg_by_name(self, raw_name: str, val: int):
        rname = _REG_ALIASES.get(raw_name.lower(), raw_name.lower())
        if rname in _REG_INDEX:
            idx = _REG_INDEX[rname]
            _, size = _REG_SCHEMA[idx]
            mask = (1 << (size * 8)) - 1
            self._regs[idx] = val & mask
            if rname == "sp":
                if self._regs[_REG_INDEX["msp"]] == 0:
                    self._regs[_REG_INDEX["msp"]] = val & 0xFFFF_FFFF
            return
        if m_s := re.fullmatch(r"s(\d+)", rname):
            s_idx = int(m_s.group(1))
            if 0 <= s_idx < 32:
                self._s_regs[s_idx] = val & 0xFFFF_FFFF

    def _load_coredump_text(self, text: str):
        section = ""
        mem_line_re = re.compile(r"^\s*(?:0x([0-9a-fA-F]{1,8})|([0-9a-fA-F]{6,8}))\s*:\s*(.+)$")
        reg_colon_re = re.compile(r"^\s*([a-zA-Z][a-zA-Z0-9]*)\s*:\s*(?:0x)?([0-9a-fA-F]+)\b")
        reg_table_re = re.compile(
            r"^\s*([a-zA-Z][a-zA-Z0-9]*)\s+(?:(0x[0-9a-fA-F]+)|.*?\(raw\s+(0x[0-9a-fA-F]+)\))"
        )

        for raw_ln in text.splitlines():
            ln = raw_ln.strip()
            if not ln or ln.startswith("#"):
                continue
            low = ln.lower()
            if low == "[registers]":
                section = "regs"
                continue
            if low == "[memories]":
                section = "mem"
                continue

            # Register lines (`R0: 00000000` in `[Registers]` or `r0   0x1234   4660` in `px4_coredump`)
            if section == "regs":
                if m_rc := reg_colon_re.match(ln):
                    self._set_reg_by_name(m_rc.group(1), int(m_rc.group(2), 16))
                    continue

            if section != "mem":
                if m_rt := reg_table_re.match(ln):
                    r_key = _REG_ALIASES.get(m_rt.group(1).lower(), m_rt.group(1).lower())
                    if r_key in _REG_INDEX or re.fullmatch(r"s\d+", r_key):
                        hex_s = m_rt.group(2) or m_rt.group(3)
                        self._set_reg_by_name(r_key, int(hex_s, 16))
                        continue
                if m_rc := reg_colon_re.match(ln):
                    r_key = _REG_ALIASES.get(m_rc.group(1).lower(), m_rc.group(1).lower())
                    if r_key in _REG_INDEX or re.fullmatch(r"s\d+", r_key):
                        self._set_reg_by_name(r_key, int(m_rc.group(2), 16))
                        continue

            # Memory lines (`0x24000000: 0x11223344 0x55667788`, `0x0: ...` ITCM, or `08000000: 11223344`)
            if m_mem := mem_line_re.match(ln):
                addr_hex = m_mem.group(1) or m_mem.group(2)
                base_addr = int(addr_hex, 16)
                tokens = m_mem.group(3).split()
                if not tokens:
                    continue
                is_byte_dump = len(tokens) > 4 and all(
                    not tok.lower().startswith("0x") and len(tok) == 2 for tok in tokens
                )
                words_buf = bytearray()
                ok_words = True
                for tok in tokens:
                    t_clean = tok[2:] if tok.lower().startswith("0x") else tok
                    if not re.fullmatch(r"[0-9a-fA-F]{1,8}", t_clean):
                        ok_words = False
                        break
                    if is_byte_dump:
                        words_buf.append(int(t_clean, 16))
                    else:
                        words_buf.extend(struct.pack("<I", int(t_clean, 16)))
                if ok_words and words_buf:
                    self._write_bytes(base_addr, words_buf)

        # Synthesize `d0..d15` from `s0..s31` if `d*` were not explicitly set
        for d_i in range(16):
            d_idx = _REG_INDEX[f"d{d_i}"]
            if self._regs[d_idx] == 0 and (2 * d_i in self._s_regs or (2 * d_i + 1) in self._s_regs):
                lo = self._s_regs.get(2 * d_i, 0)
                hi = self._s_regs.get(2 * d_i + 1, 0)
                self._regs[d_idx] = (hi << 32) | lo

    def _encode_reg(self, idx: int) -> str:
        _, size = _REG_SCHEMA[idx]
        return self._regs[idx].to_bytes(size, "little").hex()

    def _decode_reg(self, idx: int, hex_str: str) -> bool:
        _, size = _REG_SCHEMA[idx]
        if len(hex_str) != size * 2:
            return False
        try:
            self._regs[idx] = int.from_bytes(bytes.fromhex(hex_str), "little")
            return True
        except ValueError:
            return False

    def start(self):
        if self._thread is not None:
            return
        self._thread = threading.Thread(target=self._serve_loop, name="emdbg-coredump-rsp", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop_event.set()
        try:
            self._srv.close()
        except OSError:
            pass
        if self._thread is not None:
            self._thread.join(timeout=1.5)
            self._thread = None

    def _handle_xfer_features(self, annex_spec: str) -> bytes:
        # Format: `target.xml:offset,length`
        annex, _, span = annex_spec.partition(":")
        if annex != "target.xml":
            return _rsp_packet("E00")
        off_s, _, len_s = span.partition(",")
        try:
            offset = int(off_s or "0", 16)
            length = int(len_s or "fff", 16)
        except ValueError:
            return _rsp_packet("E22")
        xml_bytes = _CORTEX_M_TARGET_XML.encode("utf-8")
        if offset >= len(xml_bytes):
            return _rsp_packet("l")
        chunk = xml_bytes[offset:offset + max(0, length)]
        prefix = b"l" if (offset + len(chunk) >= len(xml_bytes)) else b"m"
        return _rsp_packet_bytes(prefix + _rsp_escape_binary(chunk))

    @staticmethod
    def _rsp_unescape_binary(raw: bytes) -> bytes:
        if b"}" not in raw:
            return raw
        out = bytearray()
        i = 0
        n = len(raw)
        while i < n:
            if raw[i] == 0x7D and i + 1 < n:
                out.append(raw[i + 1] ^ 0x20)
                i += 2
            else:
                out.append(raw[i])
                i += 1
        return bytes(out)

    def _serve_loop(self):
        self._srv.settimeout(0.4)
        while not self._stop_event.is_set():
            try:
                conn, _ = self._srv.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            with conn:
                conn.settimeout(0.4)
                buf = b""
                no_ack = False
                try:
                    while not self._stop_event.is_set():
                        try:
                            chunk = conn.recv(8192)
                            if not chunk:
                                break
                            buf += chunk
                        except socket.timeout:
                            continue
                        except OSError:
                            break

                        disconnect_client = False
                        while buf:
                            if buf[0:1] in (b"+", b"-"):
                                buf = buf[1:]
                                continue
                            if buf[0:1] == b"\x03":
                                buf = buf[1:]
                                if not no_ack:
                                    conn.sendall(b"+")
                                conn.sendall(_rsp_packet("S05"))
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
                            # Resynchronize to the latest `$` before `#` if an incomplete frame was retransmitted
                            last_dollar = buf.rfind(b"$", 0, hash_idx)
                            if last_dollar > 0:
                                buf = buf[last_dollar:]
                                hash_idx -= last_dollar
                            raw_body = buf[1:hash_idx]
                            chk_bytes = buf[hash_idx + 1:hash_idx + 3]
                            buf = buf[hash_idx + 3:]
                            if not no_ack:
                                try:
                                    expected_chk = int(chk_bytes.decode("ascii"), 16)
                                except ValueError:
                                    conn.sendall(b"-")
                                    continue
                                if (sum(raw_body) & 0xFF) != expected_chk:
                                    conn.sendall(b"-")
                                    continue
                                conn.sendall(b"+")
                            cmd = self._rsp_unescape_binary(raw_body).decode("latin-1")

                            try:
                                if cmd == "QStartNoAckMode":
                                    conn.sendall(_rsp_packet("OK"))
                                    no_ack = True
                                elif cmd.startswith("qSupported"):
                                    conn.sendall(
                                        _rsp_packet("PacketSize=4000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+")
                                    )
                                elif cmd.startswith("qXfer:features:read:"):
                                    conn.sendall(self._handle_xfer_features(cmd[len("qXfer:features:read:"):]))
                                elif cmd in ("?", "qC"):
                                    conn.sendall(_rsp_packet("S05" if cmd == "?" else "QC1"))
                                elif cmd in ("qfThreadInfo", "qsThreadInfo"):
                                    conn.sendall(_rsp_packet("m1" if cmd == "qfThreadInfo" else "l"))
                                elif cmd == "qAttached":
                                    conn.sendall(_rsp_packet("1"))
                                elif cmd == "vCont?":
                                    conn.sendall(_rsp_packet(""))
                                elif cmd in ("c", "s") or cmd.startswith(("c", "C", "s", "S", "vCont;")):
                                    # Post-mortem coredump cannot execute code; report immediate SIGTRAP halt
                                    conn.sendall(_rsp_packet("S05"))
                                elif cmd.startswith(("H", "!", "Z", "z")):
                                    conn.sendall(_rsp_packet("OK"))
                                elif cmd == "g":
                                    conn.sendall(_rsp_packet("".join(self._encode_reg(i) for i in range(len(_REG_SCHEMA)))))
                                elif cmd.startswith("G"):
                                    payload = cmd[1:]
                                    expected_hex_len = sum(sz * 2 for _, sz in _REG_SCHEMA)
                                    if len(payload) < expected_hex_len:
                                        conn.sendall(_rsp_packet("E22"))
                                    else:
                                        staged = list(self._regs)
                                        pos = 0
                                        ok = True
                                        for i, (_, sz) in enumerate(_REG_SCHEMA):
                                            seg = payload[pos:pos + sz * 2]
                                            try:
                                                staged[i] = int.from_bytes(bytes.fromhex(seg), "little")
                                            except ValueError:
                                                ok = False
                                                break
                                            pos += sz * 2
                                        if ok:
                                            self._regs = staged
                                            conn.sendall(_rsp_packet("OK"))
                                        else:
                                            conn.sendall(_rsp_packet("E22"))
                                elif cmd.startswith("p"):
                                    reg_idx = int(cmd[1:], 16)
                                    if 0 <= reg_idx < len(_REG_SCHEMA):
                                        conn.sendall(_rsp_packet(self._encode_reg(reg_idx)))
                                    else:
                                        conn.sendall(_rsp_packet("E22"))
                                elif cmd.startswith("P"):
                                    idx_s, _, val_s = cmd[1:].partition("=")
                                    reg_idx = int(idx_s, 16)
                                    if 0 <= reg_idx < len(_REG_SCHEMA) and self._decode_reg(reg_idx, val_s):
                                        conn.sendall(_rsp_packet("OK"))
                                    else:
                                        conn.sendall(_rsp_packet("E22"))
                                elif cmd.startswith("m"):
                                    a_hex, _, l_hex = cmd[1:].partition(",")
                                    mem = self._read_bytes(int(a_hex, 16), int(l_hex, 16))
                                    conn.sendall(_rsp_packet(mem.hex() if mem is not None else "E14"))
                                elif cmd == "D" or cmd.startswith("D;"):
                                    conn.sendall(_rsp_packet("OK"))
                                    disconnect_client = True
                                    break
                                elif cmd == "k":
                                    disconnect_client = True
                                    break
                                else:
                                    conn.sendall(_rsp_packet(""))
                            except ValueError:
                                conn.sendall(_rsp_packet("E22"))
                        if disconnect_client:
                            break
                except OSError:
                    pass


class CrashProbeBackend(ProbeBackend):
    """
    Post-mortem coredump & PX4 `hardfault.log` debug backend.

    Uses the external `CrashDebug` binary when installed (or explicitly pinned via
    `PX4_CRASHDEBUG_BINARY`), and automatically falls back to `PythonCoredumpRspServer`
    (a zero-dependency built-in pure-Python GDB RSP server) whenever `CrashDebug` is
    not installed or `binary` is set to `"builtin"` / `"python"`.
    """

    def __init__(self, coredump: Path, prefer_python: bool = False):
        super().__init__()
        coredump = Path(coredump)
        if not coredump.is_file():
            raise FileNotFoundError(f"Coredump / hardfault file not found: {coredump}")

        self._source_input = coredump
        contents = coredump.read_text(errors="replace")
        self._is_hardfault_log = "arm_hardfault" in contents or ("Fault Type:" in contents and "user stack:" in contents)
        if self._is_hardfault_log:
            from ..analyze import convert_hardfault
            tmpfile = tempfile.NamedTemporaryFile(mode="w+t", suffix="_coredump.txt", delete=False, encoding="utf-8")
            try:
                tmpfile.write(convert_hardfault(contents))
                tmpfile.flush()
            finally:
                tmpfile.close()
            self.coredump = Path(tmpfile.name)
            self._tmpfile_path: Path | None = self.coredump
        elif (
            re.search(r"(?m)^\s*(?:0x[0-9a-fA-F]{1,8}|[0-9a-fA-F]{6,8})\s*:\s*(?:0x)?[0-9a-fA-F]+", contents)
            or "[memories]" in contents.lower()
            or (coredump.name.startswith("coredump") and coredump.suffix.lower() == ".txt")
        ):
            self.coredump = coredump
            self._tmpfile_path = None
        else:
            raise NotImplementedError(
                "Unknown coredump format! "
                "Only CrashDebug memory dumps (coredump*.txt) or PX4 hardfault*.log are supported!"
            )

        self._default_binary = "CrashDebug.exe" if "Windows" in platform.platform() else "CrashDebug"
        self._explicit_env_binary = os.environ.get("PX4_CRASHDEBUG_BINARY")
        self.binary = "builtin" if prefer_python else (self._explicit_env_binary or self._default_binary)
        self._py_rsp: PythonCoredumpRspServer | None = None
        self._py_rsp_elf: Path | None = None
        self.name = "crashdebug"

    def init(self, elf: Path):
        if elf is None:
            raise ValueError("`elf` firmware path is required when using the CrashDebug coredump backend.")
        elf_path = Path(elf).expanduser()

        use_builtin = str(self.binary).lower() in ("builtin", "python", "internal")
        resolved_bin: str | None = None
        if not use_builtin:
            bin_path = Path(self.binary).expanduser()
            resolved_bin = str(bin_path) if bin_path.is_file() else shutil.which(str(self.binary))
            if not resolved_bin:
                # If caller explicitly pinned a custom binary path/name (e.g. `cb.binary = "/bad/path"`
                # or `PX4_CRASHDEBUG_BINARY="/bad/path"`), surface an actionable FileNotFoundError.
                if str(self.binary) != self._default_binary:
                    raise FileNotFoundError(
                        f"CrashDebug binary {self.binary!r} not found. "
                        "Check `PX4_CRASHDEBUG_BINARY` or unset it to use the built-in Python Coredump RSP server."
                    )
                use_builtin = True

        if self._is_hardfault_log and not self.coredump.is_file() and self._source_input.is_file():
            from ..analyze import convert_hardfault
            tmpfile = tempfile.NamedTemporaryFile(mode="w+t", suffix="_coredump.txt", delete=False, encoding="utf-8")
            try:
                tmpfile.write(convert_hardfault(self._source_input.read_text(errors="replace")))
                tmpfile.flush()
            finally:
                tmpfile.close()
            self.coredump = Path(tmpfile.name)
            self._tmpfile_path = self.coredump

        if use_builtin:
            resolved_elf = elf_path.resolve()
            if not resolved_elf.is_file():
                raise FileNotFoundError(f"Firmware ELF file not found: {elf_path}")
            srv_alive = (
                self._py_rsp is not None
                and self._py_rsp._thread is not None
                and self._py_rsp._thread.is_alive()
            )
            if not srv_alive or self._py_rsp_elf != resolved_elf:
                if self._py_rsp is not None:
                    self._py_rsp.stop()
                self._py_rsp = PythonCoredumpRspServer(Path(self.coredump), resolved_elf)
                self._py_rsp.start()
                self._py_rsp_elf = resolved_elf
            self.port = f"127.0.0.1:{self._py_rsp.port}"
            return [
                "set may-call-functions off",
                "set target-charset ASCII",
                f"target extended-remote 127.0.0.1:{self._py_rsp.port}",
            ]

        assert resolved_bin is not None
        pipe_cmd = f"{shlex.quote(resolved_bin)} --elf {shlex.quote(str(elf_path))} --dump {shlex.quote(str(self.coredump))}"
        return ["set may-call-functions off", "set target-charset ASCII", f"target remote | {pipe_cmd}"]

    def stop(self):
        if self._py_rsp is not None:
            self._py_rsp.stop()
            self._py_rsp = None
            self._py_rsp_elf = None
        if self._tmpfile_path is not None:
            tmp_path = self._tmpfile_path
            self._tmpfile_path = None
            try:
                os.unlink(tmp_path)
            except FileNotFoundError:
                pass


def _add_subparser(subparser):
    parser = subparser.add_parser("crashdebug", help="Use CrashDebug (or built-in Python RSP) as Backend.")
    parser.add_argument(
        "--dump",
        dest="coredump",
        default="coredump.txt",
        type=Path,
        help="Path to coredump or PX4 hardfault.log file.",
    )
    parser.add_argument(
        "--python-rsp",
        dest="prefer_python",
        action="store_true",
        default=False,
        help="Force built-in pure-Python Coredump GDB RSP server instead of external CrashDebug binary.",
    )
    parser.set_defaults(backend=lambda args: CrashProbeBackend(args.coredump, prefer_python=args.prefer_python))
    return parser
