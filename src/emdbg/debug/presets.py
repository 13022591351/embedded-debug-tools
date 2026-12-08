# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Unified probe, MCU family, and generic/board target presets for PX4/NuttX debugging.

Separates:
1. Probe transport (`stlink` for ST-Link V3/V2, `daplink`/`cmsis-dap`, `jlink`, `remote`, `coredump`)
2. MCU silicon profile (`stm32h743`, `stm32h745`, `stm32h753`, `stm32f765`, `stm32f427`, etc., or auto-detected from ELF)
3. Optional board overlay (`generic` default for upper-layer module/OS debugging; `fmu-v5x`, `fmu-v6x`, `fmu-v6s`, or `board_config.h` for board GPIO pinout names)
"""

from __future__ import annotations
import re
import shutil
import socket
from dataclasses import dataclass, field
from pathlib import Path

from .backend import ProbeBackend
from .openocd import OpenOcdBackend
from .jlink import JLinkBackend, resolve_jlink_gdb_server
from .crashdebug import CrashProbeBackend


@dataclass
class ElfMetadata:
    elf_path: Path
    entry_point: int = 0
    has_nuttx: bool = False
    has_px4: bool = False
    mcu_hint: str | None = None
    board_hint: str | None = None
    rtt_cb_address: int | None = None
    px4_dir: Path | None = None
    bootloader_elf: Path | None = None


@dataclass
class McuProfile:
    name: str
    family: str
    openocd_target: str
    jlink_device: str
    openocd_pre_commands: list[str] = field(default_factory=list)
    svd_file: Path | None = None
    dbgmcu_freeze_cmds: list[str] = field(default_factory=list)
    rtt_ram_range: tuple[int, int] = (0x2000_0000, 0x40000)
    default_fcpu_hz: int = 216_000_000
    default_swo_traceclk_hz: int = 216_000_000


_DATA_DIR = Path(__file__).parent.resolve() / "data"

_DBGMCU_F4_F7 = [
    "set *0xE0042008 = 0xffffffff",
    "set *0xE004200C = 0xffffffff",
    "px4_enable_vector_catch",
]

# Note: On STM32H7, `0xE00E1000` is only mapped on DAP AP2 (APB-D), whereas Cortex-M7 CPU0 (AP0)
# accesses `DBGMCU` at `0x5C001000` on the D3 bus (`APB3FZ1=+0x34`, `APB1LFZ1=+0x3C`,
# `APB1HFZ1=+0x44`, `APB2FZ1=+0x4C`, `APB4FZ1=+0x54`).
_DBGMCU_H7 = [
    "set *0x5C001034 = 0xffffffff",
    "set *0x5C00103C = 0xffffffff",
    "set *0x5C001044 = 0xffffffff",
    "set *0x5C00104C = 0xffffffff",
    "set *0x5C001054 = 0xffffffff",
    "px4_enable_vector_catch",
]


def _svd_if_exists(filename: str) -> Path | None:
    p = _DATA_DIR / filename
    return p if p.is_file() else None


_MCU_PROFILES: dict[str, McuProfile] = {
    "stm32h743": McuProfile(
        name="stm32h743",
        family="stm32h7",
        openocd_target="target/stm32h7x_dual_bank.cfg",
        jlink_device="STM32H743II",
        svd_file=_svd_if_exists("STM32H753.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_H7),
        rtt_ram_range=(0x2400_0000, 0x80000),
        default_fcpu_hz=480_000_000,
        default_swo_traceclk_hz=120_000_000,
    ),
    "stm32h753": McuProfile(
        name="stm32h753",
        family="stm32h7",
        openocd_target="target/stm32h7x_dual_bank.cfg",
        jlink_device="STM32H753II",
        svd_file=_svd_if_exists("STM32H753.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_H7),
        rtt_ram_range=(0x2400_0000, 0x80000),
        default_fcpu_hz=480_000_000,
        default_swo_traceclk_hz=120_000_000,
    ),
    "stm32h745": McuProfile(
        name="stm32h745",
        family="stm32h7",
        openocd_target="target/stm32h7x_dual_bank.cfg",
        jlink_device="STM32H745II_M7",
        openocd_pre_commands=["set DUAL_CORE 1"],
        svd_file=_svd_if_exists("STM32H753.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_H7),
        rtt_ram_range=(0x2400_0000, 0x80000),
        default_fcpu_hz=480_000_000,
        default_swo_traceclk_hz=120_000_000,
    ),
    "stm32h723": McuProfile(
        name="stm32h723",
        family="stm32h7",
        openocd_target="target/stm32h7x.cfg",
        jlink_device="STM32H723VG",
        svd_file=_svd_if_exists("STM32H753.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_H7),
        rtt_ram_range=(0x2400_0000, 0x50000),
        default_fcpu_hz=550_000_000,
        default_swo_traceclk_hz=137_500_000,
    ),
    "stm32f765": McuProfile(
        name="stm32f765",
        family="stm32f7",
        openocd_target="target/stm32f7x.cfg",
        jlink_device="STM32F765II",
        svd_file=_svd_if_exists("STM32F765.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_F4_F7),
        rtt_ram_range=(0x2000_0000, 0x80000),
        default_fcpu_hz=216_000_000,
    ),
    "stm32f745": McuProfile(
        name="stm32f745",
        family="stm32f7",
        openocd_target="target/stm32f7x.cfg",
        jlink_device="STM32F745VG",
        svd_file=_svd_if_exists("STM32F765.svd"),
        dbgmcu_freeze_cmds=list(_DBGMCU_F4_F7),
        rtt_ram_range=(0x2000_0000, 0x50000),
        default_fcpu_hz=216_000_000,
    ),
    "stm32f427": McuProfile(
        name="stm32f427",
        family="stm32f4",
        openocd_target="target/stm32f4x.cfg",
        jlink_device="STM32F427II",
        dbgmcu_freeze_cmds=list(_DBGMCU_F4_F7),
        rtt_ram_range=(0x2000_0000, 0x30000),
        default_fcpu_hz=168_000_000,
        default_swo_traceclk_hz=168_000_000,
    ),
    "stm32f405": McuProfile(
        name="stm32f405",
        family="stm32f4",
        openocd_target="target/stm32f4x.cfg",
        jlink_device="STM32F405RG",
        dbgmcu_freeze_cmds=list(_DBGMCU_F4_F7),
        rtt_ram_range=(0x2000_0000, 0x20000),
        default_fcpu_hz=168_000_000,
        default_swo_traceclk_hz=168_000_000,
    ),
    "stm32g4": McuProfile(
        name="stm32g4",
        family="stm32g4",
        openocd_target="target/stm32g4x.cfg",
        jlink_device="STM32G474RE",
        dbgmcu_freeze_cmds=["px4_enable_vector_catch"],
        rtt_ram_range=(0x2000_0000, 0x20000),
        default_fcpu_hz=170_000_000,
        default_swo_traceclk_hz=170_000_000,
    ),
    "stm32l4": McuProfile(
        name="stm32l4",
        family="stm32l4",
        openocd_target="target/stm32l4x.cfg",
        jlink_device="STM32L476RG",
        dbgmcu_freeze_cmds=["px4_enable_vector_catch"],
        rtt_ram_range=(0x2000_0000, 0x18000),
        default_fcpu_hz=80_000_000,
        default_swo_traceclk_hz=80_000_000,
    ),
}


def _can_bind_port(port: int, check_ipv6: bool = True) -> bool:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s4:
            s4.bind(("127.0.0.1", port))
            s4.listen(1)
    except OSError:
        return False
    if check_ipv6 and socket.has_ipv6:
        try:
            with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as s6:
                s6.bind(("::1", port))
                s6.listen(1)
        except OSError as exc:
            # Ignore EAFNOSUPPORT / EADDRNOTAVAIL if IPv6 loopback is disabled on host
            import errno
            if exc.errno not in (errno.EAFNOSUPPORT, errno.EADDRNOTAVAIL, errno.EPROTONOSUPPORT):
                return False
    return True


def find_free_tcp_port(preferred: int = 3333, exclude: set[int] | None = None) -> int:
    blocked = exclude or set()
    if preferred > 0 and preferred not in blocked and _can_bind_port(preferred):
        return preferred
    for _ in range(24):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            candidate = int(s.getsockname()[1])
        if candidate not in blocked and _can_bind_port(candidate):
            return candidate
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _infer_mcu_from_string(text: str) -> str | None:
    lower = text.lower()
    patterns = [
        (r"h745|h747|h755", "stm32h745"),
        (r"h753|fmu[_-]?v6x", "stm32h753"),
        (r"h723|h725|h730|h735", "stm32h723"),
        (r"h743|h750|fmu[_-]?v6c|fmu[_-]?v6s|stm32h7", "stm32h743"),
        (r"f765|f767|f777|fmu[_-]?v5x|fmu[_-]?v5", "stm32f765"),
        (r"f745|f746|f722|stm32f7", "stm32f745"),
        (r"f427|f429|fmu[_-]?v2|fmu[_-]?v3|fmu[_-]?v4", "stm32f427"),
        (r"f405|f407|f411|stm32f4", "stm32f405"),
        (r"stm32g4|g474|g431", "stm32g4"),
        (r"stm32l4|l476|l496", "stm32l4"),
    ]
    for regex, profile_key in patterns:
        if re.search(regex, lower):
            return profile_key
    return None


def detect_elf_metadata(elf_path: str | Path) -> ElfMetadata:
    """
    Inspects an ARM ELF binary using `pyelftools` to detect NuttX/PX4 symbols,
    `_SEGGER_RTT` control block address, MCU family hints, and PX4 build tree paths.
    """
    path = Path(elf_path).expanduser().resolve()
    meta = ElfMetadata(elf_path=path)
    if not path.is_file():
        raise FileNotFoundError(f"ELF file not found: {path}")

    # Check path hints (e.g. build/px4_fmu-v6x_default/px4_fmu-v6x_default.elf)
    path_str = str(path)
    meta.mcu_hint = _infer_mcu_from_string(path_str)
    for bname in ("fmu-v5x", "fmu-v6x", "fmu-v6s"):
        if bname in path_str.lower() or bname.replace("-", "_") in path_str.lower():
            meta.board_hint = bname
            break

    # Check if inside PX4 build/<target>/<file>.elf
    if len(path.parents) >= 3 and path.parent.parent.name == "build":
        candidate_px4 = path.parents[2]
        if (candidate_px4 / "platforms").is_dir() or (candidate_px4 / "boards").is_dir():
            meta.px4_dir = candidate_px4
        target_dir_name = path.parent.name
        boot_candidate_name = re.sub(r"_[^_]+$", "_bootloader", target_dir_name)
        if boot_candidate_name != target_dir_name:
            boot_dir = path.parent.parent / boot_candidate_name
            if boot_dir.is_dir():
                meta.bootloader_elf = next(boot_dir.glob("*.elf"), None)

    from elftools.elf.elffile import ELFFile
    from elftools.elf.sections import SymbolTableSection

    sym_mcu_tokens: list[str] = []
    with path.open("rb") as fp:
        elf = ELFFile(fp)
        meta.entry_point = int(elf.header["e_entry"])

        for section in elf.iter_sections():
            if not isinstance(section, SymbolTableSection):
                continue
            # Fast C-level byte scan on `.strtab` instead of constructing 150k Python symbol objects
            strtab_bytes = section.stringtable.data()
            if b"\x00g_readytorun\x00" in strtab_bytes or b"\x00nx_start\x00" in strtab_bytes:
                meta.has_nuttx = True
            if (
                b"\x00g_console_buffer\x00" in strtab_bytes
                or b"\x00hrt_absolute_time\x00" in strtab_bytes
                or b"\x00px4_init\x00" in strtab_bytes
            ):
                meta.has_px4 = True

            if b"\x00_SEGGER_RTT\x00" in strtab_bytes:
                rtt_syms = section.get_symbol_by_name("_SEGGER_RTT")
                if rtt_syms:
                    addr = int(rtt_syms[0]["st_value"])
                    if addr > 0:
                        meta.rtt_cb_address = addr

            if meta.mcu_hint is None:
                for m_tok in re.finditer(rb"\x00(stm32[A-Za-z0-9_]{2,24})\x00", strtab_bytes, re.IGNORECASE):
                    sym_mcu_tokens.append(m_tok.group(1).decode("ascii", errors="ignore"))
                    if len(sym_mcu_tokens) >= 40:
                        break

        if meta.mcu_hint is None and sym_mcu_tokens:
            meta.mcu_hint = _infer_mcu_from_string(" ".join(sym_mcu_tokens))

        # Infer H7 vs F7/F4 from RAM symbol layout if still unknown
        if meta.mcu_hint is None and meta.rtt_cb_address is not None:
            if 0x2400_0000 <= meta.rtt_cb_address < 0x2410_0000 or 0x3000_0000 <= meta.rtt_cb_address < 0x3900_0000:
                meta.mcu_hint = "stm32h743"

        # Only inspect DWARF CU comp_dir without relocating all sections on reasonably sized ELFs (<20MB);
        # for huge ELFs outside `build/`, GDB resolves DWARF paths natively without Python RAM overhead.
        if meta.px4_dir is None and path.stat().st_size < 20 * 1024 * 1024 and elf.has_dwarf_info():
            try:
                dwarf = elf.get_dwarf_info(relocate_dwarf_sections=False)
                for cu in dwarf.iter_CUs():
                    top_die = cu.get_top_DIE()
                    if "DW_AT_comp_dir" in top_die.attributes:
                        comp_dir_raw = top_die.attributes["DW_AT_comp_dir"].value
                        comp_dir = Path(comp_dir_raw.decode("utf-8", errors="ignore")
                                        if isinstance(comp_dir_raw, bytes) else str(comp_dir_raw))
                        for parent in [comp_dir, *comp_dir.parents]:
                            if (parent / "platforms" / "nuttx").is_dir():
                                meta.px4_dir = parent
                                break
                    break
            except Exception:
                pass

    return meta


def resolve_mcu_profile(mcu: str | None = None, board: str | None = None,
                        elf_meta: ElfMetadata | None = None) -> McuProfile:
    """
    Resolves an `McuProfile` from explicit `mcu`, `board`, or `elf_meta` hints.
    Defaults to `stm32h743` (most common modern PX4 H7 target) if unspecified.
    """
    for candidate in (mcu, board, elf_meta.mcu_hint if elf_meta else None):
        if not candidate:
            continue
        norm = candidate.strip().lower()
        if norm in ("auto", "generic", "none", ""):
            continue
        if norm in _MCU_PROFILES:
            return _MCU_PROFILES[norm]
        if inferred := _infer_mcu_from_string(norm):
            return _MCU_PROFILES[inferred]

    return _MCU_PROFILES["stm32h743"]


def build_probe_backend(
    probe: str = "stlink",
    mcu_profile: McuProfile | None = None,
    serial: str | None = None,
    speed_khz: int | None = None,
    has_nrst: bool = False,
    cmsis_dap_backend: str = "auto",
    custom_cfg: str | Path | list[str | Path] | None = None,
    openocd_pre_commands: list[str] | None = None,
    openocd_commands: list[str] | None = None,
    coredump: str | Path | None = None,
    remote: str | None = None,
    gdb_port: int | None = None,
    px4_dir: Path | None = None,
) -> ProbeBackend:
    """
    Constructs a `ProbeBackend` for ST-Link V3/V2, DAPLink (CMSIS-DAP v1/v2),
    J-Link (native JLinkGDBServer or OpenOCD fallback), custom OpenOCD `.cfg`,
    remote `host:port`, or offline `coredump` / `hardfault.log`.
    """
    if coredump is not None:
        return CrashProbeBackend(Path(coredump))

    if remote is not None:
        return ProbeBackend(remote)

    probe_norm = (probe or "stlink").strip().lower()
    if ":" in probe_norm and probe_norm not in ("cmsis-dap",):
        return ProbeBackend(probe)

    profile = mcu_profile or _MCU_PROFILES["stm32h743"]

    # Custom OpenOCD configuration file(s) (e.g. ocd-stm32.cfg)
    if custom_cfg is not None:
        cfgs = [Path(c) for c in (custom_cfg if isinstance(custom_cfg, list) else [custom_cfg])]
        port = gdb_port or find_free_tcp_port(3333)
        tcl_port = find_free_tcp_port(6666, exclude={port})
        telnet_port = find_free_tcp_port(4444, exclude={port, tcl_port})
        return OpenOcdBackend(
            commands=openocd_commands,
            config=cfgs,
            serial=serial,
            pre_commands=openocd_pre_commands,
            gdb_port=port,
            tcl_port=tcl_port,
            telnet_port=telnet_port,
        )

    # J-Link: use native JLinkGDBServerCLExe/JLinkGDBServer (including PX4_JLINK_GDB_SERVER) if installed, else fallback to OpenOCD jlink.cfg
    if probe_norm == "jlink":
        import os
        jlink_srv = resolve_jlink_gdb_server()
        jlink_path = Path(jlink_srv).expanduser()
        has_native_jlink = bool(
            (jlink_path.is_file() and os.access(jlink_path, os.X_OK))
            or shutil.which(jlink_srv)
        )
        if has_native_jlink:
            port = gdb_port or find_free_tcp_port(2331)
            rtos_so = None
            if px4_dir:
                candidate_so = Path(px4_dir) / "platforms/nuttx/NuttX/nuttx/tools/jlink-nuttx.so"
                if candidate_so.is_file():
                    rtos_so = candidate_so
            return JLinkBackend(
                device=profile.jlink_device,
                speed=speed_khz or 12000,
                serial=serial,
                rtos=rtos_so,
                port=port,
            )
        # Fallback to OpenOCD interface/jlink.cfg
        interface_cfg = "interface/jlink.cfg"
        default_speed = 4000
        pre_cmds = list(profile.openocd_pre_commands) + list(openocd_pre_commands or [])
        cfg_cmds = ["transport select swd"]

    elif probe_norm in ("stlink", "stlink-v3", "stlink-v2", "st-link"):
        interface_cfg = "interface/stlink.cfg"
        default_speed = 8000
        pre_cmds = list(profile.openocd_pre_commands) + list(openocd_pre_commands or [])
        cfg_cmds = ["transport select swd"]

    elif probe_norm in ("daplink", "cmsis-dap", "cmsis_dap", "dap"):
        interface_cfg = "interface/cmsis-dap.cfg"
        default_speed = 4000
        pre_cmds = list(profile.openocd_pre_commands) + list(openocd_pre_commands or [])
        cfg_cmds = []
        if cmsis_dap_backend and cmsis_dap_backend != "auto":
            cfg_cmds.append(f"cmsis-dap backend {cmsis_dap_backend}")
        cfg_cmds.append("transport select swd")

    else:
        raise ValueError(
            f"Unsupported probe '{probe}'. Supported probes: 'stlink' (ST-Link V2/V3), "
            f"'daplink' ('cmsis-dap'), 'jlink', 'remote' (host:port), or custom_cfg."
        )

    actual_speed = speed_khz or default_speed
    reset_cmd = "reset_config srst_only srst_nogate" if has_nrst else "reset_config none"

    port = gdb_port or find_free_tcp_port(3333)
    tcl_port = find_free_tcp_port(6666, exclude={port})
    telnet_port = find_free_tcp_port(4444, exclude={port, tcl_port})

    # Note: OpenOCD interface script must be sourced BEFORE `transport select swd`,
    # and target script AFTER `transport select swd`, followed by `adapter speed` and `reset_config`.
    # We achieve exact ordering cleanly via a generated temporary cfg or ordered pre_commands + config!
    # Even cleaner: OpenOCD `-f interface/...` then `-c "transport select swd"` then `-f target/...`
    # Let's pass config=[] and emit exact `source [find ...]` commands in `pre_commands` so ordering is 100% deterministic!
    ordered_tcl = list(pre_cmds)
    ordered_tcl.append(f"source [find {interface_cfg}]")
    ordered_tcl.extend(cfg_cmds)
    ordered_tcl.append(f"source [find {profile.openocd_target}]")
    ordered_tcl.append(f"adapter speed {actual_speed}")
    ordered_tcl.append(reset_cmd)

    return OpenOcdBackend(
        commands=openocd_commands,
        config=[],
        serial=serial,
        pre_commands=ordered_tcl,
        gdb_port=port,
        tcl_port=tcl_port,
        telnet_port=telnet_port,
    )
