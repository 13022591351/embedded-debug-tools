# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
ARMv7-M / Cortex-M7 & STM32 deep hardware + NuttX RTOS introspection without
relying on vendor SVD files for core registers:
- `cache_mpu_report`: Cortex-M7 I/D-Cache, ITCM/DTCM, CACR, ABFSR & ARMv7-M MPU regions
- `dma_report`: STM32 DMA1/DMA2/BDMA/MDMA/DMAMUX1-2/Ethernet_DMA + D-Cache/DTCM coherency check
- `rtos_report`: NuttX `g_mmheap` heap fragmentation, `g_intstackalloc` ISR stack watermark,
  and Cortex-M `PRIMASK`/`BASEPRI`/`FAULTMASK`/`SHPR` interrupt masking audit
- `core_peripheral_report`: Direct bitfield decoder for `MPU`, `SCB`, `CACHE`, `TCM`, `NVIC`,
  `SYSTICK`/`STK`, `FPU`, and `DWT` when queried via `px4_peripheral_read` / `px4_pshow`.
"""

from __future__ import annotations
from dataclasses import dataclass
import rich.box
from rich.table import Table
from rich.text import Text

from . import utils
from .device import Device
from .semaphore import Semaphore


_INNER_OUTER_POLICY = {
    0: "Non-Cacheable",
    1: "Write-Back (RW-Alloc)",
    2: "Write-Through (no-WA)",
    3: "Write-Back (no-WA)",
}

_AP_DESCRIPTIONS = {
    0b000: "No access",
    0b001: "Priv RW",
    0b010: "Priv RW / Unpriv RO",
    0b011: "Full RW",
    0b100: "Reserved",
    0b101: "Priv RO",
    0b110: "RO (Priv/Unpriv)",
    0b111: "RO (Priv/Unpriv)",
}


@dataclass
class MpuRegionInfo:
    index: int
    enabled: bool
    base: int
    size: int
    end: int
    tex: int
    c: int
    b: int
    s: int
    ap: int
    xn: bool
    srd: int
    policy: str
    is_cacheable: bool
    is_write_back: bool

    def covers(self, addr: int) -> bool:
        if not self.enabled or not (self.base <= addr <= self.end):
            return False
        if self.size >= 256 and self.srd:
            sub_size = self.size // 8
            sub_idx = (addr - self.base) // sub_size
            if (self.srd >> sub_idx) & 1:
                return False
        return True


@dataclass
class CacheMpuSnapshot:
    cpuid: int
    part_no: int
    cpu_name: str
    ccr: int
    icache_en: bool
    dcache_en: bool
    bp_en: bool
    icache_kb: int
    dcache_kb: int
    dcache_line_bytes: int = 32
    cacr: int = 0
    force_wt: bool = False
    itcm_en: bool = False
    itcm_bytes: int = 0
    dtcm_en: bool = False
    dtcm_bytes: int = 0
    abfsr: int = 0
    mpu_dregions: int = 0
    mpu_ctrl: int = 0
    mpu_en: bool = False
    mpu_privdefena: bool = False
    mpu_hfnmiena: bool = False
    regions: list[MpuRegionInfo] = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.regions is None:
            self.regions = []

    def classify_address(self, addr: int) -> tuple[str, bool]:
        """
        Determines effective memory / cache policy at `addr` (highest matching enabled
        MPU region wins per ARMv7-M architecture; otherwise default system map).
        Returns `(description, has_write_back_dcache_hazard)`.
        """
        # Cortex-M7 Tightly Coupled Memories bypass D-Cache regardless of default map
        if self.part_no == 0xC27:
            if self.dtcm_en and 0x2000_0000 <= addr < 0x2000_0000 + self.dtcm_bytes:
                return ("DTCM (Tightly-Coupled, non-cached)", False)
            if self.itcm_en and 0x0000_0000 <= addr < self.itcm_bytes:
                return ("ITCM (Tightly-Coupled, non-cached)", False)

        matched: MpuRegionInfo | None = None
        if self.mpu_en:
            for reg in self.regions:
                if reg.covers(addr):
                    matched = reg  # Higher region number overrides lower

        if matched is not None:
            if not self.dcache_en or not matched.is_cacheable:
                return (f"MPU#{matched.index}: {matched.policy}", False)
            if self.force_wt or not matched.is_write_back:
                return (f"MPU#{matched.index}: Write-Through (coherent on CPU write, needs inv on DMA Rx)", False)
            return (f"MPU#{matched.index}: {matched.policy}", True)

        # Default ARMv7-M System Address Map (active if MPU disabled or PRIVDEFENA=1)
        if not self.mpu_en or self.mpu_privdefena:
            if (0x2000_0000 <= addr < 0x4000_0000) or (0x6000_0000 <= addr < 0x8000_0000):
                if not self.dcache_en:
                    return ("Default SRAM (D-Cache disabled)", False)
                if self.force_wt:
                    return ("Default SRAM (CACR.FORCEWT Write-Through)", False)
                return ("Default SRAM (Write-Back, Write-Allocate)", True)
            if 0x0000_0000 <= addr < 0x2000_0000:
                return ("Default Code/Flash (Write-Through)", False)
            return ("Default Device / Strongly-Ordered", False)

        return ("Unmapped (MPU Background Fault)", False)


def _decode_armv7m_tex_cb(tex: int, c: int, b: int, s: int) -> tuple[str, bool, bool]:
    sh = " +S" if s else ""
    if tex == 0:
        if (c, b) == (0, 0):
            return ("Strongly-Ordered", False, False)
        if (c, b) == (0, 1):
            return ("Device (Shareable)", False, False)
        if (c, b) == (1, 0):
            return (f"Normal Write-Through (no-WA){sh}", True, False)
        return (f"Normal Write-Back (no-WA){sh}", True, True)
    if tex == 1:
        if (c, b) == (0, 0):
            return (f"Normal Non-Cacheable{sh}", False, False)
        if (c, b) == (1, 1):
            return (f"Normal Write-Back (RW-Alloc){sh}", True, True)
        return (f"Impl-Defined (TEX=1,C={c},B={b})", False, False)
    if tex == 2 and (c, b) == (0, 0):
        return ("Device (Non-Shareable)", False, False)
    if tex & 0b100:
        outer = tex & 0x3
        inner = (c << 1) | b
        o_str = _INNER_OUTER_POLICY[outer]
        i_str = _INNER_OUTER_POLICY[inner]
        cacheable = (outer != 0) or (inner != 0)
        wb = (outer in (1, 3)) or (inner in (1, 3))
        if outer == inner:
            return (f"Normal {i_str}{sh}", cacheable, wb)
        return (f"Normal Outer={o_str} / Inner={i_str}{sh}", cacheable, wb)
    return (f"Reserved (TEX={tex},C={c},B={b})", False, False)


def _format_size(num_bytes: int) -> str:
    if num_bytes >= 1024 * 1024 and (num_bytes % (1024 * 1024)) == 0:
        return f"{num_bytes // (1024 * 1024)} MB"
    if num_bytes >= 1024 and (num_bytes % 1024) == 0:
        return f"{num_bytes // 1024} KB"
    return f"{num_bytes} B"


def _is_offline_mode() -> bool:
    try:
        import sys
        _px4_mod = sys.modules.get(__package__)
        return bool(getattr(_px4_mod, "_IS_OFFLINE", False))
    except Exception:
        return False


def read_cache_mpu_snapshot(gdb) -> CacheMpuSnapshot:
    dev = Device(gdb)
    is_offline = _is_offline_mode()
    cpuid = dev.read_uint(0xE000_ED00, 4, default=0) or 0
    part_no = (cpuid >> 4) & 0xFFF
    variant = (cpuid >> 20) & 0xF
    patch = cpuid & 0xF
    part_names = {
        0xC20: "Cortex-M0",
        0xC60: "Cortex-M0+",
        0xC23: "Cortex-M3",
        0xC24: "Cortex-M4",
        0xC27: "Cortex-M7",
        0xD20: "Cortex-M23",
        0xD21: "Cortex-M33",
    }
    cpu_name = f"{part_names.get(part_no, f'Part {part_no:#x}')} r{variant}p{patch}"

    ccr = dev.read_uint(0xE000_ED14, 4, default=0) or 0
    icache_en = bool((ccr >> 17) & 1)
    dcache_en = bool((ccr >> 16) & 1)
    bp_en = bool((ccr >> 18) & 1)

    icache_kb = 0
    dcache_kb = 0
    dcache_line_bytes = 32
    cacr = 0
    force_wt = False
    itcm_en = False
    itcm_bytes = 0
    dtcm_en = False
    dtcm_bytes = 0
    abfsr = 0

    if part_no == 0xC27:
        itcmcr = dev.read_uint(0xE000_EF90, 4, default=0) or 0
        dtcmcr = dev.read_uint(0xE000_EF94, 4, default=0) or 0
        cacr = dev.read_uint(0xE000_EF9C, 4, default=0) or 0
        abfsr = dev.read_uint(0xE000_EFA8, 4, default=0) or 0
        force_wt = bool((cacr >> 2) & 1)

        itcm_en = bool(itcmcr & 1)
        itcm_sz = (itcmcr >> 3) & 0xF
        if itcm_sz >= 3:
            itcm_bytes = 1 << (itcm_sz + 9)

        dtcm_en = bool(dtcmcr & 1)
        dtcm_sz = (dtcmcr >> 3) & 0xF
        if dtcm_sz >= 3:
            dtcm_bytes = 1 << (dtcm_sz + 9)

        clidr = dev.read_uint(0xE000_ED78, 4, default=0) or 0
        l1_ctype = clidr & 0x7
        if l1_ctype and not is_offline:
            orig_csselr = dev.read_uint(0xE000_ED84, 4, default=0) or 0
            try:
                if l1_ctype in (0x1, 0x3, 0x4):  # Has L1 I-Cache
                    dev.write_memory(0xE000_ED84, (1).to_bytes(4, "little"), 4)
                    ccsidr = dev.read_uint(0xE000_ED80, 4, default=0) or 0
                    sets = ((ccsidr >> 13) & 0x7FFF) + 1
                    ways = ((ccsidr >> 3) & 0x3FF) + 1
                    line_b = 4 << ((ccsidr & 0x7) + 2)
                    icache_kb = (sets * ways * line_b) // 1024
                if l1_ctype in (0x2, 0x3, 0x4):  # Has L1 D-Cache
                    dev.write_memory(0xE000_ED84, (0).to_bytes(4, "little"), 4)
                    ccsidr = dev.read_uint(0xE000_ED80, 4, default=0) or 0
                    sets = ((ccsidr >> 13) & 0x7FFF) + 1
                    ways = ((ccsidr >> 3) & 0x3FF) + 1
                    line_b = 4 << ((ccsidr & 0x7) + 2)
                    dcache_line_bytes = line_b
                    dcache_kb = (sets * ways * line_b) // 1024
            except Exception:
                pass
            finally:
                try:
                    dev.write_memory(0xE000_ED84, orig_csselr.to_bytes(4, "little"), 4)
                except Exception:
                    pass

    mpu_type = dev.read_uint(0xE000_ED90, 4, default=0) or 0
    mpu_dregions = (mpu_type >> 8) & 0xFF
    mpu_ctrl = dev.read_uint(0xE000_ED94, 4, default=0) or 0
    mpu_en = bool(mpu_ctrl & 1)
    mpu_hfnmiena = bool((mpu_ctrl >> 1) & 1)
    mpu_privdefena = bool((mpu_ctrl >> 2) & 1)

    regions: list[MpuRegionInfo] = []
    if mpu_dregions > 0:
        live_mpu_ok = False
        if not is_offline:
            orig_rnr = dev.read_uint(0xE000_ED98, 4, default=0) or 0
            try:
                for idx in range(mpu_dregions):
                    dev.write_memory(0xE000_ED98, idx.to_bytes(4, "little"), 4)
                    rbar = dev.read_uint(0xE000_ED9C, 4, default=0) or 0
                    rasr = dev.read_uint(0xE000_EDA0, 4, default=0) or 0
                    regions.append(_parse_mpu_region(idx, rbar, rasr))
                live_mpu_ok = True
            except Exception:
                regions.clear()
            finally:
                try:
                    dev.write_memory(0xE000_ED98, orig_rnr.to_bytes(4, "little"), 4)
                except Exception:
                    pass
        if not live_mpu_ok:
            # Offline coredump (or read-only stub): inspect banked RBAR/RASR + A1..A3 aliases without writing target RAM
            seen_idx: set[int] = set()
            cur_rnr = (dev.read_uint(0xE000_ED98, 4, default=0) or 0) & 0xFF
            for off_idx, (rb_addr, ra_addr) in enumerate([
                (0xE000_ED9C, 0xE000_EDA0),
                (0xE000_EDA4, 0xE000_EDA8),
                (0xE000_EDAC, 0xE000_EDB0),
                (0xE000_EDB4, 0xE000_EDB8),
            ]):
                rbar = dev.read_uint(rb_addr, 4, default=0) or 0
                rasr = dev.read_uint(ra_addr, 4, default=0) or 0
                idx = (rbar & 0xF) if ((rbar >> 4) & 1) else ((cur_rnr & ~0x3) | off_idx)
                if idx not in seen_idx and idx < mpu_dregions:
                    seen_idx.add(idx)
                    regions.append(_parse_mpu_region(idx, rbar, rasr))
            regions.sort(key=lambda r: r.index)

    return CacheMpuSnapshot(
        cpuid=cpuid,
        part_no=part_no,
        cpu_name=cpu_name,
        ccr=ccr,
        icache_en=icache_en,
        dcache_en=dcache_en,
        bp_en=bp_en,
        icache_kb=icache_kb,
        dcache_kb=dcache_kb,
        dcache_line_bytes=dcache_line_bytes,
        cacr=cacr,
        force_wt=force_wt,
        itcm_en=itcm_en,
        itcm_bytes=itcm_bytes,
        dtcm_en=dtcm_en,
        dtcm_bytes=dtcm_bytes,
        abfsr=abfsr,
        mpu_dregions=mpu_dregions,
        mpu_ctrl=mpu_ctrl,
        mpu_en=mpu_en,
        mpu_privdefena=mpu_privdefena,
        mpu_hfnmiena=mpu_hfnmiena,
        regions=regions,
    )


def _parse_mpu_region(idx: int, rbar: int, rasr: int) -> MpuRegionInfo:
    enabled = bool(rasr & 1)
    size_field = (rasr >> 1) & 0x1F
    size_bytes = 1 << (size_field + 1) if size_field >= 4 else 32
    raw_base = rbar & 0xFFFF_FFE0
    base = raw_base & ~(size_bytes - 1) if enabled else raw_base
    end = base + size_bytes - 1
    srd = (rasr >> 8) & 0xFF
    b = (rasr >> 16) & 1
    c = (rasr >> 17) & 1
    s = (rasr >> 18) & 1
    tex = (rasr >> 19) & 0x7
    ap = (rasr >> 24) & 0x7
    xn = bool((rasr >> 28) & 1)
    policy, cacheable, wb = _decode_armv7m_tex_cb(tex, c, b, s)
    return MpuRegionInfo(
        index=idx,
        enabled=enabled,
        base=base,
        size=size_bytes,
        end=end,
        tex=tex,
        c=c,
        b=b,
        s=s,
        ap=ap,
        xn=xn,
        srd=srd,
        policy=policy,
        is_cacheable=cacheable,
        is_write_back=wb,
    )


def cache_mpu_report(gdb) -> tuple[Table, Table, str]:
    """Returns `(summary_table, mpu_table, footer_text)` for `px4_cache_mpu` / `view='cache_mpu'`."""
    snap = read_cache_mpu_snapshot(gdb)

    sum_tbl = Table(box=rich.box.MINIMAL_DOUBLE_HEAD, title=f"ARMv7-M Core Cache / TCM / MPU ({snap.cpu_name})")
    sum_tbl.add_column("Subsystem")
    sum_tbl.add_column("State")
    sum_tbl.add_column("Register / Details")

    ic_size_str = f" ({snap.icache_kb} KB)" if snap.icache_kb else ""
    dc_size_str = f" ({snap.dcache_kb} KB)" if snap.dcache_kb else ""
    sum_tbl.add_row(
        "I-Cache / Branch Pred",
        "ENABLED" if snap.icache_en else "disabled",
        f"SCB->CCR={snap.ccr:#010x}{ic_size_str}, BP={'ON' if snap.bp_en else 'OFF'}",
    )
    dc_mode = "ENABLED (FORCEWT Write-Through)" if (snap.dcache_en and snap.force_wt) else (
        "ENABLED (Write-Back capable)" if snap.dcache_en else "disabled"
    )
    sum_tbl.add_row(
        "D-Cache",
        dc_mode,
        f"CACR={snap.cacr:#010x}{dc_size_str}, FORCEWT={int(snap.force_wt)}, ECCDIS={int((snap.cacr >> 1) & 1)}",
    )
    if snap.part_no == 0xC27:
        sum_tbl.add_row(
            "ITCM / DTCM",
            f"ITCM={'ON' if snap.itcm_en else 'OFF'}, DTCM={'ON' if snap.dtcm_en else 'OFF'}",
            f"ITCM={_format_size(snap.itcm_bytes)} @ 0x00000000, DTCM={_format_size(snap.dtcm_bytes)} @ 0x20000000, ABFSR={snap.abfsr:#x}",
        )
    sum_tbl.add_row(
        "MPU",
        "ENABLED" if snap.mpu_en else "disabled",
        f"MPU_CTRL={snap.mpu_ctrl:#010x} (DREGION={snap.mpu_dregions}, PRIVDEFENA={int(snap.mpu_privdefena)}, HFNMIENA={int(snap.mpu_hfnmiena)})",
    )

    mpu_tbl = Table(box=rich.box.MINIMAL_DOUBLE_HEAD, title="Configured MPU Regions")
    mpu_tbl.add_column("#", justify="right")
    mpu_tbl.add_column("Address Range")
    mpu_tbl.add_column("Size", justify="right")
    mpu_tbl.add_column("TEX:C:B:S")
    mpu_tbl.add_column("Memory & Cache Policy")
    mpu_tbl.add_column("Access")
    mpu_tbl.add_column("XN")
    mpu_tbl.add_column("SRD")

    active_count = 0
    for reg in snap.regions:
        if not reg.enabled:
            continue
        active_count += 1
        srd_str = f"{reg.srd:#04x}" if reg.srd else "-"
        mpu_tbl.add_row(
            str(reg.index),
            f"{reg.base:#010x}..{reg.end:#010x}",
            _format_size(reg.size),
            f"{reg.tex}:{reg.c}:{reg.b}:{reg.s}",
            reg.policy,
            _AP_DESCRIPTIONS.get(reg.ap, f"AP={reg.ap}"),
            "XN" if reg.xn else "exec",
            srd_str,
        )

    inactive = max(0, snap.mpu_dregions - active_count)
    footer = f"Active MPU regions: {active_count}/{snap.mpu_dregions} ({inactive} unused/disabled)."
    return sum_tbl, mpu_tbl, footer


def _build_svd_register_lookup(dev: Device) -> dict[int, str]:
    """Builds `{register_address: 'PERIPH.REG'}` from the loaded SVD file for DMA `PAR` labeling."""
    addr_map: dict[int, str] = {}
    if dev._SVD_FILE is None:
        return addr_map
    try:
        from cmsis_svd.parser import SVDParser
        svd_dev = SVDParser.for_xml_file(dev._SVD_FILE).get_device()
        for per in (svd_dev.peripherals or []):
            if per.base_address is None:
                continue
            for r in (per.registers or []):
                if r.address_offset is None:
                    continue
                addr_map.setdefault(per.base_address + r.address_offset, f"{per.name}.{r.name}")
    except Exception:
        pass
    return addr_map


def dma_report(gdb) -> tuple[Table, str]:
    """
    Scans active/configured STM32 DMA1, DMA2, BDMA, MDMA, DMAMUX1/2, and Ethernet_DMA
    channels and cross-checks all memory buffer pointers against D-Cache / MPU / DTCM rules.
    """
    dev = Device(gdb)
    snap = read_cache_mpu_snapshot(gdb)
    reg_lookup = _build_svd_register_lookup(dev)
    is_h7 = dev.devid in (0x0450, 0x0483)
    is_f4_f7 = dev.devid in (0x0413, 0x0419, 0x0431, 0x0449, 0x0451)

    tbl = Table(box=rich.box.MINIMAL_DOUBLE_HEAD, title="Active / Configured STM32 DMA Channels & Cache Coherency")
    tbl.add_column("Channel")
    tbl.add_column("En")
    tbl.add_column("Dir / Mode")
    tbl.add_column("Mux/Ch", justify="right")
    tbl.add_column("NDTR", justify="right")
    tbl.add_column("Periph / Src")
    tbl.add_column("Memory / Dst")
    tbl.add_column("Flags")
    tbl.add_column("Cache / Bus Audit")

    warnings: list[str] = []
    aligned_wb_notes: int = 0
    line_bytes = max(4, snap.dcache_line_bytes or 32)

    def _audit_dma_mem(controller: str, ch_label: str, addr: int) -> Text:
        nonlocal aligned_wb_notes
        if addr == 0:
            return Text("-")
        if is_h7:
            if controller in ("DMA1", "DMA2", "ETH_DMA") and 0x2000_0000 <= addr < 0x2002_0000:
                msg = f"{ch_label}: {addr:#010x} is in DTCM (inaccessible to {controller} on STM32H7!)"
                warnings.append(msg)
                return Text("ERR: DTCM inaccessible!", style="bold red")
            if controller == "BDMA":
                sram4_end = 0x3800_4000 if dev.devid == 0x0483 else 0x3801_0000
                in_sram4 = 0x3800_0000 <= addr < sram4_end
                in_bkpsram = 0x3880_0000 <= addr < 0x3880_1000
                if not (in_sram4 or in_bkpsram):
                    msg = (
                        f"{ch_label}: {addr:#010x} is outside D3 SRAM4 (0x38000000..{sram4_end:#010x}) "
                        "and BackupSRAM (0x38800000..0x38801000) — inaccessible to BDMA!"
                    )
                    warnings.append(msg)
                    return Text("ERR: Not in D3 SRAM4/BkpSRAM!", style="bold red")
        policy_desc, wb_hazard = snap.classify_address(addr)
        if wb_hazard:
            misalign = addr & (line_bytes - 1)
            if misalign == 0:
                aligned_wb_notes += 1
                return Text(f"INFO: WB D-Cache ({line_bytes}B-aligned, driver-managed)", style="dim")
            warnings.append(
                f"{ch_label}: {addr:#010x} is unaligned (+{misalign}B) in Write-Back D-Cache ({policy_desc}) "
                f"— shares {line_bytes}B cache line with adjacent data!"
            )
            return Text(f"WARN: Unaligned WB (+{misalign}B/{line_bytes}B, {policy_desc})", style="bold yellow")
        return Text(f"OK ({policy_desc})")

    def _fmt_periph(addr: int) -> str:
        if label := reg_lookup.get(addr):
            return f"{addr:#010x} ({label})"
        return f"{addr:#010x}"

    # 1. DMA1 & DMA2 (8 streams each on STM32F4 / F7 / H7)
    dma1_clk = True
    dma2_clk = True
    eth_clk = False
    bdma_clk = False
    mdma_clk = False
    if is_h7:
        ahb1 = dev.read_uint(0x5802_44D8, 4, default=0) or 0
        ahb3 = dev.read_uint(0x5802_44D4, 4, default=0) or 0
        ahb4 = dev.read_uint(0x5802_44E0, 4, default=0) or 0
        dma1_clk = bool(ahb1 & (1 << 0))
        dma2_clk = bool(ahb1 & (1 << 1))
        eth_clk = bool(ahb1 & (1 << 15))
        mdma_clk = bool(ahb3 & (1 << 0))
        bdma_clk = bool(ahb4 & (1 << 21))
    elif is_f4_f7:
        ahb1 = dev.read_uint(0x4002_3830, 4, default=0) or 0
        dma1_clk = bool(ahb1 & (1 << 21))
        dma2_clk = bool(ahb1 & (1 << 22))
        eth_clk = bool(ahb1 & (1 << 25))

    if is_h7 or is_f4_f7:
        isr_shifts = (0, 6, 16, 22)
        dir_names = {0: "P->M", 1: "M->P", 2: "M->M", 3: "RSVD"}
        dma1_base, dma2_base = (0x4002_0000, 0x4002_0400) if is_h7 else (0x4002_6000, 0x4002_6400)
        for d_idx, (d_name, d_base, clocked) in enumerate([
            ("DMA1", dma1_base, dma1_clk),
            ("DMA2", dma2_base, dma2_clk),
        ]):
            if not clocked:
                continue
            lisr = dev.read_uint(d_base + 0x00, 4, default=0) or 0
            hisr = dev.read_uint(d_base + 0x04, 4, default=0) or 0
            for s in range(8):
                s_base = d_base + 0x10 + 0x18 * s
                cr = dev.read_uint(s_base + 0x00, 4, default=0) or 0
                ndtr = dev.read_uint(s_base + 0x04, 4, default=0) or 0
                par = dev.read_uint(s_base + 0x08, 4, default=0) or 0
                m0ar = dev.read_uint(s_base + 0x0C, 4, default=0) or 0
                m1ar = dev.read_uint(s_base + 0x10, 4, default=0) or 0

                mux_req = 0
                if is_h7:
                    mux_ch = d_idx * 8 + s
                    mux_cr = dev.read_uint(0x4002_0800 + 4 * mux_ch, 4, default=0) or 0
                    mux_req = mux_cr & 0xFF
                else:
                    mux_req = (cr >> 25) & 0xF

                en = bool(cr & 1)
                if not (en or par or m0ar or mux_req):
                    continue

                if cr == 0:
                    mode_str = "-"
                    dbm = ""
                else:
                    d_dir = dir_names[(cr >> 6) & 0x3]
                    circ = "+CIRC" if ((cr >> 8) & 1) else ""
                    dbm = "+DBM" if ((cr >> 18) & 1) else ""
                    mode_str = f"{d_dir}{circ}{dbm}"
                raw_isr = (lisr if s < 4 else hisr) >> isr_shifts[s % 4]
                flgs = []
                if raw_isr & (1 << 3): flgs.append("TE")
                if raw_isr & (1 << 2): flgs.append("DME")
                if raw_isr & (1 << 0): flgs.append("FE")
                if raw_isr & (1 << 5): flgs.append("TC")

                ch_label = f"{d_name}.S{s}"
                mem_str = f"{m0ar:#010x}" + (f" / {m1ar:#010x}" if dbm and m1ar else "")
                audit = _audit_dma_mem(d_name, ch_label, m0ar) if (cr or m0ar) else Text("-")
                if cr and ((cr >> 6) & 0x3) == 2 and par and "ERR" not in str(audit):
                    audit_src = _audit_dma_mem(d_name, f"{ch_label}(SRC)", par)
                    if "ERR" in str(audit_src) or "WARN" in str(audit_src):
                        audit = audit_src
                if dbm and m1ar and "ERR" not in str(audit):
                    audit_m1 = _audit_dma_mem(d_name, f"{ch_label}(M1)", m1ar)
                    if "ERR" in str(audit_m1) or "WARN" in str(audit_m1):
                        audit = audit_m1

                tbl.add_row(
                    ch_label,
                    "ON" if en else "off",
                    mode_str,
                    f"req={mux_req}" if is_h7 else f"ch={mux_req}",
                    str(ndtr),
                    _fmt_periph(par),
                    mem_str,
                    ",".join(flgs) or "-",
                    audit,
                )

    # 2. STM32H7 BDMA + DMAMUX2
    if is_h7 and bdma_clk:
        bdma_isr = dev.read_uint(0x5802_5400, 4, default=0) or 0
        for c in range(8):
            c_base = 0x5802_5408 + 0x14 * c
            ccr = dev.read_uint(c_base + 0x00, 4, default=0) or 0
            cndtr = dev.read_uint(c_base + 0x04, 4, default=0) or 0
            cpar = dev.read_uint(c_base + 0x08, 4, default=0) or 0
            cm0ar = dev.read_uint(c_base + 0x0C, 4, default=0) or 0
            cm1ar = dev.read_uint(c_base + 0x10, 4, default=0) or 0
            mux2_cr = dev.read_uint(0x5802_5800 + 4 * c, 4, default=0) or 0
            req2 = mux2_cr & 0xFF
            en = bool(ccr & 1)
            if not (en or cpar or cm0ar or req2):
                continue
            b_dbm = bool((ccr >> 15) & 1)
            if ccr == 0:
                b_mode_str = "-"
            else:
                b_dir = "M->M" if ((ccr >> 14) & 1) else ("M->P" if ((ccr >> 4) & 1) else "P->M")
                circ = "+CIRC" if ((ccr >> 5) & 1) else ""
                b_mode_str = f"{b_dir}{circ}{'+DBM' if b_dbm else ''}"
            te = "TE" if ((bdma_isr >> (4 * c + 3)) & 1) else "-"
            ch_label = f"BDMA.C{c}"
            b_audit = _audit_dma_mem("BDMA", ch_label, cm0ar) if (ccr or cm0ar) else Text("-")
            if ccr and ((ccr >> 14) & 1) and cpar and "ERR" not in str(b_audit):
                b_src = _audit_dma_mem("BDMA", f"{ch_label}(SRC)", cpar)
                if "ERR" in str(b_src) or "WARN" in str(b_src):
                    b_audit = b_src
            if b_dbm and cm1ar and "ERR" not in str(b_audit):
                b_m1 = _audit_dma_mem("BDMA", f"{ch_label}(M1)", cm1ar)
                if "ERR" in str(b_m1) or "WARN" in str(b_m1):
                    b_audit = b_m1
            tbl.add_row(
                ch_label,
                "ON" if en else "off",
                b_mode_str,
                f"req2={req2}",
                str(cndtr),
                _fmt_periph(cpar),
                f"{cm0ar:#010x}" + (f" / {cm1ar:#010x}" if b_dbm and cm1ar else ""),
                te,
                b_audit,
            )

    # 3. STM32H7 MDMA
    if is_h7 and mdma_clk:
        for c in range(16):
            c_base = 0x5200_0040 + 0x40 * c
            cisr = dev.read_uint(c_base + 0x00, 4, default=0) or 0
            ccr = dev.read_uint(c_base + 0x0C, 4, default=0) or 0
            cbndtr = dev.read_uint(c_base + 0x14, 4, default=0) or 0
            csar = dev.read_uint(c_base + 0x18, 4, default=0) or 0
            cdar = dev.read_uint(c_base + 0x1C, 4, default=0) or 0
            en = bool(ccr & 1)
            if not (en or csar or cdar):
                continue
            ch_label = f"MDMA.C{c}"
            mdma_flgs = []
            if cisr & (1 << 0):
                mdma_flgs.append("TE")
            if cisr & (1 << 1):
                mdma_flgs.append("TC")
            m_audit = _audit_dma_mem("MDMA", ch_label, cdar) if cdar else Text("-")
            if csar and not (0x4000_0000 <= csar < 0x6000_0000) and "ERR" not in str(m_audit):
                m_src = _audit_dma_mem("MDMA", f"{ch_label}(SRC)", csar)
                if "ERR" in str(m_src) or "WARN" in str(m_src):
                    m_audit = m_src
            tbl.add_row(
                ch_label,
                "ON" if en else "off",
                "MDMA",
                "-",
                str(cbndtr & 0x1FFFF),
                _fmt_periph(csar),
                f"{cdar:#010x}",
                ",".join(mdma_flgs) or "-",
                m_audit,
            )

    # 4. STM32H7 Ethernet_DMA (0x40029000)
    if is_h7 and eth_clk:
        eth_base = 0x4002_9000
        dmadsr = dev.read_uint(eth_base + 0x0C, 4, default=0) or 0
        txcr = dev.read_uint(eth_base + 0x104, 4, default=0) or 0
        rxcr = dev.read_uint(eth_base + 0x108, 4, default=0) or 0
        txdlar = dev.read_uint(eth_base + 0x114, 4, default=0) or 0
        rxdlar = dev.read_uint(eth_base + 0x11C, 4, default=0) or 0
        catxbr = dev.read_uint(eth_base + 0x154, 4, default=0) or 0
        carxbr = dev.read_uint(eth_base + 0x15C, 4, default=0) or 0
        txrlr = (dev.read_uint(eth_base + 0x12C, 4, default=0) or 0) & 0x3FF
        rxrlr = (dev.read_uint(eth_base + 0x130, 4, default=0) or 0) & 0x3FF
        tps = (dmadsr >> 12) & 0xF
        rps = (dmadsr >> 8) & 0xF
        if (txcr & 1) or txdlar:
            tx_audit = _audit_dma_mem("ETH_DMA", "ETH_DMA.TxDesc", txdlar)
            if catxbr:
                tx_buf_audit = _audit_dma_mem("ETH_DMA", "ETH_DMA.TxBuf", catxbr)
                if "ERR" not in str(tx_audit) and ("ERR" in str(tx_buf_audit) or "WARN" in str(tx_buf_audit)):
                    tx_audit = tx_buf_audit
            tbl.add_row(
                "ETH_DMA.Tx",
                "ON" if (txcr & 1) else "off",
                "M->ETH",
                f"ring={txrlr + 1}",
                f"TPS={tps:#x}",
                f"Desc={txdlar:#010x}",
                f"Buf={catxbr:#010x}",
                "-",
                tx_audit,
            )
        if (rxcr & 1) or rxdlar:
            rx_audit = _audit_dma_mem("ETH_DMA", "ETH_DMA.RxDesc", rxdlar)
            if carxbr:
                rx_buf_audit = _audit_dma_mem("ETH_DMA", "ETH_DMA.RxBuf", carxbr)
                if "ERR" not in str(rx_audit) and ("ERR" in str(rx_buf_audit) or "WARN" in str(rx_buf_audit)):
                    rx_audit = rx_buf_audit
            tbl.add_row(
                "ETH_DMA.Rx",
                "ON" if (rxcr & 1) else "off",
                "ETH->M",
                f"ring={rxrlr + 1}",
                f"RPS={rps:#x}",
                f"Desc={rxdlar:#010x}",
                f"Buf={carxbr:#010x}",
                "-",
                rx_audit,
            )

    if warnings:
        summary = f"Coherency / bus warnings: {len(warnings)}\n" + "\n".join(f"  ! {w}" for w in warnings)
    elif aligned_wb_notes:
        summary = (
            f"Coherency warnings: 0 ({aligned_wb_notes} {line_bytes}B-aligned Write-Back buffer(s) "
            "detected as INFO — standard for driver-managed dcache clean/invalidate)."
        )
    else:
        summary = "All inspected DMA descriptor & buffer addresses pass DTCM/SRAM4 bus & D-Cache checks."
    return tbl, summary


def interrupt_stack_info(gdb) -> dict | None:
    """
    Computes NuttX dedicated interrupt stack (`g_intstackalloc`..`g_intstacktop`)
    high-water mark from `0xdeadbeef` stack coloration, prioritizing the primary
    firmware ELF over auxiliary `bootloader.elf` symbol tables.
    """
    base_addr = utils.resolve_symbol_address(gdb, "g_intstackalloc")
    top_addr = utils.resolve_symbol_address(gdb, "g_intstacktop")
    if base_addr is None or top_addr is None:
        try:
            base_addr = int(gdb.parse_and_eval("(unsigned int)&g_intstackalloc"))
            top_addr = int(gdb.parse_and_eval("(unsigned int)&g_intstacktop"))
        except Exception:
            return None
    if top_addr <= base_addr or (top_addr - base_addr) > 0x20000:
        return None
    limit = top_addr - base_addr
    dev = Device(gdb)
    try:
        words = dev.read_memory(base_addr, limit).cast("I")
    except Exception:
        return None
    free_words = 0
    for w in words:
        if w != 0xDEADBEEF:
            break
        free_words += 1
    used = limit - free_words * 4
    return {
        "base": base_addr,
        "top": top_addr,
        "used": used,
        "limit": limit,
        "percent": (100.0 * used / limit) if limit else 0.0,
    }


def nuttx_heap_info(gdb) -> dict | None:
    """
    Audits NuttX `g_mmheap` total/used/free bytes, largest contiguous free block,
    fragmentation %, free-list `blink` integrity, and `mm_semaphore` holder/PI state.
    Supports both NuttX 12.x `struct mm_heap_s *g_mmheap` pointer globals and older
    static `struct mm_heap_s g_mmheap` / `g_mmheap[1]` instances, prioritizing the
    primary firmware ELF over auxiliary `bootloader.elf` symbol tables.
    """
    sym = utils.lookup_global_symbol(gdb, "g_mmheap") or utils.lookup_static_symbol(gdb, "g_mmheap")
    val = None
    sym_addr: int | None = None
    if sym is not None:
        try:
            val = sym.value()
            if val.address is not None:
                sym_addr = int(val.address)
        except Exception:
            val = None
    if val is None:
        # Fallback for minimal-symbol-only or mocked GDB environments
        sym_addr = utils.resolve_symbol_address(gdb, "g_mmheap")
        try:
            if sym_addr is not None:
                ptr_t = gdb.lookup_type("struct mm_heap_s").pointer().pointer()
                val = gdb.Value(sym_addr).cast(ptr_t).dereference()
            else:
                val = gdb.parse_and_eval("g_mmheap")
                if val.address is not None:
                    sym_addr = int(val.address)
        except Exception:
            return None

    heap_addr: int | None = sym_addr
    try:
        heap_struct_t = None
        try:
            heap_struct_t = utils.lookup_struct_type(gdb, "struct mm_heap_s")
        except Exception:
            heap_struct_t = None

        t = val.type.strip_typedefs()
        ptr_code = t.pointer().code
        while t.code == ptr_code:
            ptr_val = int(val)
            if ptr_val in (0, 0xFEEDC0DE):
                return {
                    "uninitialized": True,
                    "pointer": ptr_val,
                    "symbol_addr": sym_addr,
                }
            heap_addr = ptr_val
            if heap_struct_t is not None:
                val = gdb.Value(ptr_val).cast(heap_struct_t.pointer()).dereference()
            else:
                val = val.dereference()
            t = val.type.strip_typedefs()
        if t.code == 2:  # gdb.TYPE_CODE_ARRAY (`struct mm_heap_s g_mmheap[1]`)
            val = val[0]
            if val.address is not None:
                heap_addr = int(val.address)
            t = val.type.strip_typedefs()
        if heap_struct_t is not None and getattr(t, "sizeof", 0) != getattr(heap_struct_t, "sizeof", 0) and val.address is not None:
            val = gdb.Value(int(val.address)).cast(heap_struct_t.pointer()).dereference()
        heap = val
        heap_size = int(heap["mm_heapsize"])
        if heap_size <= 0 or heap_size == 0xFEEDC0DE:
            return {
                "uninitialized": True,
                "pointer": heap_addr,
                "symbol_addr": sym_addr,
            }
    except Exception:
        return None

    sem_val = utils.gdb_getfield(heap, "mm_semaphore")
    if sem_val is None:
        lock_val = utils.gdb_getfield(heap, "mm_lock")
        sem_val = utils.gdb_getfield(lock_val, "sem") if lock_val is not None else None
    sem_str = Semaphore(gdb, sem_val).to_string() if sem_val is not None else "<n/a>"

    nodelist = heap["mm_nodelist"]
    nl_base = int(nodelist.address)
    nl_bytes = int(nodelist.type.sizeof)
    nl_end = nl_base + nl_bytes
    n_buckets = utils.gdb_len(nodelist)

    free_chunks: list[int] = []
    corrupted: str | None = None
    seen_nodes: set[int] = set()
    visited = 0
    for b_idx in range(n_buckets):
        if corrupted or visited >= 8192:
            break
        bucket_node = nodelist[b_idx]
        bucket_addr = int(bucket_node.address)
        if bucket_addr in seen_nodes:
            continue
        seen_nodes.add(bucket_addr)
        prev_addr = bucket_addr
        cur_ptr = bucket_node["flink"]
        while int(cur_ptr) not in (0, 0xFEEDC0DE) and visited < 8192:
            cur_addr = int(cur_ptr)
            visited += 1
            try:
                node = cur_ptr.dereference()
                blink_addr = int(node["blink"])
                if blink_addr != prev_addr:
                    corrupted = f"Free-list blink mismatch at {cur_addr:#x} (blink={blink_addr:#x}, expected={prev_addr:#x})"
                    break
                if nl_base <= cur_addr < nl_end:
                    seen_nodes.add(cur_addr)
                else:
                    if cur_addr in seen_nodes:
                        corrupted = f"Cycle detected in mm_nodelist at {cur_addr:#x}"
                        break
                    seen_nodes.add(cur_addr)
                    sz = int(node["size"]) & ~0x3
                    if sz > 0:
                        free_chunks.append(sz)
                prev_addr = cur_addr
                cur_ptr = node["flink"]
            except Exception as exc:
                corrupted = f"Memory read error in mm_nodelist at {cur_addr:#x}: {exc}"
                break

    free_bytes = sum(free_chunks)
    used_bytes = max(0, heap_size - free_bytes)
    largest_free = max(free_chunks) if free_chunks else 0
    frag_pct = (100.0 * (1.0 - largest_free / free_bytes)) if free_bytes > 0 else 0.0
    return {
        "uninitialized": False,
        "heap_addr": heap_addr,
        "symbol_addr": sym_addr,
        "heap_size": heap_size,
        "used_bytes": used_bytes,
        "free_bytes": free_bytes,
        "free_chunks": len(free_chunks),
        "largest_free": largest_free,
        "fragmentation_pct": frag_pct,
        "semaphore": sem_str,
        "corrupted": corrupted,
    }


def rtos_report(gdb) -> Table:
    """
    Builds a consolidated NuttX RTOS & Cortex-M exception/masking health table
    (`g_mmheap` heap, `g_intstackalloc` ISR stack, `PRIMASK`/`BASEPRI`/`SHPR`).
    """
    dev = Device(gdb)
    tbl = Table(box=rich.box.MINIMAL_DOUBLE_HEAD, title="NuttX RTOS Heap, ISR Stack & Cortex-M Interrupt Masking")
    tbl.add_column("Category")
    tbl.add_column("Metric / Register")
    tbl.add_column("Status / Value")

    # 1. Heap (`g_mmheap`)
    if hinfo := nuttx_heap_info(gdb):
        if hinfo.get("uninitialized"):
            ptr_val = hinfo.get("pointer")
            sym_a = hinfo.get("symbol_addr")
            loc_suffix = f" @ {sym_a:#010x}" if sym_a else ""
            if ptr_val == 0xFEEDC0DE:
                note = f"Not captured in partial hardfault coredump (g_mmheap=0xfeedc0de{loc_suffix})"
            else:
                ptr_s = f"{ptr_val:#010x}" if isinstance(ptr_val, int) else "NULL"
                note = f"Uninitialized (g_mmheap={ptr_s}{loc_suffix}; pre-umm_initialize)"
            tbl.add_row("Heap (g_mmheap)", "Status", note)
        else:
            addr_suffix = f" @ {hinfo['heap_addr']:#010x}" if hinfo.get("heap_addr") else ""
            tbl.add_row(
                "Heap (g_mmheap)",
                "Usage / Free / Largest",
                f"total={hinfo['heap_size']} B, used={hinfo['used_bytes']} B, "
                f"free={hinfo['free_bytes']} B ({hinfo['free_chunks']} chunks, largest={hinfo['largest_free']} B, "
                f"frag={hinfo['fragmentation_pct']:.1f}%){addr_suffix}",
            )
            tbl.add_row("Heap (g_mmheap)", "mm_semaphore", Text(str(hinfo["semaphore"])))
            if hinfo["corrupted"]:
                tbl.add_row("Heap (g_mmheap)", "Integrity", Text(f"CORRUPTED: {hinfo['corrupted']}", style="bold red"))
            else:
                tbl.add_row("Heap (g_mmheap)", "Integrity", "OK (mm_nodelist doubly-linked list verified)")

    # 2. Dedicated Interrupt Stack (`g_intstackalloc`)
    if isr_stk := interrupt_stack_info(gdb):
        warn = isr_stk["percent"] >= 85.0
        val_txt = (
            f"{isr_stk['used']} / {isr_stk['limit']} B ({isr_stk['percent']:.1f}%) "
            f"@ {isr_stk['base']:#010x}..{isr_stk['top']:#010x}"
        )
        tbl.add_row(
            "ISR Stack",
            "g_intstackalloc..top",
            Text(val_txt, style="bold red" if warn else ""),
        )
    else:
        tbl.add_row("ISR Stack", "g_intstackalloc", "Not present (CONFIG_ARCH_INTERRUPTSTACK disabled)")

    # 3. Cortex-M Exception Masking & System Handler Priorities
    try:
        regs = dev.registers
    except Exception:
        regs = {}
    primask = regs.get("primask", 0)
    basepri = regs.get("basepri", 0) & 0xFF
    faultmask = regs.get("faultmask", 0)
    control = regs.get("control", 0)
    icsr = dev.read_uint(0xE000_ED04, 4, default=0) or 0
    aircr = dev.read_uint(0xE000_ED0C, 4, default=0) or 0
    vtor = dev.read_uint(0xE000_ED08, 4, default=0) or 0
    prigroup = (aircr >> 8) & 0x7

    mask_notes = []
    if primask & 1:
        mask_notes.append("PRIMASK=1 (ALL configurable interrupts masked!)")
    if faultmask & 1:
        mask_notes.append("FAULTMASK=1 (HardFault/configurable faults masked!)")
    if basepri:
        mask_notes.append(f"BASEPRI={basepri:#04x} (IRQs with numeric prio >= {basepri:#04x} masked)")
    mask_summary = " | ".join(mask_notes) if mask_notes else "Unmasked (PRIMASK=0, BASEPRI=0, FAULTMASK=0)"
    tbl.add_row(
        "IRQ Masking",
        "PRIMASK / BASEPRI / FAULTMASK",
        Text(mask_summary, style="bold yellow" if mask_notes else ""),
    )

    vectactive = icsr & 0x1FF
    vectpending = (icsr >> 12) & 0x1FF
    tbl.add_row(
        "SCB / CPU Mode",
        "VTOR / ICSR / CONTROL",
        f"VTOR={vtor:#010x}, VECTACTIVE={vectactive} (IRQ {vectactive - 16 if vectactive >= 16 else 'Thread/Sys'}), "
        f"VECTPENDING={vectpending}, PRIGROUP={prigroup}, CONTROL={control:#x}",
    )
    tbl.add_row(
        "System Priorities",
        "SHPR1..3",
        f"MemManage={dev._priority(-12):#04x}, BusFault={dev._priority(-11):#04x}, "
        f"UsageFault={dev._priority(-10):#04x}, SVCall={dev._priority(-5):#04x}, "
        f"PendSV={dev._priority(-2):#04x}, SysTick={dev._priority(-1):#04x}",
    )
    return tbl


def core_peripheral_report(gdb, peripheral: str, register: str | None = None) -> str | None:
    """
    Handles ARMv7-M core peripherals missing from ST's vendor SVD files
    (`MPU`, `CACHE`, `TCM`, `SCB`, `NVIC`, `SYSTICK`/`STK`, `FPU`, `DWT`).
    Returns formatted output string, or `None` if `peripheral` is not a core peripheral.
    """
    from io import StringIO
    from rich.console import Console

    p_up = peripheral.strip().upper()
    reg_up = register.strip().upper() if register else None

    if p_up in ("MPU", "CACHE", "TCM"):
        buf = StringIO()
        cons = Console(file=buf, force_terminal=False, width=180)
        sum_tbl, mpu_tbl, footer = cache_mpu_report(gdb)
        if p_up in ("CACHE", "TCM"):
            cons.print(sum_tbl)
        elif p_up == "MPU":
            cons.print(sum_tbl)
            cons.print(mpu_tbl)
            cons.print(footer)
        return buf.getvalue().strip()

    if p_up == "DWT":
        dev = Device(gdb)
        demcr = dev.read_uint(0xE000_EDFC, 4, default=0) or 0
        ctrl = dev.read_uint(0xE000_1000, 4, default=0) or 0
        cyccnt = dev.read_uint(0xE000_1004, 4, default=0) or 0
        lines = [
            f"DCB->DEMCR  @ 0xE000EDFC = {demcr:#010x} (TRCENA={(demcr >> 24) & 1}, MON_EN={(demcr >> 16) & 1}, VC_MASK={demcr & 0x7FF:#x})",
            f"DWT->CTRL   @ 0xE0001000 = {ctrl:#010x} (NUMCOMP={(ctrl >> 28) & 0xF}, CYCCNTENA={ctrl & 1})",
            f"DWT->CYCCNT @ 0xE0001004 = {cyccnt:#010x} ({cyccnt})",
        ]
        if reg_up:
            filtered = [ln for ln in lines if reg_up in ln.upper()]
            if filtered:
                return "\n".join(filtered)
        return "\n".join(lines)

    arm_cmd_map = {
        "SCB": "arm scb",
        "NVIC": "arm nvic",
        "SYSTICK": "arm systick",
        "STK": "arm systick",
        "FPU": "arm fpu",
    }
    if arm_cmd := arm_cmd_map.get(p_up):
        out = gdb.execute(arm_cmd, to_string=True) or ""
        if reg_up:
            # Filter output block to the requested register name if specified
            blocks: list[str] = []
            keep = False
            for ln in out.splitlines():
                if not ln.startswith((" ", "\t")) and ln.strip():
                    keep = reg_up in ln.upper()
                if keep:
                    blocks.append(ln)
            if blocks:
                return "\n".join(blocks)
        return out.strip()

    return None
