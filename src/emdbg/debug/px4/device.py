# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
from . import utils
from dataclasses import dataclass
from .base import Base
from functools import cached_property
from pathlib import Path
import re, time
import rich.box
from rich.text import Text
from rich.table import Table


class Device(Base):
    """
    Accessors for the state of ARM Cortex-M CPU, STM32 identifiers, uptime, and
    NuttX kernel internals.
    """
    _HRT_CNT = 0x4001_0424
    # Maps STM32 external IRQ number (attached to `hrt_tim_isr`) -> TIMx_CNT address (TIM1..TIM17)
    _HRT_IRQ_TO_CNT = {
        24: 0x4001_4024,  # TIM1_BRK_TIM9  -> TIM9_CNT
        25: 0x4001_4424,  # TIM1_UP_TIM10  -> TIM10_CNT
        26: 0x4001_4824,  # TIM1_TRG_TIM11 -> TIM11_CNT
        27: 0x4001_0024,  # TIM1_CC        -> TIM1_CNT
        28: 0x4000_0024,  # TIM2           -> TIM2_CNT
        29: 0x4000_0424,  # TIM3           -> TIM3_CNT
        30: 0x4000_0824,  # TIM4           -> TIM4_CNT
        43: 0x4000_1824,  # TIM8_BRK_TIM12 -> TIM12_CNT
        44: 0x4000_1C24,  # TIM8_UP_TIM13  -> TIM13_CNT
        45: 0x4000_2024,  # TIM8_TRG_TIM14 -> TIM14_CNT
        46: 0x4001_0424,  # TIM8_CC        -> TIM8_CNT
        50: 0x4000_0C24,  # TIM5           -> TIM5_CNT
        116: 0x4001_4024, # TIM15 (H7)     -> TIM15_CNT
        117: 0x4001_4424, # TIM16 (H7)     -> TIM16_CNT
        118: 0x4001_4824, # TIM17 (H7)     -> TIM17_CNT
    }
    _SCS_ICTR = 0xE000_E004
    _SYST_CSR = 0xE000_E010
    _SCB_CPUID = 0xE000_ED00
    _SCB_ICSR = 0xE000_ED04
    _SCB_VTOR = 0xE000_ED08
    _SCS_SHPR = 0xE000_ED18
    _SCB_SHCSR = 0xE000_ED24
    _DCB_DEMCR = 0xE000_EDFC
    _NVIC_ISER = 0xE000_E100
    _NVIC_ISPR = 0xE000_E200
    _NVIC_IABR = 0xE000_E300
    _NVIC_IPR = 0xE000_E400

    # Try them all until one of them does not return zero
    _DBG_IDCODE = [0xE004_2000, 0x5C00_1000]

    @cached_property
    def _IDCODE_REVISION(self):
        per_device = {
            # RM0433: STM32H742/743/753/750 (0x2003 is 480 MHz Rev V, 0x1003 is Rev Y)
            0x0450: {0x1000: "A", 0x1001: "Z", 0x1003: "Y", 0x2001: "X", 0x2003: "V"},
            # RM0468: STM32H723/733/725/735/730
            0x0483: {0x1000: "A", 0x1001: "Z"},
            # RM0410 / RM0385: STM32F74x/75x/76x/77x
            0x0449: {0x1000: "A", 0x1001: "Z"},
            0x0451: {0x1000: "A", 0x1001: "Z"},
            # RM0090: STM32F405/407 & STM32F42x/43x
            0x0413: {0x1000: "A", 0x1001: "Z", 0x1003: "1", 0x1007: "2", 0x2001: "Y", 0x2003: "4"},
            0x0419: {0x1000: "A", 0x1001: "Z", 0x1003: "Y", 0x1007: "1", 0x2001: "3", 0x2003: "5"},
        }
        if dev_map := per_device.get(self.devid):
            if rev_str := dev_map.get(self.rev):
                return rev_str
        return {
            0x1000: "A",
            0x1001: "Z",
            0x1003: "Y",
            0x1007: "4",
            0x2001: "X",
            0x2003: "V",
        }.get(self.rev, "")

    @cached_property
    def _IDCODE_DEVICE(self):
        return {
            0x0413: "STM32F405xx/07xx, STM32F415xx/17xx",
            0x0419: "STM32F42xxx, STM32F43xxx",
            0x0431: "STM32F411xC/E",
            0x0415: "STM32L47/L48xx",
            0x0449: "STM32F74xx, STM32F75xx",
            0x0451: "STM32F76xx, STM32F77xx",
            0x0450: "STM32H742, STM32H743/753/745/755, STM32H750",
            0x0483: "STM32H723/733, STM32H725/735, STM32H730",
            0x0468: "STM32G431/441xx",
            0x0469: "STM32G473/474/483/484xx",
        }.get(self.devid, "Unknown")

    @cached_property
    def _GPIOS(self):
        return {
            0x0413: list(range(0x4002_0000, 0x4002_2401, 0x400)),
            0x0419: list(range(0x4002_0000, 0x4002_2801, 0x400)),
            0x0431: list(range(0x4002_0000, 0x4002_1001, 0x400)) + [0x4002_1C00],
            0x0415: list(range(0x4800_0000, 0x4800_2000, 0x400)),
            0x0449: list(range(0x4002_0000, 0x4002_2801, 0x400)),
            # FMUv5x/v6x don't use ports J and K
            0x0451: list(range(0x4002_0000, 0x4002_2001, 0x400)),
            0x0450: list(range(0x5802_0000, 0x5802_2001, 0x400)),
            0x0483: list(range(0x5802_0000, 0x5802_2C01, 0x400)),
            0x0468: list(range(0x4800_0000, 0x4800_1801, 0x400)),
            0x0469: list(range(0x4800_0000, 0x4800_1801, 0x400)),
        }.get(self.devid, [])

    @cached_property
    def _SYSTEM_MEMORIES(self):
        # Only dump mapped ARMv7-M DWT (256B) + SCS/NVIC/SCB/MPU/FPU/Cache/TCM (4KB)
        # instead of blindly scanning 1 MB of unmapped 0xE0000000..0xE0100000 PPB holes!
        mems = [
            (0xE000_1000, 0x100),   # DWT
            (0xE000_E000, 0x1000),  # SCS / SysTick / NVIC / SCB / MPU / FPU / Cache / TCM / DEMCR
        ]
        if self.devid not in (0x0450, 0x0483):
            mems.append((0xE004_2000, 4))  # DBGMCU_IDCODE on F4/F7/L4/G4
        # GPIO registers (MODER..AFRH) have no FIFO-pop read side effects and enable offline `px4_gpios`
        mems += [(g_addr, 0x28) for g_addr in self._GPIOS]
        mems += {
            **dict.fromkeys([0x0413, 0x0419, 0x0431], [(0x1FFF_7A10, 0x40)]),
            0x0415: [(0x1FFF_7500, 0x100)],
            0x0449: [(0x1FF0_F420, 0x100)],
            0x0451: [(0x1FF0_F420, 0x100), (0x1FFF_7B00, 0x100)],
            **dict.fromkeys([0x0450, 0x0483],
                    [(0x1FF1_E800, 0x100), (0x58000524, 4)])
        }.get(self.devid, [])
        return mems

    @cached_property
    def _PERIPHERALS(self):
        if self._SVD_FILE is None: return []
        from cmsis_svd.parser import SVDParser
        device = SVDParser.for_xml_file(self._SVD_FILE).get_device()
        dev_bits = getattr(device, "size", None) or 32
        registers = []
        for per in (device.peripherals or []):
            if per.base_address is None:
                continue
            per_bits = getattr(per, "size", None) or dev_bits
            for r in (per.registers or []):
                if r.address_offset is None:
                    continue
                reg_bits = getattr(r, "size", None) or per_bits or 32
                addr = per.base_address + r.address_offset
                registers.append((addr, addr + max(1, reg_bits // 8)))
        if not registers:
            return []
        registers.sort()
        ranges = []
        cluster = 512
        current = registers[0]
        for (regl, regh) in registers[1:]:
            if (current[1] + cluster) > regh:
                current = (current[0], regh)
            else:
                ranges.append(current)
                current = (regl, regh)
        ranges.append(current)
        return [(r[0], r[1] - r[0]) for r in ranges]

    @cached_property
    def _MEMORIES(self):
        mems = {
            0x0413: [
                (0x1000_0000, 0x10000), # CCM
                (0x2000_0000, 0x20000), # SRAM1+SRAM2
            ],
            0x0419: [
                (0x1000_0000, 0x10000), # CCM
                (0x2000_0000, 0x30000), # SRAM1+SRAM2+SRAM3
            ],
            0x0431: [
                (0x2000_0000, 0x20000), # SRAM
            ],
            0x0415: [
                (0x1000_0000, 0x20000), # SRAM2
                (0x2000_0000, 0x20000), # SRAM1
            ],
            0x0449: [
                (0x2000_0000, 0x50000), # DTCM, SRAM1, SRAM2
            ],
            0x0451: [
                # (0x0000_0000, 0x04000), # ITCM
                (0x2000_0000, 0x80000), # DTCM, SRAM1, SRAM2
            ],
            **dict.fromkeys([0x0450, 0x0483], [
                # (0x0000_0000, 0x10000), # ITCM
                (0x2000_0000, 0x20000), # DTCM
                (0x2400_0000, 0x80000), # AXI_SRAM
                (0x3000_0000, 0x48000), # SRAM1, SRAM2, SRAM3
                (0x3800_0000, 0x10000), # SRAM4
                (0x3880_0000, 0x01000), # Backup SRAM
                (0x5C00_1000, 4),       # IDCODE
            ]),
        }.get(self.devid, [])
        # Note: Exclude `self._PERIPHERALS` by default because reading live `USART->RDR`,
        # `SPI->RXDR`, `SDMMC->FIFO`, and `ADC->DR` drains hardware RX FIFOs and clears status bits!
        mems += self._SYSTEM_MEMORIES
        return sorted(mems)

    @cached_property
    def _SVD_FILE(self):
        return {
            # 0x0415: Path(__file__).parents[1] / "data/STM32L4x6.svd",
            0x0449: Path(__file__).parents[1] / "data/STM32F765.svd",
            0x0451: Path(__file__).parents[1] / "data/STM32F765.svd",
            0x0450: Path(__file__).parents[1] / "data/STM32H753.svd",
            0x0483: Path(__file__).parents[1] / "data/STM32H753.svd",
        }.get(self.devid)

    @dataclass
    class Gpio:
        port: str
        index: int
        moder: int
        otyper: int
        speedr: int
        pupdr: int
        idr: int
        odr: int
        lockr: int
        afr: int

    @dataclass
    class Irq:
        index: int
        """Index of the IRQ starting at zero"""
        handler: "gdb.Block"
        """Function handler of the IRQ"""
        priority: int
        """Priority of the IRQ"""
        is_enabled: bool
        """Is interrupt enabled"""
        is_pending: bool
        """Is interrupt pending"""
        is_active: bool
        """Is interrupt active"""

    @dataclass
    class IrqNuttX(Irq):
        arg: "gdb.Value"
        """Optional argument passed to the IRQ handler"""
        handler_addr: int = 0
        """Exact linked handler entry address (Thumb bit cleared)"""

    def __init__(self, gdb):
        super().__init__(gdb)
        self.architecture = self._arch.name()

    @cached_property
    def _hrt_cnt_addr(self) -> int:
        """Auto-detects the active STM32 HRT `TIMx_CNT` register from `hrt_tim_isr` in `g_irqvector`."""
        try:
            g_irqvector = utils.lookup_global_symbol(self._gdb, "g_irqvector")
            if g_irqvector is not None:
                for ii, vector in enumerate(utils.gdb_iter(g_irqvector)):
                    handler = vector["handler"]
                    if not handler:
                        continue
                    h_pc = int(handler) & ~1
                    try:
                        blk = self.block(h_pc)
                    except Exception:
                        blk = None
                    if self.function_name_at(h_pc, blk) == "hrt_tim_isr":
                        ext_irq = ii - 16
                        if cnt_addr := self._HRT_IRQ_TO_CNT.get(ext_irq):
                            return cnt_addr
        except Exception:
            pass
        return self._HRT_CNT

    @cached_property
    def _hrt_counter(self):
        return self.addr_ptr(self._hrt_cnt_addr, "unsigned short")

    @cached_property
    def _hrt_base(self):
        return self.lookup_static_symbol_in_function_ptr("base_time", "hrt_absolute_time")

    @cached_property
    def _hrt_last_count(self):
        return self.lookup_static_symbol_in_function_ptr("last_count", "hrt_absolute_time")

    def _read_bits(self, base: int, index: int, size: int) -> int:
        """Reads a `size`-bit field (`size` in {1, 8}) using 32-bit word-aligned Cortex-M PPB accesses."""
        bit_pos = index * size
        word_offset = (bit_pos // 32) * 4
        shift = bit_pos % 32
        mask = (1 << size) - 1
        word = self.read_uint(base + word_offset, 4, default=0) or 0
        return (word >> shift) & mask

    def _priority(self, index: int) -> int:
        if index == -15: return -3  # Reset
        if index == -14: return -2  # NMI
        if index == -13: return -1  # HardFault
        if index < -12: return 0
        # ARMv7-M SHPR1 (0xE000ED18) starts at Exception 4 (MemManage, index == -12)
        if index < 0:
            return self._read_bits(self._SCS_SHPR, index + 12, 8)
        return self._read_bits(self._NVIC_IPR, index, 8)

    def _enabled(self, index: int) -> bool:
        if index < 0:
            if index in (-15, -14, -13, -5, -2):
                return True
            shcsr = self.read_uint(self._SCB_SHCSR, 4, default=0) or 0
            if index == -12: return bool((shcsr >> 16) & 1)  # MEMFAULTENA
            if index == -11: return bool((shcsr >> 17) & 1)  # BUSFAULTENA
            if index == -10: return bool((shcsr >> 18) & 1)  # USGFAULTENA
            if index == -4:
                demcr = self.read_uint(self._DCB_DEMCR, 4, default=0) or 0
                return bool((demcr >> 16) & 1)               # MON_EN
            if index == -1:
                syst = self.read_uint(self._SYST_CSR, 4, default=0) or 0
                return (syst & 0x3) == 0x3                   # ENABLE | TICKINT
            return False
        return bool(self._read_bits(self._NVIC_ISER, index, 1))

    def _pending(self, index: int) -> bool:
        if index < 0:
            shcsr = self.read_uint(self._SCB_SHCSR, 4, default=0) or 0
            icsr = self.read_uint(self._SCB_ICSR, 4, default=0) or 0
            if index == -14: return bool((icsr >> 31) & 1)   # NMIPENDSET
            if index == -12: return bool((shcsr >> 13) & 1)  # MEMFAULTPENDED
            if index == -11: return bool((shcsr >> 14) & 1)  # BUSFAULTPENDED
            if index == -10: return bool((shcsr >> 12) & 1)  # USGFAULTPENDED
            if index == -5:  return bool((shcsr >> 15) & 1)  # SVCALLPENDED
            if index == -4:
                demcr = self.read_uint(self._DCB_DEMCR, 4, default=0) or 0
                return bool((demcr >> 17) & 1)               # MON_PEND
            if index == -2:  return bool((icsr >> 28) & 1)   # PENDSVSET
            if index == -1:  return bool((icsr >> 26) & 1)   # PENDSTSET
            return False
        return bool(self._read_bits(self._NVIC_ISPR, index, 1))

    def _active(self, index: int) -> bool:
        if index < 0:
            shcsr = self.read_uint(self._SCB_SHCSR, 4, default=0) or 0
            icsr = self.read_uint(self._SCB_ICSR, 4, default=0) or 0
            if index in (-14, -13):
                return (icsr & 0x1FF) == (index + 16)        # VECTACTIVE == 2 (NMI) / 3 (HardFault)
            if index == -12: return bool((shcsr >> 0) & 1)   # MEMFAULTACT
            if index == -11: return bool((shcsr >> 1) & 1)   # BUSFAULTACT
            if index == -10: return bool((shcsr >> 3) & 1)   # USGFAULTACT
            if index == -5:  return bool((shcsr >> 7) & 1)   # SVCALLACT
            if index == -4:  return bool((shcsr >> 8) & 1)   # MONITORACT
            if index == -2:  return bool((shcsr >> 10) & 1)  # PENDSVACT
            if index == -1:  return bool((shcsr >> 11) & 1)  # SYSTICKACT
            return False
        return bool(self._read_bits(self._NVIC_IABR, index, 1))

    @cached_property
    def uptime(self) -> int:
        """The uptime in microseconds as read from the NuttX high-resolution timer (HRT)"""
        if self._hrt_base is None:
            return 0
        try:
            base = int(self._hrt_base.dereference())
        except Exception:
            return 0
        if base == 0xFEEDC0DE or (base & 0xFFFF_FFFF) == 0xFEEDC0DE:
            return 0
        last_cnt = 0
        if self._hrt_last_count is not None:
            try:
                last_cnt = int(self._hrt_last_count.dereference()) & 0xFFFF
            except Exception:
                last_cnt = 0
        try:
            cnt = int(self._hrt_counter.dereference()) & 0xFFFF
            # Match `hrt_absolute_time()` counter wrap handling (`count < last_count`)
            if cnt < last_cnt:
                base += 0x10000
            return base + cnt
        except Exception:
            return base + last_cnt

    @cached_property
    def max_interrupts(self) -> int:
        """Total ARMv7-M vector table entries (16 system exceptions + NVIC external IRQs)."""
        ictr = (self.read_uint(self._SCS_ICTR, 4, default=0) or 0) & 0xF
        return 16 + 32 * min(ictr + 1, 16)

    @cached_property
    def vector_table(self) -> list[Irq]:
        """The vector table as stored inside the SCB->VTOR"""
        # SCS = 0xE000E000, SCB = 0xE000ED00, SCB->VTOR = 0xE000ED08
        # TODO: Cortex-M0 has no VTOR, Cortex-M0+ has one if implemented
        vtor = self._gdb.Value(self._SCB_VTOR).cast(self.uint32.pointer())
        vtor = vtor.dereference().cast(self.uint32.pointer())
        entries = []
        for ii in range(self.max_interrupts):
            ii -= 16
            entries.append(self.Irq(ii, self.block(vtor[ii+16]), self._priority(ii),
                                    self._enabled(ii), self._pending(ii), self._active(ii)))
        return entries

    @cached_property
    def vector_table_nuttx(self) -> dict[int, IrqNuttX]:
        """
        The index, handler and argument of the NuttX interrupt table if the
        handler is not empty and is not `irq_unexpected_isr`.
        """
        g_irqvector = utils.lookup_global_symbol(self._gdb, "g_irqvector")
        vectors = {}
        for ii, vector in enumerate(utils.gdb_iter(g_irqvector)):
            if handler := vector["handler"]:
                h_pc = int(handler) & ~1
                try:
                    block = self.block(h_pc)
                except Exception:
                    block = None
                fn_name = self.function_name_at(h_pc, block)
                if fn_name == "irq_unexpected_isr":
                    continue
                ii -= 16
                vectors[ii] = self.IrqNuttX(ii, block, self._priority(ii),
                                            self._enabled(ii), self._pending(ii),
                                            self._active(ii), vector["arg"],
                                            handler_addr=h_pc)
        return vectors

    @property
    def gpios(self) -> list[Gpio]:
        """List of GPIOs as read from the device."""
        result = []
        for jj, gper_addr in enumerate(self._GPIOS):
            port = chr(ord("A") + jj)
            gper = self.read_memory(gper_addr, 0x28).cast("I")
            if gper[0] == 0xffffffff: continue
            for ii in range(16):
                _1v = lambda index: (gper[index] >> ii) & 0x1
                _2v = lambda index: (gper[index] >> ii*2) & 0x3
                moder, speedr, pupdr = _2v(0), _2v(2), _2v(3)
                otyper, idr, odr, lockr = _1v(1), _1v(4), _1v(5), _1v(7)
                afr = ((gper[9] << 32 | gper[8]) >> ii*4) & 0xf
                g = self.Gpio(port, ii, moder, otyper, speedr, pupdr, idr, odr, lockr, afr)
                result.append(g)
        return result

    def coredump(self, memories: list[tuple[int, int]] = None, with_flash: bool = False,
                 with_peripherals: bool = False) -> tuple[str, int]:
        """
        Reads the memories and registers and returns them as a formatted string
        that is compatible with CrashDebug (see `emdbg.debug.crashdebug`).

        :param memories: list of memory ranges (start, size) to dump
        :param with_flash: also dump the entire non-volatile storage
        :param with_peripherals: also dump all SVD peripheral registers (WARNING: drains live UART/SPI/SDMMC FIFOs!)
        :return: coredump formatted as string and coredump size
        """
        if memories is None:
            memories = list(self._MEMORIES)
            if with_peripherals:
                memories = sorted(memories + self._PERIPHERALS)
        else:
            memories = list(memories)
        if with_flash and self.flash_size:
            memories += [(0x0800_0000, self.flash_size)]
        lines = []
        total_size = 0
        for addr, size in memories:
            try:
                data = self.read_memory(addr, size).cast("I")
                total_size += size
            except Exception as e:
                print(f"Failed to read whole range [{addr:#x}, {addr+size:#x}]! {e}")
                data = []
                for offset in range(0, size, 4):
                    try:
                        data.append(self.read_memory(addr + offset, 4).cast("I")[0])
                        total_size += 4
                    except Exception as e:
                        print(f"Failed to read uint32_t {addr+offset:#x}! {e}")
                        data.append(0)
                        continue
            for ii, values in enumerate(utils.chunks(data, 4, 0)):
                values = (hex(v & 0xffffffff) for v in values)
                lines.append(f"{hex(addr + ii * 16)}: {' '.join(values)}")

        try:
            reg_items = self.registers.items()
        except Exception:
            reg_items = ()
        import struct as _struct
        for name, value in reg_items:
            if re.match(r"d\d+", name):
                raw64 = value & 0xffffffffffffffff
                f64 = _struct.unpack("<d", _struct.pack("<Q", raw64))[0]
                lines.append(f"{name:<28} {f64:<28} (raw {raw64:#x})")
            elif re.match(r"s\d+", name):
                raw32 = value & 0xffffffff
                f32 = _struct.unpack("<f", _struct.pack("<I", raw32))[0]
                lines.append(f"{name:<28} {f32:<28} (raw {raw32:#x})")
            else:
                lines.append(f"{name:<28} {hex(value & 0xffffffff):<28} {int(value)}")

        return "\n".join(lines), total_size

    @cached_property
    def cpuid(self) -> int:
        """The SCB->CPUID value"""
        return self.read_uint(self._SCB_CPUID, 4, default=0) or 0

    @cached_property
    def idcode(self) -> int:
        """The STM32-specific DBG->IDCODE value"""
        for addr in self._DBG_IDCODE:
            raw = self.read_uint(addr, 4, default=0) or 0
            if raw not in (0, 0xFEEDC0DE, 0xFFFF_FFFF) and (idcode := (raw & 0xffff0fff)):
                return idcode
        return 0

    @cached_property
    def flash_size(self) -> int:
        """The FLASH size in bytes"""
        addr = {
            **dict.fromkeys([0x0413, 0x0419, 0x0431], 0x1FFF_7A22),
            0x0415: 0x1FFF_75E0,
            0x0449: 0x1FF0_F442,
            0x0451: 0x1FF0_F442,
            0x0450: 0x1FF1_E880,
            0x0483: 0x1FF1_E880,
            **dict.fromkeys([0x0468, 0x0469], 0x1FFF_75E0),
        }.get(self.devid)
        if addr is None: return 0
        try:
            return self.read_uint(addr, 2) * 1024
        except Exception:
            return 0

    @cached_property
    def line(self) -> str:
        """The device family and name"""
        if self.devid == 0x0483:
            return self.read_string(0x1FF1_E8C0, length=4)[::-1]
        return self._IDCODE_DEVICE

    @cached_property
    def uid(self) -> int:
        """The device's unique identifier as a big integer"""
        addr = {
            **dict.fromkeys([0x0413, 0x0419, 0x0431], 0x1FFF_7A10),
            0x0415: 0x1FFF_7590,
            0x0449: 0x1FF0_F420,
            0x0451: 0x1FF0_F420,
            0x0450: 0x1FF1_E800,
            0x0483: 0x1FF1_E800,
            **dict.fromkeys([0x0468, 0x0469], 0x1FFF_7590),
        }.get(self.devid)
        if addr is None: return 0
        try:
            return int.from_bytes(self.read_memory(addr, 3*4).tobytes(), "little")
        except Exception:
            return 0

    @cached_property
    def package(self) -> str:
        """The device package"""

        if self.devid == 0x0415:
            val = self.read_uint(0x1FFF_7500, 1, default=None)
            if val is None: return "?"
            return {
                0b00000: "LQFP64",
                0b00010: "LQFP100",
                0b00011: "UFBGA132",
                0b00100: "LQFP144, UFBGA144, WLCSP72, WLCSP81 or WLCSP86",
                0b10000: "UFBGA169, WLCSP115",
                0b10001: "WLCSP100",
            }.get(val & 0x1f, "Reserved")
        if self.devid == 0x0451:
            val = self.read_uint(0x1FFF_7BF1, 1, default=None)
            if val is None: return "?"
            return {
                0b111: "LQFP208 or TFBGA216",
                0b110: "LQFP208 or TFBGA216",
                0b101: "LQFP176",
                0b100: "LQFP176",
                0b011: "WLCSP180",
                0b010: "LQFP144 ",
                0b001: "LQFP100",
            }.get(val & 0x7, "Reserved")
        if self.devid == 0x0450:
            val = self.read_uint(0x58000524, 1, default=None)
            if val is None: return "?"
            return {
                0b0000: "LQFP100",
                0b0010: "TQFP144",
                0b0101: "TQFP176/UFBGA176",
                0b1000: "LQFP208/TFBGA240",
            }.get(val & 0xf, "All pads enabled")
        if self.devid == 0x0483:
            val = self.read_uint(0x58000524, 1, default=None)
            if val is None: return "?"
            return {
                0b0000: "VFQFPN68 Industrial",
                0b0001: "LQFP100 Legacy / TFBGA100 Legacy",
                0b0010: "LQFP100 Industrial",
                0b0011: "TFBGA100 Industrial",
                0b0100: "WLCSP115 Industrial",
                0b0101: "LQFP144 Legacy",
                0b0110: "UFBGA144 Legacy",
                0b0111: "LQFP144 Industrial",
                0b1000: "UFBGA169 Industrial",
                0b1001: "UFBGA176+25 Industrial",
                0b1010: "LQFP176 Industrial",
            }.get(val & 0xf, "All pads enabled")
        return "?"

    @cached_property
    def devid(self) -> int:
        """The STM32-specific device id part of DBG->IDCODE"""
        return self.idcode & 0xfff

    @cached_property
    def rev(self) -> int:
        """The STM32-specific revision part of DBG->IDCODE"""
        return self.idcode >> 16


def discover(gdb, hint=None) -> Table:
    """
    Reads the device identifier registers and outputs a human readable string if possible.
    :return: description string
    """
    dev = Device(gdb)
    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("Device")
    table.add_column("Revision")
    table.add_column("Flash")
    table.add_column("Package")
    table.add_column("UID")
    table.add_column("Hint")
    table.add_row(f"{dev.devid:#4x}: {dev.line}",
                  f"{dev.rev:#4x}: rev {dev._IDCODE_REVISION}",
                  f"{dev.flash_size//1024}kB", dev.package,
                  f"{dev.uid:x}",
                  hint or "")
    return table


def all_registers(gdb) -> dict[str, int]:
    """Return a dictionary of register name and values"""
    return Device(gdb).registers


def all_registers_as_table(gdb, columns: int = 3) -> Table:
    """
    Format the Cortex-M CPU+FPU registers and their values into a simple table.

    :param columns: The number of columns to spread the registers across.
    """
    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("Name")
    table.add_column("Hexadecimal", justify="right")
    table.add_column("Decimal", justify="right")
    table.add_column("Binary", justify="right")
    for reg, value in all_registers(gdb).items():
        table.add_row(reg, f"{value:x}", str(value), f"{value:b}")
    return table


def vector_table(gdb) -> dict[int, Device.IrqNuttX]:
    """Return a dictionary of NuttX interrupt numbers and their handlers with arguments"""
    return Device(gdb).vector_table_nuttx


def vector_table_as_table(gdb, columns: int = 1) -> Table:
    """
    Format the NuttX interrupts AND any direct `SCB->VTOR` zero-latency ISRs
    (e.g. `up_ramvec_attach`) or stray enabled NVIC IRQs into a unified table.
    """
    dev = Device(gdb)
    nuttx_vecs = dev.vector_table_nuttx

    def _fname(block, fallback_addr: int = 0) -> str:
        # Prefer ELF `.symtab` (`info symbol`) at exact entry address so `--gc-sections`
        # discarded DWARF ranges never mislabel static ISRs (e.g. `stm32_bdma_interrupt`)!
        if fallback_addr:
            if sym_name := dev.function_name_at(fallback_addr, block):
                return sym_name
        count = 0
        while block and block.function is None:
            block = block.superblock
            count += 1
        if block and block.function:
            suffix = f" {'^' * count}" if count else ""
            return f"{block.function.name}{suffix}"
        return f"{fallback_addr:#x} ?" if fallback_addr else "?"

    def _safe_block(pc: int):
        if not pc:
            return None
        try:
            return dev.block(pc)
        except Exception:
            return None

    # Read hardware `SCB->VTOR` table in a single burst to spot zero-latency direct ISRs
    hw_entries: dict[int, int] = {}
    trampoline_addrs: set[int] = set()
    try:
        vtor_base = dev.read_uint(dev._SCB_VTOR, 4, default=0) or 0
        max_slots = min(512, max(16, int(dev.max_interrupts)))
        if vtor_base:
            words = dev.read_memory(vtor_base, max_slots * 4).cast("I")
            # Determine common NuttX `exception_common` trampoline address (most frequent slot >= 16)
            freq: dict[int, int] = {}
            for slot in range(1, len(words)):
                fn_pc = int(words[slot]) & ~1
                if fn_pc:
                    hw_entries[slot - 16] = fn_pc
                    if slot >= 16:
                        freq[fn_pc] = freq.get(fn_pc, 0) + 1
            for addr_cand, cnt in freq.items():
                blk = _safe_block(addr_cand)
                nm = _fname(blk, addr_cand)
                if cnt >= 4 or "exception_common" in nm:
                    trampoline_addrs.add(addr_cand)
    except Exception:
        hw_entries = {}

    all_indices = set(nuttx_vecs.keys())
    for idx, hw_pc in hw_entries.items():
        if idx >= 0:
            is_direct = hw_pc not in trampoline_addrs
            is_enabled_or_active = dev._enabled(idx) or dev._active(idx)
            if is_direct or is_enabled_or_active:
                all_indices.add(idx)

    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("IRQ", justify="right")
    table.add_column("EPA")
    table.add_column("Prio")
    table.add_column("Address")
    table.add_column("Function")
    table.add_column("Argument")

    for idx in sorted(all_indices):
        hw_pc = hw_entries.get(idx, 0)
        is_direct_vtor = idx >= 0 and hw_pc != 0 and bool(trampoline_addrs) and (hw_pc not in trampoline_addrs)
        irq = nuttx_vecs.get(idx)

        if is_direct_vtor:
            blk = _safe_block(hw_pc)
            en, pend, act = dev._enabled(idx), dev._pending(idx), dev._active(idx)
            prio = dev._priority(idx)
            addr_str = hex(blk.start) if (blk and blk.function) else hex(hw_pc)
            note = "[VTOR direct override]" if irq is not None else "[VTOR direct]"
            table.add_row(
                str(idx),
                ("e" if en else " ") + ("p" if pend else " ") + ("a" if act else " "),
                f"{prio:x}",
                addr_str,
                _fname(blk, hw_pc),
                note,
                style="bold blue" if act else None,
            )
        elif irq is not None:
            addr_val = irq.handler_addr or (irq.handler.start if irq.handler else 0)
            table.add_row(
                str(idx),
                ("e" if irq.is_enabled else " ") + ("p" if irq.is_pending else " ") + ("a" if irq.is_active else " "),
                f"{irq.priority:x}",
                hex(addr_val),
                _fname(irq.handler, addr_val),
                str(irq.arg) or "",
                style="bold blue" if irq.is_active else None,
            )
        else:
            # Enabled or active external IRQ in NVIC with no NuttX `irq_attach` handler!
            en, pend, act = dev._enabled(idx), dev._pending(idx), dev._active(idx)
            prio = dev._priority(idx)
            blk = _safe_block(hw_pc)
            table.add_row(
                str(idx),
                ("e" if en else " ") + ("p" if pend else " ") + ("a" if act else " "),
                f"{prio:x}",
                hex(hw_pc),
                _fname(blk, hw_pc),
                "[ENABLED in NVIC, unattached in g_irqvector!]",
                style="bold red",
            )
    return table


def coredump(gdb, memories: list[tuple[int, int]] = None,
             with_flash: bool = False, filename: Path = None,
             with_peripherals: bool = False):
    """
    Dumps the memories and register state into a file.

    :param memories: List of (addr, size) tuples that describe which memories to dump.
    :param with_flash: Also dump the entire non-volatile storage.
    :param filename: Target filename, or `coredump_{datetime}.txt` by default.
    :param with_peripherals: Also dump all SVD peripheral registers (has hardware FIFO read side-effects!).
    """
    if filename is None:
        filename = utils.add_datetime("coredump.txt")
    out_path = Path(filename).expanduser()
    out_path.parent.mkdir(parents=True, exist_ok=True)
    print("Starting coredump...", flush=True)
    start = time.perf_counter()
    output, size = Device(gdb).coredump(memories, with_flash, with_peripherals=with_peripherals)
    out_path.write_text(output, encoding="utf-8")
    end = time.perf_counter()
    dt = max(1e-3, end - start)
    print(f"Dumped {size//1000}kB in {dt:.1f}s ({int(size/(dt*1000))}kB/s) -> {out_path}")


def all_gpios_as_table(gdb, pinout: dict[str, tuple[str, str]] = None,
                       fn_filter = None, sort_by = None, columns: int = 2) -> Table:
    """
    Reads the GPIO peripheral space and prints a table of the individual pin
    configuration, input/output state and alternate function. If a pinout is
    provided, the pins will be matched with their names and functions.

    Config: Condensed view with omitted defaults.
        MODER:  IN=Input, OUT=Output, ALT=Alternate Function, AN=Analog,
        OTYPER: +OD=OpenDrain, (+PP=PushPull omitted),
        PUPDR:  +PU=PullUp, +PD=PullDown, (+FL=Floating omitted),
        SPEEDR: +M=Medium, +H=High, +VH=Very High, (+L=Low omitted).

    Input (IDR), Output (ODR): _=Low, ^=High
        Input only shown for IN, OUT, and ALT.
        Output only shown for OUT.

    Alternate Function (AFR): only shown when config is ALT.
        Consult the datasheet for device-specific mapping.

    :param pinout: A map of port+index -> (name, function).
    :param pin_filter: A filter function that gets passed the entire row as a
                       list and returns `True` if row is accepted.
    :param sort_by: The name of the column to sort by: default is `PIN`.
    :param columns: The number of columns to spread the GPIO table across.
    """
    rows = []
    for gpio in Device(gdb).gpios:
        name = f"{gpio.port}{gpio.index}"
        if pinout is not None:
             list(pinout.get(name, [""]*2))
        config = "".join([["IN", "OUT", "ALT", "AN"][gpio.moder],
                          ["", "+OD"][gpio.otyper],
                          ["", "+PU", "+PD", "+!!"][gpio.pupdr],
                          ["", "+M", "+H", "+VH"][gpio.speedr],
                          ["", "+L"][gpio.lockr]])
        idr = "" if gpio.moder == 3 else ["_", "^"][gpio.idr]
        odr = ["_", "^"][gpio.odr] if gpio.moder == 1 else ""
        afr = str(gpio.afr) if gpio.moder == 2 else ""
        row = [name, config, idr, odr, afr]
        if pinout is not None:
            row += list(pinout.get(name, [""]*2))
        if fn_filter is None or fn_filter(row):
            rows.append(row)
    if sort_by is not None:
        def _sort(row):
            pinf = ord(row[0][0]) * 100 + int(row[0][1:])
            if sort_by == 0: return pinf
            if sort_by == 4: return -1 if row[4] == "" else int(row[4])
            if sort_by == 5: return (row[5], row[6], pinf) if len(row) > 6 else ("", "", pinf)
            if sort_by == 6: return (row[6], row[5], pinf) if len(row) > 6 else ("", "", pinf)
            return row[sort_by] if sort_by < len(row) else pinf
        rows.sort(key=_sort)

    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("Pin")
    table.add_column("Config")
    table.add_column("I")
    table.add_column("O")
    table.add_column("AF", justify="right")
    if pinout is not None:
        table.add_column("Name")
        table.add_column("Function")
    for row in rows:
        table.add_row(*row)
    return table

