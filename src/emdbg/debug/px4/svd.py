# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
import difflib
import io
import re
from pathlib import Path
from collections import defaultdict
from contextlib import redirect_stdout

from . import utils
from .device import Device

_PERIPHERAL_ALIASES: dict[str, str] = {
    "eth_dma": "Ethernet_DMA",
    "ethdma": "Ethernet_DMA",
    "eth_mac": "Ethernet_MAC",
    "ethmac": "Ethernet_MAC",
    "eth_mtl": "Ethernet_MTL",
    "ethmtl": "Ethernet_MTL",
    "stk": "SYSTICK",
}


def match_svd_peripheral(svd_device, query: str):
    """Case-insensitive & alias-aware lookup of an SVD peripheral."""
    if svd_device is None or not query:
        return None
    q = query.strip()
    peripherals = svd_device.peripherals or []
    # 1. Exact match
    for p in peripherals:
        if p.name == q:
            return p
    # 2. Alias or case-insensitive exact match
    target_lower = _PERIPHERAL_ALIASES.get(q.lower(), q).lower()
    for p in peripherals:
        if p.name.lower() == target_lower:
            return p
    # 3. Normalized alphanumeric match (e.g. `ETHERNETDMA` -> `Ethernet_DMA`)
    norm_q = re.sub(r"[^a-z0-9]", "", target_lower)
    for p in peripherals:
        if re.sub(r"[^a-z0-9]", "", p.name.lower()) == norm_q:
            return p
    return None


def suggest_svd_peripherals(svd_device, query: str, limit: int = 8) -> list[str]:
    """Returns candidate SVD peripheral names matching `query` substring or fuzzy edit distance."""
    if svd_device is None or not query:
        return []
    names = [p.name for p in (svd_device.peripherals or [])]
    q_low = query.strip().lower()
    substr = [n for n in names if q_low in n.lower()]
    if substr:
        return substr[:limit]
    lower_map = {n.lower(): n for n in names}
    fuzzy = difflib.get_close_matches(q_low, list(lower_map.keys()), n=limit, cutoff=0.5)
    return [lower_map[k] for k in fuzzy]


def match_svd_register(peripheral, reg_query: str):
    """
    Case-insensitive & prefix-normalized lookup of a register within `peripheral`.
    Supports omitting redundant vendor SVD prefixes (e.g. `C0CR` -> `DMAMUX_C0CR` in `DMAMUX1`,
    `CCR0` -> `BDMA_CCR0` in `BDMA`, `C0CR` -> `MDMA_C0CR` in `MDMA`).
    """
    if peripheral is None or not reg_query:
        return None
    rq = reg_query.strip()
    regs = peripheral.registers or []
    # 1. Exact
    for r in regs:
        if r.name == rq:
            return r
    # 2. Case-insensitive exact
    rq_low = rq.lower()
    for r in regs:
        if r.name.lower() == rq_low:
            return r
    # 3. Prefix-stripped / prefix-added match (`DMAMUX1` -> stem `dmamux`, `BDMA` -> `bdma`)
    pname_low = peripheral.name.lower()
    stem_low = pname_low.rstrip("0123456789_")
    candidate_names = {
        f"{pname_low}_{rq_low}",
        f"{stem_low}_{rq_low}",
    }
    for r in regs:
        rl = r.name.lower()
        if rl in candidate_names:
            return r
        for pfx in (f"{pname_low}_", f"{stem_low}_"):
            if rl.startswith(pfx) and rl[len(pfx):] == rq_low:
                return r
    return None


class PeripheralWatcher(Device):
    """Visualize the changes of a peripheral register map."""

    def __init__(self, gdb, filename: Path = None):
        from cmsis_svd.parser import SVDParser
        super().__init__(gdb)
        if filename is None: filename = self._SVD_FILE
        self.device = SVDParser.for_xml_file(filename).get_device()
        self._watched = {}

    def _reg_bytes(self, peripheral, register) -> int:
        dev_bits = getattr(self.device, "size", None) or 32
        per_bits = getattr(peripheral, "size", None) or dev_bits
        reg_bits = getattr(register, "size", None) or per_bits or 32
        return max(1, int(reg_bits) // 8)

    def _find(self, name):
        if isinstance(name, str):
            rname = None
            if "." in name:
                name, rname = name.split(".", 1)
            peripheral = match_svd_peripheral(self.device, name)
            if peripheral is None:
                cands = suggest_svd_peripherals(self.device, name)
                hint = f" Did you mean: {', '.join(cands)}?" if cands else ""
                raise ValueError(
                    f"Unknown peripheral instance '{name}'!{hint} "
                    f"Available peripherals: {','.join(p.name for p in self.device.peripherals)}"
                )
            if rname:
                register = match_svd_register(peripheral, rname)
                if register is None:
                    raise ValueError(
                        f"Unknown register '{peripheral.name}.{rname}'! "
                        f"Available registers: {','.join(r.name for r in peripheral.registers)}"
                    )
                return [(peripheral, register)]
            return [(peripheral, register) for register in peripheral.registers]
        return name if isinstance(name, list) else [name]

    def address(self, name):
        """
        :return: A dictionary of register to address mapping.
        """
        return {(p, r): (p.base_address + r.address_offset,
                         p.base_address + r.address_offset + self._reg_bytes(p, r))
                for p, r in self._find(name)}

    def watch(self, name: str) -> str:
        """
        Add a peripheral to the watch list.

        :param name: name of peripheral instance.
        :raises ValueError: if instance name is unknown.

        :return: difference report compared to reset values as defined in SVD.
        """
        registers = self._find(name)
        self.update(registers)
        report = self.report(registers)
        self.update(registers)
        return report

    def unwatch(self, name: str = None):
        """
        Remove a peripheral from the watch list.

        :param name: name of peripheral instance, or all watched peripheral if `None`.
        :raises ValueError: if instance name is unknown.
        """
        if name is not None:
            for register in self._find(name):
                if register in self._watched:
                    self._watched.pop(register)
        else:
            self._watched = {}

    def update(self, name: str = None):
        """
        Update all cached register values to the current values.
        Note: This performs a read from the device of all watched registers.

        :param name: name of peripheral instance, or all watched peripheral if `None`.
        :raises ValueError: if instance name is unknown.
        """
        if name is not None:
            for peripheral, register in self._find(name):
                new = (peripheral, register) not in self._watched
                addr = peripheral.base_address + register.address_offset
                value = register.reset_value if new else self.read_uint(addr, self._reg_bytes(peripheral, register))
                self._watched[(peripheral, register)] = value
        else:
            for register in self._watched:
                self.update(register)

    def reset(self, name: str = None):
        """
        Update all cached registers to their reset values as defined in the
        CMSIS-SVD file.

        :param name: name of peripheral instance, or all watched peripheral if `None`.
        :raises ValueError: if instance name is unknown.
        """
        if name is not None:
            for register in self._find(name):
                self._watched.pop(register)
                self.update(register)
        else:
            registers = list(self._watched)
            for register in registers:
                self.reset(register)

    def report(self, name: str = None) -> str:
        """
        Compare the cached registers with the on-device registers and compute
        the difference.

        :param name: name of peripheral instance, or all watched peripheral if `None`.
        :raises ValueError: if instance name is unknown.
        :return: The difference report as a string with ANSI formatting.
        """
        if name is None:
            # return sum(map(self.report, self._watched.keys()))
            report = ""
            for register in self._watched:
                report += self.report(register)
            return report

        from arm_gdb.common import RegisterDef, FieldBitfieldEnum, FieldBitfield

        report = []
        addr_map = {}
        for peripheral, register in self._find(name):
            value = self._watched[(peripheral, register)]
            addr = peripheral.base_address + register.address_offset
            reg_bytes = self._reg_bytes(peripheral, register)
            new_value = self.read_uint(addr, reg_bytes, default=None)
            if new_value is None:
                continue
            if value is None:
                self._watched[(peripheral, register)] = new_value
                continue

            if difference := new_value ^ value:
                fields = []
                for field in sorted(register.fields or (), key=lambda f: f.bit_offset):
                    # Check if difference is within mask of this bit field
                    if (difference & (((1 << field.bit_width) - 1) << field.bit_offset)):
                        fields.append(FieldBitfield(
                            field.name,
                            field.bit_offset,
                            field.bit_width,
                            field.description
                        ))
                reg = RegisterDef(
                    peripheral.name + "." + register.name,
                    register.description,
                    addr,
                    reg_bytes,
                    fields
                )

                # dump previous register values
                class CachedInferior:
                    def read_memory(self, addr, size):
                        class MemoryView:
                            def tobytes(self):
                                return value.to_bytes(size, "little")
                        return MemoryView()
                with redirect_stdout(io.StringIO()) as buffer:
                    reg.dump(CachedInferior(), include_descr=True, base=1, all=True)
                for line in buffer.getvalue().splitlines():
                    report.append(f"\033[2m- {line}\033[0m")

                # dump current register values
                inf = self._gdb.selected_inferior()
                with redirect_stdout(io.StringIO()) as buffer:
                    reg.dump(inf, include_descr=True, base=1, all=True)
                for line in buffer.getvalue().splitlines():
                    report.append(f"+ {line}")
        return "\n".join(report)
