# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
SWD / offline Coredump PX4 parameter store inspector (`px4_params` / `px4_system_io(view="params")`).

Supports both:
- Modern PX4 layered parameter store (`DynamicSparseLayer` `user_config` & `runtime_defaults`
  over `px4::parameters` / `px4::parameters_type` + `params_active` / `params_unsaved` bitsets).
- Legacy PX4 `UT_array *param_values` (`struct param_wbuf_s`) runtime override array.
"""

from __future__ import annotations

import math
import re
import rich.box
from rich.table import Table
from rich.text import Text

from . import utils
from .base import Base
from .uorb import _is_usable_gdb_value, _lookup_cpp_symbol_value, _member, _read_atomic_int, _safe_cstr

_PARAM_TYPE_INT32 = 1
_PARAM_TYPE_FLOAT = 2


def _lookup_msymbol_address(gdb, mangled_or_demangled: tuple[str, ...]) -> int | None:
    """Fallback `.symtab` minimal-symbol address lookup when all DWARF TUs are `<optimized out>`."""
    try:
        out = gdb.execute("maint print msymbols", to_string=True) or ""
    except Exception:
        return None
    for ln in out.splitlines():
        if not any(tok in ln for tok in mangled_or_demangled):
            continue
        if m := re.search(r"\b(0x[0-9a-fA-F]+)\s+(\S+)", ln):
            sym_tok = m.group(2)
            if sym_tok in mangled_or_demangled:
                return int(m.group(1), 16)
    return None


def _format_param_union(val_union, ptype: int) -> str:
    if ptype == _PARAM_TYPE_INT32:
        return str(int(val_union["i"]))
    if ptype == _PARAM_TYPE_FLOAT:
        fv = float(val_union["f"])
        if math.isnan(fv):
            return "nan"
        if math.isinf(fv):
            return "inf" if fv > 0 else "-inf"
        return f"{fv:.7g}"
    return f"{int(val_union['i']) & 0xFFFF_FFFF:#010x}"


def _read_atomic_bitset(bitset_val, max_bits: int) -> set[int]:
    """Return set of 1-bit indices from a `px4::AtomicBitset<N>` value."""
    active: set[int] = set()
    if bitset_val is None:
        return active
    try:
        data_arr = _member(bitset_val, "_data", None)
        if data_arr is None:
            return active
        n_words = min((max_bits + 31) // 32, utils.gdb_len(data_arr))
        for w_idx in range(n_words):
            word = _read_atomic_int(data_arr[w_idx], 0) & 0xFFFF_FFFF
            if word == 0:
                continue
            base_bit = w_idx * 32
            bit_off = 0
            while word:
                if word & 1:
                    pos = base_bit + bit_off
                    if pos < max_bits:
                        active.add(pos)
                word >>= 1
                bit_off += 1
    except Exception:
        pass
    return active


def _read_sparse_layer(layer_val, max_param_id: int) -> dict[int, "gdb.Value"]:
    """Read `{param_index: param_value_u}` from a `DynamicSparseLayer` instance."""
    overrides: dict[int, "gdb.Value"] = {}
    if layer_val is None:
        return overrides
    try:
        next_slot = int(_member(layer_val, "_next_slot", 0) or 0)
        n_slots = int(_member(layer_val, "_n_slots", 0) or 0)
        if next_slot <= 0 or next_slot > max(n_slots, 4096):
            return overrides
        slots_field = _member(layer_val, "_slots", None)
        slots_ptr = _member(slots_field, "_value", None)
        if slots_ptr is None:
            slots_ptr = slots_field
        if slots_ptr is None or int(slots_ptr) == 0:
            return overrides
        limit = min(next_slot, n_slots, 4096)
        for i in range(limit):
            slot = slots_ptr[i]
            p_idx = int(slot["param"]) & 0xFFFF
            if p_idx < max_param_id:
                overrides[p_idx] = slot["value"]
    except Exception:
        pass
    return overrides


def _read_legacy_utarray_overrides(gdb, max_param_id: int) -> tuple[dict[int, "gdb.Value"], set[int]]:
    """Fallback for older PX4 (`UT_array *param_values` of `struct param_wbuf_s`)."""
    overrides: dict[int, "gdb.Value"] = {}
    unsaved: set[int] = set()
    pv = _lookup_cpp_symbol_value(gdb, "param_values")
    try:
        pv_addr = int(pv) if pv is not None else 0
    except Exception:
        pv_addr = 0
    if pv_addr == 0 or pv_addr == 0xFEEDC0DE:
        return overrides, unsaved
    try:
        count = int(_member(pv, "i", 0) or 0)
        d_ptr = _member(pv, "d", None)
        if count <= 0 or d_ptr is None or int(d_ptr) == 0:
            return overrides, unsaved
        wbuf_t = gdb.lookup_type("struct param_wbuf_s").pointer()
        arr = d_ptr.cast(wbuf_t)
        for idx in range(min(count, 4096)):
            entry = arr[idx]
            p_idx = int(entry["param"]) & 0xFFFF
            if p_idx < max_param_id:
                overrides[p_idx] = entry["val"]
                if bool(_member(entry, "unsaved", False)):
                    unsaved.add(p_idx)
    except Exception:
        pass
    return overrides, unsaved


def params_report(
    gdb,
    param_filter: str | None = None,
    include_defaults: bool = False,
) -> tuple[Table | None, str]:
    """
    Read active PX4 parameter values directly from target memory (or coredump).

    - Without `param_filter` (and `include_defaults=False`), displays all modified
      non-default parameters (`user_config` & `runtime_defaults` / `param_values`).
    - When `param_filter` regex is provided (e.g. `"SER_.*|EKF2_.*|IMU_.*"`) or
      `include_defaults=True`, displays all matching parameters including firmware
      defaults so effective runtime configuration is immediately visible.
    """
    base = Base(gdb)
    rx = re.compile(param_filter, re.IGNORECASE) if param_filter else None

    # Pass `allow_const_bytes=False` so `params_arr` always points to target memory
    # (`.rodata` `SYMBOL_LOC_STATIC` or `.symtab` minimal symbol) and `params_arr[idx]`
    # never triggers `value_coerce_to_target()` -> target `malloc()`!
    params_arr = _lookup_cpp_symbol_value(gdb, "px4::parameters", allow_const_bytes=False)
    total_params = 0
    if params_arr is not None:
        total_params = utils.gdb_len(params_arr)
    if params_arr is None or not _is_usable_gdb_value(params_arr):
        any_sym = _lookup_cpp_symbol_value(gdb, "px4::parameters", allow_const_bytes=True)
        if any_sym is None:
            return None, "PX4 parameter table (`px4::parameters`) not found in ELF."
        if total_params <= 1:
            total_params = utils.gdb_len(any_sym)
        msym_addr = _lookup_msymbol_address(gdb, ("_ZN3px410parametersE", "px4::parameters"))
        if msym_addr is None:
            return None, "PX4 parameter table (`px4::parameters`) is optimized out in all DWARF units and absent from `.symtab`."
        pinfo_ptr_t = gdb.lookup_type("struct param_info_s").pointer()
        params_arr = gdb.Value(msym_addr).cast(pinfo_ptr_t)

    types_arr = _lookup_cpp_symbol_value(gdb, "px4::parameters_type")
    types_list: list[int] | None = None
    if types_arr is not None and not getattr(types_arr, "is_optimized_out", False):
        # Extract all `param_type_t` integers in a single batch via `format_string`
        # with `array_indexes=False` (immune to user `set print array-indexes on`)!
        try:
            raw_fmt = types_arr.format_string(
                raw=True, max_elements=0, repeat_threshold=0, array_indexes=False, format="u"
            )
            parsed_types = [int(x) for x in re.findall(r"\d+", raw_fmt)]
            if len(parsed_types) == total_params:
                types_list = parsed_types
        except Exception:
            pass
    if types_list is None:
        t_addr = _lookup_msymbol_address(gdb, ("_ZN3px415parameters_typeE", "px4::parameters_type"))
        types_arr = (
            gdb.Value(t_addr).cast(base.integer_type(1, False).pointer())
            if t_addr is not None
            else None
        )

    user_cfg_val = _lookup_cpp_symbol_value(gdb, "user_config")
    rt_def_val = _lookup_cpp_symbol_value(gdb, "runtime_defaults")
    has_layered_store = user_cfg_val is not None or rt_def_val is not None

    if has_layered_store:
        user_overrides = _read_sparse_layer(user_cfg_val, total_params)
        runtime_overrides = _read_sparse_layer(rt_def_val, total_params)
        unsaved_set = _read_atomic_bitset(_lookup_cpp_symbol_value(gdb, "params_unsaved"), total_params)
    else:
        user_overrides, unsaved_set = _read_legacy_utarray_overrides(gdb, total_params)
        runtime_overrides = {}

    active_set = _read_atomic_bitset(_lookup_cpp_symbol_value(gdb, "params_active"), total_params)

    show_unchanged = bool(include_defaults or rx is not None)

    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("ID", justify="right", no_wrap=True)
    table.add_column("Parameter", no_wrap=True)
    table.add_column("Type", no_wrap=True)
    table.add_column("Active Value", justify="right", no_wrap=True)
    table.add_column("Firmware Default", justify="right", no_wrap=True)
    table.add_column("Source", no_wrap=True)
    table.add_column("Used", justify="center", no_wrap=True)

    rows: list[tuple[str, int, str, str, str, Text | str, str]] = []
    for idx in range(total_params):
        in_user = idx in user_overrides
        in_rt = idx in runtime_overrides
        if not show_unchanged and not (in_user or in_rt):
            continue

        try:
            info = params_arr[idx]
            pname = _safe_cstr(base, info["name"]) or f"PARAM_{idx}"
            if rx is not None and not rx.search(pname):
                continue

            if types_list is not None and idx < len(types_list):
                ptype = types_list[idx]
            elif types_arr is not None:
                ptype = int(types_arr[idx])
            else:
                ptype = 0
            type_label = {
                _PARAM_TYPE_INT32: "INT32",
                _PARAM_TYPE_FLOAT: "FLOAT",
            }.get(ptype, f"TYPE({ptype})")

            fw_def_str = _format_param_union(info["val"], ptype)
            if in_user:
                try:
                    act_str = _format_param_union(user_overrides[idx], ptype)
                except Exception:
                    act_str = "<unavailable>"
                if idx in unsaved_set:
                    src_cell: Text | str = Text("USER (unsaved)", style="bold red")
                else:
                    src_cell = Text("USER", style="bold yellow")
            elif in_rt:
                try:
                    act_str = _format_param_union(runtime_overrides[idx], ptype)
                except Exception:
                    act_str = "<unavailable>"
                src_cell = Text("RUNTIME_DEF", style="cyan")
            else:
                act_str = fw_def_str
                src_cell = "DEFAULT"
        except Exception:
            continue

        used_str = "yes" if idx in active_set else "-"
        rows.append((pname, idx, type_label, act_str, fw_def_str, src_cell, used_str))

    rows.sort(key=lambda r: r[0])
    for pname, idx, type_label, act_str, fw_def_str, src_cell, used_str in rows:
        table.add_row(
            str(idx),
            Text(pname),
            type_label,
            act_str,
            fw_def_str,
            src_cell,
            used_str,
        )

    scope_desc = (
        f"matching {param_filter!r}"
        if rx is not None
        else ("all parameters" if include_defaults else "modified non-default parameters")
    )
    summary = (
        f"PX4 Parameters: {len(rows)} shown ({scope_desc}) out of {total_params} total | "
        f"user_config={len(user_overrides)}, runtime_defaults={len(runtime_overrides)}, "
        f"unsaved={len(unsaved_set)}, active_used={len(active_set)}"
    )
    return table, summary
