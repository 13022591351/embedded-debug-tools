# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Non-intrusive GDB Python inspectors for modern PX4 C++ `uORB::DeviceMaster` topics
(including DWARF struct ring-buffer payload decoding — an SWD/offline `listener <topic>`)
and `px4::WorkQueue` threads / `WorkItem` schedules.
"""

from __future__ import annotations

import math
import re
import struct
import sys
import rich.box
from rich.table import Table
from rich.text import Text

from . import utils
from .base import Base
from .device import Device


def _is_offline_mode() -> bool:
    pkg = sys.modules.get(__package__) if __package__ else None
    return bool(getattr(pkg, "_IS_OFFLINE", False))


def _symbol_is_const_bytes(gdb, sym) -> bool:
    """
    Return True if `sym` is a compile-time DWARF constant (`DW_AT_const_value`,
    `SYMBOL_LOC_CONST` / `SYMBOL_LOC_CONST_BYTES`) with no target memory address.
    IMPORTANT: Never access `val.address` or `val[i]` on an array value produced
    by such a symbol — GDB's `valpy_get_address` / `value_subscript` calls
    `value_coerce_to_target()`, which invokes `malloc()` on the target MCU!
    """
    if getattr(sym, "is_constant", False):
        return True
    ac = getattr(sym, "addr_class", None)
    const_classes = {
        getattr(gdb, "SYMBOL_LOC_CONST", -1),
        getattr(gdb, "SYMBOL_LOC_CONST_BYTES", -1),
    } - {-1}
    return ac in const_classes


def _symbol_is_optimized_out(gdb, sym) -> bool:
    ac = getattr(sym, "addr_class", None)
    opt_cls = getattr(gdb, "SYMBOL_LOC_OPTIMIZED_OUT", None)
    return opt_cls is not None and ac == opt_cls


def _is_usable_gdb_value(val, *, is_const_bytes: bool = False) -> bool:
    """Return True if `val` is non-None and not DWARF `<optimized out>`."""
    if val is None:
        return False
    if getattr(val, "is_optimized_out", False):
        return False
    if not is_const_bytes:
        try:
            t = val.type.strip_typedefs()
            # Note: `hasattr(t, "range")` is True on ALL `gdb.Type` instances in GDB Python!
            # Only check `.range()` when `t.code == TYPE_CODE_ARRAY` (code == 2).
            if t.code == 2:
                lo, _ = t.range()
                if getattr(val[lo], "is_optimized_out", False):
                    return False
        except Exception:
            return False
    return True


def _lookup_cpp_symbol_value(gdb, symbol_name: str, *, allow_const_bytes: bool = True):
    """
    Resolve a C++ global or file-static symbol (e.g. `uORB::Manager::_Instance`,
    `px4::_wq_manager_wqs_list`, or multi-TU `static constexpr px4::parameters`)
    regardless of whether GDB's active frame language is C (`nx_start.c`) or C++,
    skipping `<optimized out>` DWARF entries from translation units that eliminated
    unused `static constexpr` header definitions.

    Set `allow_const_bytes=False` when the caller intends to subscript struct arrays
    (`params_arr[idx]`) so `DW_AT_const_value` (`SYMBOL_LOC_CONST_BYTES`) symbols are
    not returned (preventing GDB from coercing `not_lval` arrays via target `malloc()`).
    """
    fallback_val = None
    saw_const_bytes = False
    try:
        sym = utils.lookup_global_symbol(gdb, symbol_name)
        if sym is not None and not _symbol_is_optimized_out(gdb, sym):
            is_cb = _symbol_is_const_bytes(gdb, sym)
            if is_cb and not allow_const_bytes:
                saw_const_bytes = True
            else:
                v = sym.value()
                if _is_usable_gdb_value(v, is_const_bytes=is_cb):
                    return v
                fallback_val = fallback_val or v
    except Exception:
        pass

    # Plural `lookup_static_symbols` inspects ALL translation units — essential for
    # `static constexpr` arrays defined in headers (e.g. `px4_parameters.hpp`), where
    # the first TU symbol is often `<optimized out>` (`SYMBOL_LOC_OPTIMIZED_OUT`)
    # while `parameters.cpp`'s TU has the live `.rodata` (`SYMBOL_LOC_STATIC`) array!
    fn_statics = getattr(gdb, "lookup_static_symbols", None)
    if fn_statics is not None:
        try:
            best_const = None
            loc_static = getattr(gdb, "SYMBOL_LOC_STATIC", None)
            for sym in fn_statics(symbol_name):
                if _symbol_is_optimized_out(gdb, sym):
                    if fallback_val is None and allow_const_bytes:
                        try:
                            fallback_val = sym.value()
                        except Exception:
                            pass
                    continue
                is_cb = _symbol_is_const_bytes(gdb, sym)
                if is_cb and not allow_const_bytes:
                    saw_const_bytes = True
                    continue
                v = sym.value()
                if _is_usable_gdb_value(v, is_const_bytes=is_cb):
                    if not is_cb and (loc_static is None or getattr(sym, "addr_class", None) == loc_static):
                        return v
                    if best_const is None:
                        best_const = v
                elif fallback_val is None and allow_const_bytes:
                    fallback_val = v
            if best_const is not None:
                return best_const
        except Exception:
            pass

    fn_static = getattr(gdb, "lookup_static_symbol", None)
    if fn_static is not None:
        try:
            sym = fn_static(symbol_name)
            if sym is not None and not _symbol_is_optimized_out(gdb, sym):
                is_cb = _symbol_is_const_bytes(gdb, sym)
                if is_cb and not allow_const_bytes:
                    saw_const_bytes = True
                else:
                    v = sym.value()
                    if _is_usable_gdb_value(v, is_const_bytes=is_cb):
                        return v
                    fallback_val = fallback_val or v
        except Exception:
            pass

    if saw_const_bytes and not allow_const_bytes:
        return None

    for expr in (f"'{symbol_name}'", symbol_name):
        try:
            v = gdb.parse_and_eval(expr)
            if _is_usable_gdb_value(v, is_const_bytes=allow_const_bytes):
                return v
            if allow_const_bytes:
                fallback_val = fallback_val or v
        except Exception:
            continue
    return fallback_val


def _deref_obj(val):
    """Dereference pointer or C++ reference values once if non-null."""
    if val is None:
        return None
    t = val.type.strip_typedefs()
    ptr_code = t.pointer().code
    if t.code == ptr_code:
        if int(val) == 0:
            return None
        return val.dereference()
    try:
        return val.referenced_value()
    except Exception:
        return val


def _member(val, name: str, default=None):
    """Read a struct/class member (including inherited base-class fields) safely."""
    obj = _deref_obj(val)
    if obj is None:
        return default
    try:
        return obj[name]
    except Exception:
        return default


def _read_atomic_int(val, default: int = 0) -> int:
    """Unwrap `px4::atomic<T>`, `NonAtomic<T>`, or plain integer/pointer GDB values."""
    if val is None:
        return default
    cur = val
    for _ in range(3):
        try:
            return int(cur)
        except Exception:
            inner = _member(cur, "_value", None)
            if inner is None:
                inner = _member(cur, "_M_i", None)
            if inner is None:
                return default
            cur = inner
    return default


def _safe_cstr(base: Base, ptr_val, max_len: int = 96) -> str:
    """Read a null-terminated C string pointer defensively without throwing on corrupt pointers."""
    if ptr_val is None:
        return ""
    try:
        addr = int(ptr_val)
        if addr == 0:
            return ""
        s = base.read_string(addr)
        return s[:max_len].strip()
    except Exception:
        return ""


def _describe_callback(gdb, base: Base, cb_ptr, cb_wi_ptr_type) -> str:
    """
    Format a `uORB::SubscriptionCallback*` entry, resolving `SubscriptionCallbackWorkItem`
    to its `WorkItem::_item_name` (and owning `WorkQueue` name + pacing interval).
    """
    is_cb_wi = False
    dyn_name = ""
    try:
        dyn_t = cb_ptr.dynamic_type.strip_typedefs()
        if dyn_t.code == dyn_t.pointer().code:
            dyn_t = dyn_t.target().strip_typedefs()
        dyn_name = str(dyn_t.name or dyn_t)
        if "SubscriptionCallbackWorkItem" in dyn_name:
            is_cb_wi = True
    except Exception:
        pass

    if not is_cb_wi:
        try:
            vptr = _member(cb_ptr, "_vptr.SubscriptionCallback", None)
            vdescr = base.description_at(vptr) if vptr is not None else ""
            if not vdescr:
                vdescr = base.description_at(int(cb_ptr.cast(base.uint32.pointer()).dereference())) or ""
            if "SubscriptionCallbackWorkItem" in vdescr:
                is_cb_wi = True
            elif vdescr and not dyn_name:
                dyn_name = vdescr.replace("vtable for ", "").split("+")[0].strip()
        except Exception:
            pass

    if is_cb_wi and cb_wi_ptr_type is not None:
        try:
            cb_wi = cb_ptr.cast(cb_wi_ptr_type)
            wi_ptr = _member(cb_wi, "_work_item", None)
            if wi_ptr is not None and int(wi_ptr) != 0:
                item_name = _safe_cstr(base, _member(wi_ptr, "_item_name", None)) or f"WorkItem@{int(wi_ptr):#x}"
                wq_ptr = _member(wi_ptr, "_wq", None)
                wq_name = ""
                if wq_ptr is not None and int(wq_ptr) != 0:
                    cfg = _member(wq_ptr, "_config", None)
                    wq_name = _safe_cstr(base, _member(cfg, "name", None))
                interval_us = _read_atomic_int(_member(cb_wi, "_interval_us", None), 0)
                req_updates = _read_atomic_int(_member(cb_wi, "_required_updates", None), 0)

                label = f"{item_name} [{wq_name}]" if (wq_name and wq_name not in item_name) else item_name
                extras = []
                if interval_us > 0:
                    if interval_us >= 1000 and interval_us % 1000 == 0:
                        extras.append(f"{interval_us // 1000}ms")
                    else:
                        extras.append(f"{interval_us}us")
                if req_updates > 1:
                    extras.append(f"x{req_updates}")
                if extras:
                    label += f" ({','.join(extras)})"
                return label
        except Exception:
            pass

    if dyn_name:
        short = dyn_name.split("::")[-1]
        return f"{short}@{int(cb_ptr):#x}"
    return f"cb@{int(cb_ptr):#x}"


def _try_lookup_struct_type(gdb, stem: str, expected_size: int):
    for tname in (f"struct {stem}_s", f"{stem}_s"):
        try:
            t = gdb.lookup_type(tname).strip_typedefs()
            if expected_size <= 0 or int(t.sizeof) == expected_size:
                return t
        except Exception:
            continue
    return None


def _build_orb_hash_catalog(gdb, base: Base) -> dict[tuple[int, int], list[str]]:
    """
    Scan PX4's `uorb_topics_list` / `orb_get_topics()` metadata pointer table in Flash
    (if present) so alias topics (e.g. `estimator_attitude` -> `vehicle_attitude_s`)
    map by `(message_hash, o_size)`.
    """
    catalog: dict[tuple[int, int], list[str]] = {}
    try:
        tbl_addr = 0
        topics_sym = _lookup_cpp_symbol_value(gdb, "uorb_topics_list", allow_const_bytes=False)
        if topics_sym is not None and getattr(topics_sym, "address", None) is not None:
            tbl_addr = int(topics_sym.address)
        if not (0x0800_0000 <= tbl_addr < 0x0900_0000):
            fn_val = _lookup_cpp_symbol_value(gdb, "orb_get_topics")
            if fn_val is not None:
                fn_addr = int(fn_val.address if fn_val.address is not None else fn_val) & ~1
                if fn_addr != 0:
                    hw0 = base.read_uint(fn_addr, 2, default=0) or 0
                    if (hw0 & 0xF800) == 0x4800:
                        imm8 = hw0 & 0xFF
                        lit_addr = ((fn_addr + 4) & ~3) + imm8 * 4
                        tbl_addr = base.read_uint(lit_addr, 4, default=0) or 0
                    else:
                        hw1 = base.read_uint(fn_addr + 2, 2, default=0) or 0
                        hw2 = base.read_uint(fn_addr + 4, 2, default=0) or 0
                        hw3 = base.read_uint(fn_addr + 6, 2, default=0) or 0
                        if (hw0 & 0xFBF0) == 0xF240 and (hw2 & 0xFBF0) == 0xF2C0:
                            lo16 = ((hw0 & 0x000F) << 12) | ((hw0 & 0x0400) << 1) | ((hw1 & 0x7000) >> 4) | (hw1 & 0xFF)
                            hi16 = ((hw2 & 0x000F) << 12) | ((hw2 & 0x0400) << 1) | ((hw3 & 0x7000) >> 4) | (hw3 & 0xFF)
                            tbl_addr = (hi16 << 16) | lo16
        if not (0x0800_0000 <= tbl_addr < 0x0900_0000):
            return catalog
        count_val = _lookup_cpp_symbol_value(gdb, "ORB_TOPICS_COUNT")
        max_topics = min(600, int(count_val)) if count_val is not None else 400
        meta_ptr_t = gdb.lookup_type("struct orb_metadata").pointer()
        for idx in range(max_topics):
            m_addr = base.read_uint(tbl_addr + idx * 4, 4, default=0) or 0
            if not (0x0800_0000 <= m_addr < 0x0900_0000):
                break
            m_val = gdb.Value(m_addr).cast(meta_ptr_t).dereference()
            m_name = _safe_cstr(base, m_val["o_name"])
            if not m_name:
                continue
            key = (int(m_val["message_hash"]) & 0xFFFF_FFFF, int(m_val["o_size"]))
            catalog.setdefault(key, []).append(m_name)
    except Exception:
        pass
    return catalog


def _resolve_uorb_struct_type(
    gdb,
    base: Base,
    topic: str,
    msg_hash: int,
    msg_size: int,
    hash_catalog_cache: dict,
):
    """Resolve DWARF `struct <topic>_s` for both primary and alias uORB topics."""
    if t := _try_lookup_struct_type(gdb, topic, msg_size):
        return t

    # Common PX4 alias naming patterns
    stems: list[str] = []
    for suf in ("_groundtruth", "_sim", "_debug", "_aux", "_0", "_1"):
        if topic.endswith(suf):
            stems.append(topic[: -len(suf)])
    if topic.startswith("estimator_"):
        rest = topic[len("estimator_"):]
        stems.extend([f"vehicle_{rest}", rest, f"sensor_{rest}"])
    if topic.startswith("aux_"):
        rest = topic[len("aux_"):]
        stems.extend([f"vehicle_{rest}", f"sensor_{rest}", rest])
    if topic in ("mc_virtual_attitude_setpoint", "fw_virtual_attitude_setpoint"):
        stems.append("vehicle_attitude_setpoint")
    if topic == "vehicle_local_position_setpoint":
        stems.append("trajectory_setpoint")

    for st in stems:
        if t := _try_lookup_struct_type(gdb, st, msg_size):
            return t

    # Exact `(message_hash, o_size)` sibling lookup from `orb_get_topics()`
    if "catalog" not in hash_catalog_cache:
        hash_catalog_cache["catalog"] = _build_orb_hash_catalog(gdb, base)
    for sib_name in hash_catalog_cache["catalog"].get((msg_hash & 0xFFFF_FFFF, msg_size), ()):
        if sib_name != topic:
            if t := _try_lookup_struct_type(gdb, sib_name, msg_size):
                return t
    return None


def _format_uorb_value(gdb, val, depth: int = 0) -> str:
    """Format a DWARF struct/array/scalar `gdb.Value` into concise `listener`-style text."""
    t = val.type.strip_typedefs()
    code = t.code

    # Boolean (`TYPE_CODE_BOOL` == 20 in GDB, or 1-byte `bool` type name)
    t_name = str(t.name or t)
    if t_name in ("bool", "_Bool") or code == getattr(gdb, "TYPE_CODE_BOOL", -999):
        return "true" if int(val) != 0 else "false"

    # Floating point (`TYPE_CODE_FLT`)
    if code == getattr(gdb, "TYPE_CODE_FLT", -999) or t_name in ("float", "double"):
        fv = float(val)
        if math.isnan(fv):
            return "nan"
        if math.isinf(fv):
            return "inf" if fv > 0 else "-inf"
        return f"{fv:.7g}"

    # Arrays (`TYPE_CODE_ARRAY`)
    if code == getattr(gdb, "TYPE_CODE_ARRAY", -999):
        elem_t = t.target().strip_typedefs()
        elem_name = str(elem_t.name or elem_t)
        lo, hi = t.range()
        count = hi - lo + 1
        # `char[N]` string fields (e.g. `log_message_s::text`, `mavlink_log_s::text`)
        if elem_name == "char" and count > 1:
            chars: list[int] = []
            for idx in range(lo, min(hi + 1, lo + 128)):
                b = int(val[idx]) & 0xFF
                if b == 0:
                    break
                chars.append(b)
            try:
                txt = bytes(chars).decode("utf-8", errors="replace")
                return repr(txt)
            except Exception:
                pass
        limit = min(count, 16)
        items = [_format_uorb_value(gdb, val[lo + i], depth + 1) for i in range(limit)]
        if count > limit:
            items.append(f"...(+{count - limit})")
        return "[" + ", ".join(items) + "]"

    # Nested structs (`TYPE_CODE_STRUCT`)
    if code == getattr(gdb, "TYPE_CODE_STRUCT", -999) and depth < 2:
        sub_parts: list[str] = []
        for f in t.fields():
            fname = getattr(f, "name", None)
            if not fname or fname.startswith("_padding") or getattr(f, "bitpos", None) is None:
                continue
            sub_parts.append(f"{fname}={_format_uorb_value(gdb, val[fname], depth + 1)}")
        return "{" + ", ".join(sub_parts) + "}"

    # Integers / enums
    try:
        iv = int(val)
        return str(iv)
    except Exception:
        return str(val)


def _decode_uorb_node_samples(
    gdb,
    base: Base,
    topic: str,
    inst: int,
    data_ptr: int,
    data_valid: bool,
    gen: int,
    msg_size: int,
    msg_hash: int,
    q_size: int,
    max_samples: int,
    hash_catalog_cache: dict,
) -> str:
    """Decode the latest `max_samples` frames from a `uORB::DeviceNode` ring buffer."""
    header = f"[{topic} #{inst}]"
    if data_ptr == 0 or (not data_valid and gen == 0) or msg_size <= 0:
        return f"{header} <no sample published (_data={data_ptr:#x}, gen={gen})>"

    struct_t = _resolve_uorb_struct_type(gdb, base, topic, msg_hash, msg_size, hash_catalog_cache)
    avail = min(max(1, max_samples), max(1, q_size), max(1, gen))
    blocks: list[str] = []

    for s_idx in range(avail):
        sample_gen = ((gen - 1 - s_idx) & 0xFFFF_FFFF) if (gen > 0 or data_valid) else 0
        slot = sample_gen % max(1, q_size)
        slot_addr = data_ptr + slot * msg_size

        if struct_t is not None:
            try:
                sample_val = gdb.Value(slot_addr).cast(struct_t.pointer()).dereference()
                lines = [
                    f"{header} sample_gen={sample_gen + 1}/{gen} slot={slot}/{q_size} "
                    f"@ {slot_addr:#010x} ({struct_t.name or topic + '_s'}, {msg_size}B):"
                ]
                for f in struct_t.fields():
                    fname = getattr(f, "name", None)
                    if not fname or fname.startswith("_padding") or getattr(f, "bitpos", None) is None:
                        continue
                    fval_str = _format_uorb_value(gdb, sample_val[fname])
                    if fname in ("device_id", "flags", "system_error") and fval_str.isdigit():
                        iv = int(fval_str)
                        if iv > 0:
                            fval_str = f"{iv} ({iv:#x})"
                    lines.append(f"  {fname}: {fval_str}")
                blocks.append("\n".join(lines))
                continue
            except Exception as exc:
                blocks.append(f"{header} slot={slot} @ {slot_addr:#010x}: <DWARF decode error: {exc}>")
                continue

        # Raw fallback if DWARF struct definition was stripped from ELF
        try:
            raw = bytes(base.read_memory(slot_addr, min(msg_size, 128)))
            ts_note = ""
            if len(raw) >= 8:
                ts_us = struct.unpack_from("<Q", raw, 0)[0]
                ts_note = f" timestamp={ts_us}"
            words_hex = " ".join(
                f"{int.from_bytes(raw[i:i + 4], 'little'):08x}"
                for i in range(0, min(len(raw) & ~3, 64), 4)
            )
            blocks.append(
                f"{header} sample_gen={sample_gen + 1}/{gen} slot={slot}/{q_size} @ {slot_addr:#010x}"
                f"{ts_note} (raw {msg_size}B; DWARF struct not found):\n  hex: {words_hex}"
            )
        except Exception as exc:
            blocks.append(f"{header} slot={slot} @ {slot_addr:#010x}: <memory read failed: {exc}>")

    return "\n".join(blocks)


def uorb_report(
    gdb,
    topic_filter: str | None = None,
    decode_data: bool = False,
    max_samples: int = 1,
) -> tuple[Table | None, str]:
    """
    Traverse `uORB::Manager::_Instance->_device_master->_node_list` and return
    a Rich table of all uORB `DeviceNode` instances plus a summary string (and
    optional decoded `listener`-style message payloads when `decode_data=True`).
    """
    base = Base(gdb)
    rx = re.compile(topic_filter, re.IGNORECASE) if topic_filter else None
    max_samples = max(1, min(16, int(max_samples)))

    inst_val = _lookup_cpp_symbol_value(gdb, "uORB::Manager::_Instance")
    if inst_val is None:
        return None, "uORB symbols (`uORB::Manager::_Instance`) not found in ELF."
    try:
        inst_addr = int(inst_val)
    except Exception as exc:
        return None, f"uORB Manager pointer (`uORB::Manager::_Instance`) is unreadable: {exc}"
    if inst_addr == 0 or inst_addr == 0xFEEDC0DE:
        return None, "uORB Manager is not initialized or uncaptured in partial coredump."

    dev_master = _member(inst_val, "_device_master", None)
    try:
        dm_addr = int(dev_master) if dev_master is not None else 0
    except Exception as exc:
        return None, f"uORB DeviceMaster pointer (`_device_master`) is unreadable: {exc}"
    if dm_addr == 0 or dm_addr == 0xFEEDC0DE:
        return None, "uORB DeviceMaster is not initialized or uncaptured in partial coredump."

    node_list = _member(dev_master, "_node_list", None)
    head = _member(node_list, "_head", None)
    if head is None:
        return None, "Unable to locate `uORB::DeviceMaster::_node_list._head`."

    try:
        cb_wi_ptr_type = gdb.lookup_type("uORB::SubscriptionCallbackWorkItem").pointer()
    except Exception:
        cb_wi_ptr_type = None

    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("DeviceNode*", justify="right", no_wrap=True)
    table.add_column("Topic", no_wrap=True)
    table.add_column("Inst", justify="right", no_wrap=True)
    table.add_column("Size", justify="right", no_wrap=True)
    table.add_column("Queue", justify="right", no_wrap=True)
    table.add_column("Adv", justify="center", no_wrap=True)
    table.add_column("Gen", justify="right", no_wrap=True)
    table.add_column("#Sub", justify="right", no_wrap=True)
    table.add_column("WorkItem Callbacks")

    visited: set[int] = set()
    cur = head
    total_nodes = 0
    shown_nodes = 0
    adv_nodes = 0
    pub_nodes = 0
    total_callbacks = 0
    decoded_sections: list[str] = []
    decoded_cap = 25 if rx is None else 64
    decoded_truncated = 0
    hash_catalog_cache: dict = {}

    while cur is not None:
        try:
            addr = int(cur)
        except Exception:
            break
        if addr == 0 or addr in visited or len(visited) >= 1024:
            break
        visited.add(addr)
        total_nodes += 1

        try:
            meta = _member(cur, "_meta", None)
            topic = _safe_cstr(base, _member(meta, "o_name", None)) or f"<meta@{int(meta or 0):#x}>"
            msg_size = int(_member(meta, "o_size", 0) or 0)
            msg_hash = int(_member(meta, "message_hash", 0) or 0) & 0xFFFF_FFFF
            q_size = int(_member(meta, "o_queue", 0) or _member(cur, "_queue_size", 0) or 1)
            inst = int(_member(cur, "_instance", 0) or 0)
            advertised = bool(_read_atomic_int(_member(cur, "_advertised", None), 0))
            data_ptr = int(_member(cur, "_data", 0) or 0)
            data_valid = bool(_member(cur, "_data_valid", False))
            gen = _read_atomic_int(_member(cur, "_generation", None), 0) & 0xFFFFFFFF
            sub_cnt = int(_member(cur, "_subscriber_count", 0) or 0)

            cb_labels: list[str] = []
            cbs_obj = _member(cur, "_callbacks", None)
            cb_cur = _member(cbs_obj, "_head", None)
            cb_seen: set[int] = set()
            while cb_cur is not None:
                cb_addr = int(cb_cur)
                if cb_addr == 0 or cb_addr in cb_seen or len(cb_seen) >= 64:
                    break
                cb_seen.add(cb_addr)
                cb_labels.append(_describe_callback(gdb, base, cb_cur, cb_wi_ptr_type))
                cb_cur = _member(cb_cur, "_list_node_sibling", None)

            if advertised:
                adv_nodes += 1
            if data_valid or gen > 0:
                pub_nodes += 1
            total_callbacks += len(cb_labels)

            cb_str = ", ".join(cb_labels)
            if rx is None or rx.search(topic) or rx.search(cb_str):
                shown_nodes += 1
                adv_cell = "yes" if advertised else "-"
                if advertised and not data_valid and gen == 0:
                    adv_cell = "adv(0)"
                table.add_row(
                    f"{addr:#010x}",
                    Text(topic),
                    str(inst),
                    f"{msg_size}B",
                    str(q_size),
                    adv_cell,
                    str(gen),
                    str(sub_cnt),
                    Text(cb_str or "-"),
                )
                if decode_data:
                    if len(decoded_sections) < decoded_cap:
                        decoded_sections.append(
                            _decode_uorb_node_samples(
                                gdb=gdb,
                                base=base,
                                topic=topic,
                                inst=inst,
                                data_ptr=data_ptr,
                                data_valid=data_valid,
                                gen=gen,
                                msg_size=msg_size,
                                msg_hash=msg_hash,
                                q_size=q_size,
                                max_samples=max_samples,
                                hash_catalog_cache=hash_catalog_cache,
                            )
                        )
                    else:
                        decoded_truncated += 1
        except Exception as exc:
            table.add_row(f"{addr:#010x}", Text(f"<read error: {exc}>"), "-", "-", "-", "-", "-", "-", "-")
            break

        cur = _member(cur, "_sorted_list_node_sibling", None)

    filt_note = f" (showing {shown_nodes} matching {topic_filter!r})" if rx is not None else ""
    summary = (
        f"uORB DeviceMaster: {total_nodes} topic nodes{filt_note} "
        f"({adv_nodes} advertised, {pub_nodes} published, {total_callbacks} registered callbacks)"
    )
    if decode_data and decoded_sections:
        summary += "\n\n--- DECODED uORB PAYLOADS ---\n" + "\n\n".join(decoded_sections)
        if decoded_truncated > 0:
            summary += (
                f"\n\n(... {decoded_truncated} additional topic nodes omitted; "
                "pass `function_filter` regex to target specific topics)"
            )
    return table, summary


def work_queue_report(gdb, wq_filter: str | None = None) -> tuple[Table | None, str]:
    """
    Traverse `px4::_wq_manager_wqs_list` and return a non-destructive Rich table
    of all active `WorkQueue` threads, pending `_q` depths, and attached `WorkItem`
    execution rates/intervals without resetting `_run_count`.
    """
    base = Base(gdb)
    rx = re.compile(wq_filter, re.IGNORECASE) if wq_filter else None

    wqs_ptr = _lookup_cpp_symbol_value(gdb, "px4::_wq_manager_wqs_list")
    if wqs_ptr is None:
        return None, "WorkQueue symbols (`px4::_wq_manager_wqs_list`) not found in ELF."
    try:
        wqs_addr = int(wqs_ptr)
    except Exception as exc:
        return None, f"WorkQueueManager pointer (`px4::_wq_manager_wqs_list`) is unreadable: {exc}"
    if wqs_addr == 0 or wqs_addr == 0xFEEDC0DE:
        return None, "WorkQueueManager is not running or uncaptured in partial coredump."

    head = _member(wqs_ptr, "_head", None)
    if head is None:
        return None, "Unable to locate `px4::_wq_manager_wqs_list->_head`."

    now_us = 0
    if not _is_offline_mode():
        try:
            now_us = int(Device(gdb).uptime)
        except Exception:
            now_us = 0

    table = Table(box=rich.box.MINIMAL_DOUBLE_HEAD)
    table.add_column("WorkQueue", no_wrap=True)
    table.add_column("RelPrio", justify="right", no_wrap=True)
    table.add_column("QDepth", justify="right", no_wrap=True)
    table.add_column("WorkItem*", justify="right", no_wrap=True)
    table.add_column("Item Name", no_wrap=True)
    table.add_column("State", no_wrap=True)
    table.add_column("Runs", justify="right", no_wrap=True)
    table.add_column("Avg Rate", justify="right", no_wrap=True)
    table.add_column("Avg Interval", justify="right", no_wrap=True)

    wq_seen: set[int] = set()
    cur_wq = head
    num_wqs = 0
    num_items = 0
    shown_items = 0
    num_running = 0
    num_queued = 0

    while cur_wq is not None:
        try:
            wq_addr = int(cur_wq)
        except Exception:
            break
        if wq_addr == 0 or wq_addr in wq_seen or len(wq_seen) >= 128:
            break
        wq_seen.add(wq_addr)
        num_wqs += 1

        try:
            cfg = _member(cur_wq, "_config", None)
            wq_name = _safe_cstr(base, _member(cfg, "name", None)) or f"wq@{wq_addr:#x}"
            rel_prio = int(_member(cfg, "relative_priority", 0) or 0)
            running_ptr = _read_atomic_int(_member(cur_wq, "_running_item", None), 0)

            queued_addrs: set[int] = set()
            q_obj = _member(cur_wq, "_q", None)
            q_cur = _member(q_obj, "_head", None)
            while q_cur is not None:
                q_addr = int(q_cur)
                if q_addr == 0 or q_addr in queued_addrs or len(queued_addrs) >= 256:
                    break
                queued_addrs.add(q_addr)
                q_cur = _member(q_cur, "_next_intrusive_queue_node", None)

            q_depth = len(queued_addrs)
            num_queued += q_depth
            if running_ptr != 0:
                num_running += 1

            items_obj = _member(cur_wq, "_work_items", None)
            item_cur = _member(items_obj, "_head", None)
            item_seen: set[int] = set()
            wq_had_item = False

            while item_cur is not None:
                item_addr = int(item_cur)
                if item_addr == 0 or item_addr in item_seen or len(item_seen) >= 256:
                    break
                item_seen.add(item_addr)
                num_items += 1
                wq_had_item = True

                item_name = _safe_cstr(base, _member(item_cur, "_item_name", None)) or f"item@{item_addr:#x}"
                run_count = int(_member(item_cur, "_run_count", 0) or 0) & 0xFFFFFFFF
                t_first = int(_member(item_cur, "_time_first_run", 0) or 0)

                is_run = (item_addr == running_ptr)
                is_q = (item_addr in queued_addrs)
                if is_run and is_q:
                    state_cell = Text("RUN+Q", style="bold blue")
                elif is_run:
                    state_cell = Text("RUN", style="bold blue")
                elif is_q:
                    state_cell = Text("QUEUED", style="bold yellow")
                else:
                    state_cell = "IDLE"

                rate_str = "-"
                interval_str = "-"
                if now_us > t_first > 0 and run_count > 1:
                    elapsed_s = (now_us - t_first) / 1e6
                    if elapsed_s > 1e-6:
                        rate_hz = run_count / elapsed_s
                        rate_str = f"{rate_hz:.1f} Hz"
                        if rate_hz > 1e-6:
                            interval_str = f"{round(1e6 / rate_hz):.0f} us"

                if rx is None or rx.search(wq_name) or rx.search(item_name):
                    shown_items += 1
                    table.add_row(
                        Text(wq_name),
                        str(rel_prio),
                        str(q_depth),
                        f"{item_addr:#010x}",
                        Text(item_name),
                        state_cell,
                        str(run_count),
                        rate_str,
                        interval_str,
                    )

                item_cur = _member(item_cur, "_sorted_list_node_sibling", None)

            if not wq_had_item and (rx is None or rx.search(wq_name)):
                table.add_row(Text(wq_name), str(rel_prio), str(q_depth), "-", "<empty>", "IDLE", "0", "-", "-")
        except Exception as exc:
            table.add_row(Text(f"wq@{wq_addr:#x}"), "-", "-", "-", Text(f"<read error: {exc}>"), "-", "-", "-", "-")
            break

        cur_wq = _member(cur_wq, "_sorted_list_node_sibling", None)

    filt_note = f" (showing {shown_items} matching {wq_filter!r})" if rx is not None else ""
    summary = (
        f"WorkQueues: {num_wqs} threads, {num_items} attached items{filt_note} "
        f"({num_running} active in Run(), {num_queued} pending in queue)"
    )
    return table, summary
