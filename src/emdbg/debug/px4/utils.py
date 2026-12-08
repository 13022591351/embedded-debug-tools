# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
import os
import re
import math

from datetime import datetime
from itertools import zip_longest
from pathlib import Path


def _extract_primary_elf_path(gdb, primary_elf: str | None = None) -> str | None:
    """Returns the resolved filesystem path of GDB's primary symbol/executable file."""
    cand = primary_elf
    if not cand:
        try:
            ps_fn = getattr(gdb, "current_progspace", None)
            ps = ps_fn() if callable(ps_fn) else (gdb.progspaces()[0] if gdb.progspaces() else None)
            if ps is not None:
                cand = getattr(ps, "filename", None)
                if not cand:
                    sf = getattr(ps, "symbol_file", None)
                    cand = getattr(sf, "filename", sf) if sf is not None else None
        except Exception:
            cand = None
    if not cand:
        return None
    try:
        return os.path.realpath(str(cand))
    except Exception:
        return str(cand)


def objfile_priority_rank(filename: str | None, primary_real: str | None = None) -> int:
    """
    Ranks an ELF objfile so symbols shared between the main PX4 firmware and an
    auxiliary `add-symbol-file` `bootloader.elf` (e.g. `sched_lock`, `nxsem_post`,
    `irq_dispatch`, `g_mmheap`, `g_intstackalloc`) always resolve to the main
    firmware first:
      0 -> exact match with primary `symbol-file` / `progspace.filename`
      1 -> any non-bootloader objfile
      2 -> auxiliary `*bootloader*` objfile
    """
    if not filename:
        return 1
    try:
        f_real = os.path.realpath(str(filename))
    except Exception:
        f_real = str(filename)
    if primary_real and f_real == primary_real:
        return 0
    base = os.path.basename(f_real).lower()
    if "bootloader" in base:
        return 2
    return 1


def ordered_objfiles(gdb, primary_elf: str | None = None) -> list:
    """Returns `gdb.objfiles()` stably sorted with the primary non-bootloader ELF first."""
    try:
        objs = list(gdb.objfiles() or [])
    except Exception:
        return []
    if len(objs) <= 1:
        return objs
    primary_real = _extract_primary_elf_path(gdb, primary_elf=primary_elf)
    return sorted(
        objs,
        key=lambda o: objfile_priority_rank(getattr(o, "filename", None), primary_real),
    )


def lookup_global_symbol(gdb, name: str, domain: int | None = None, primary_elf: str | None = None):
    """
    Looks up a global symbol prioritizing the primary firmware `objfile` over
    auxiliary `bootloader.elf` symbol tables and independent of the halted frame's CU.
    """
    loc_opt = getattr(gdb, "SYMBOL_LOC_OPTIMIZED_OUT", None)
    opt_fallback = None
    objs = ordered_objfiles(gdb, primary_elf=primary_elf)
    for obj in objs:
        fn = getattr(obj, "lookup_global_symbol", None)
        if not callable(fn):
            continue
        try:
            sym = fn(name, domain) if domain is not None else fn(name)
        except TypeError:
            sym = fn(name)
        except Exception:
            sym = None
        if sym is not None:
            if loc_opt is not None and getattr(sym, "addr_class", None) == loc_opt:
                opt_fallback = opt_fallback or sym
                continue
            return sym
    try:
        fn_g = getattr(gdb, "lookup_global_symbol", None)
        if callable(fn_g):
            return fn_g(name, domain) if domain is not None else fn_g(name)
    except TypeError:
        return gdb.lookup_global_symbol(name)
    except Exception:
        pass
    return opt_fallback


def lookup_static_symbol(gdb, name: str, domain: int | None = None, primary_elf: str | None = None):
    """
    Looks up a file-static symbol prioritizing the primary firmware `objfile` over
    auxiliary `bootloader.elf` symbol tables and skipping `<optimized out>` TUs.
    """
    loc_opt = getattr(gdb, "SYMBOL_LOC_OPTIMIZED_OUT", None)
    opt_fallback = None
    objs = ordered_objfiles(gdb, primary_elf=primary_elf)
    for obj in objs:
        fn = getattr(obj, "lookup_static_symbol", None)
        if not callable(fn):
            continue
        try:
            sym = fn(name, domain) if domain is not None else fn(name)
        except TypeError:
            sym = fn(name)
        except Exception:
            sym = None
        if sym is not None:
            if loc_opt is not None and getattr(sym, "addr_class", None) == loc_opt:
                opt_fallback = opt_fallback or sym
                continue
            return sym
    try:
        fn_s = getattr(gdb, "lookup_static_symbol", None)
        if callable(fn_s):
            return fn_s(name, domain) if domain is not None else fn_s(name)
    except TypeError:
        return gdb.lookup_static_symbol(name)
    except Exception:
        pass
    return opt_fallback


def lookup_struct_type(gdb, struct_name: str, primary_elf: str | None = None):
    """
    Looks up a complete C/C++ struct/typedef `gdb.Type` prioritizing the primary
    firmware `objfile` (`SYMBOL_STRUCT_DOMAIN` / `SYMBOL_TYPES_DOMAIN`) over
    auxiliary `bootloader.elf` definitions and opaque forward declarations.
    """
    raw = struct_name.strip()
    tag = raw[7:].strip() if raw.startswith("struct ") else raw
    domains = [
        d for d in (
            getattr(gdb, "SYMBOL_STRUCT_DOMAIN", None),
            getattr(gdb, "SYMBOL_TYPES_DOMAIN", None),
        )
        if d is not None
    ]
    for obj in ordered_objfiles(gdb, primary_elf=primary_elf):
        for dom in domains:
            for attr in ("lookup_global_symbol", "lookup_static_symbol"):
                fn = getattr(obj, attr, None)
                if not callable(fn):
                    continue
                for q in (tag, f"struct {tag}"):
                    try:
                        sym = fn(q, dom)
                    except Exception:
                        sym = None
                    if sym is not None and getattr(sym, "type", None) is not None:
                        st = sym.type.strip_typedefs()
                        if getattr(st, "sizeof", 0) > 0:
                            return st
    for q in (f"struct {tag}", tag):
        try:
            return gdb.lookup_type(q)
        except Exception:
            pass
    raise RuntimeError(f"Struct type not found: {struct_name}")


def _extract_symbol_address(sym) -> int | None:
    if sym is None:
        return None
    try:
        v = sym.value()
        if v.address is not None:
            addr = int(v.address)
            if addr != 0 or str(sym.name) in ("_vectors", "__start", "Reset_Handler"):
                return addr
        addr = int(v)
        if addr != 0:
            return addr
    except Exception:
        pass
    return None


def resolve_symbol_address(
    gdb,
    spec: str,
    primary_elf: str | None = None,
    *,
    is_code: bool = False,
) -> int | None:
    """
    Resolves a C/C++/asm symbol or `file:line` to its target memory address,
    strictly prioritizing the primary firmware ELF (`progspaces()[0].filename` /
    `primary_elf` / non-bootloader objfiles) over auxiliary `bootloader.elf`.
    """
    s = spec.strip()
    if not s:
        return None
    primary_real = _extract_primary_elf_path(gdb, primary_elf=primary_elf)
    is_line_spec = bool(re.search(r":\d+$", s))

    # 1. Exact DWARF symbol lookup per-objfile in priority order (primary ELF -> non-bootloader -> bootloader)
    if not is_line_spec:
        cands = [s]
        if s.endswith("()"):
            cands.append(s[:-2].strip())
        for obj in ordered_objfiles(gdb, primary_elf=primary_elf):
            for q in cands:
                for attr in ("lookup_global_symbol", "lookup_static_symbol"):
                    fn = getattr(obj, attr, None)
                    if not callable(fn):
                        continue
                    try:
                        sym = fn(q)
                    except Exception:
                        sym = None
                    addr = _extract_symbol_address(sym)
                    if addr is not None:
                        return (addr & ~1) if is_code else addr

    # 2. `gdb.decode_line` sorted by `objfile_priority_rank` (handles `file.cpp:123` AND overloaded C++ methods!)
    decode_fn = getattr(gdb, "decode_line", None)
    if callable(decode_fn) and (is_line_spec or re.fullmatch(r"[A-Za-z_~][\w:~<>(), *&]*", s)):
        try:
            unparsed, sals = decode_fn(s)
            if not unparsed and sals:
                valid_sals = [sal for sal in sals if sal is not None and getattr(sal, "pc", None)]
                if valid_sals:
                    valid_sals.sort(
                        key=lambda sal: objfile_priority_rank(
                            getattr(getattr(getattr(sal, "symtab", None), "objfile", None), "filename", None),
                            primary_real,
                        )
                    )
                    best = valid_sals[0]
                    pc = int(best.pc)
                    if not is_line_spec and is_code:
                        # Snap back from post-prologue line PC to exact function entry when available
                        try:
                            blk = gdb.block_for_pc(pc)
                            while blk and not blk.function:
                                blk = blk.superblock
                            if blk and int(blk.start):
                                pc = int(blk.start)
                        except Exception:
                            pass
                    return (pc & ~1) if is_code else pc
        except Exception:
            pass

    # 3. Minimal `.symtab` fallback grouped by `Object file <path>:` (handles `.S` assembly symbols without DWARF)
    if not is_line_spec and re.fullmatch(r"[A-Za-z_][\w:]*", s):
        try:
            raw = gdb.execute("maint print msymbols", to_string=True) or ""
        except Exception:
            raw = ""
        if raw:
            cur_rank = 1
            best_hits: list[tuple[int, int]] = []
            bare = s[:-2].strip() if s.endswith("()") else s
            for ln in raw.splitlines():
                if m_obj := re.match(r"^\s*Object file\s+(.+):\s*$", ln):
                    cur_rank = objfile_priority_rank(m_obj.group(1).strip(), primary_real)
                    continue
                m_sym = re.match(r"^\[\s*\d+\]\s+\S+\s+(0x[0-9a-fA-F]+)\s+(\S+)(?:\s+(.*))?$", ln)
                if not m_sym:
                    continue
                addr = int(m_sym.group(1), 16)
                mangled = m_sym.group(2)
                tail = m_sym.group(3) or ""
                demangled = tail.split(" section ", 1)[0].strip() if " section " in tail else ""
                demangled_base = demangled.split("(", 1)[0].strip() if demangled else ""
                if addr != 0 and (
                    mangled == bare
                    or demangled == s
                    or demangled == bare
                    or (demangled_base and demangled_base == bare)
                ):
                    best_hits.append((cur_rank, (addr & ~1) if is_code else addr))
                    if cur_rank == 0:
                        return best_hits[-1][1]
            if best_hits:
                best_hits.sort(key=lambda item: item[0])
                return best_hits[0][1]

    return None


# -----------------------------------------------------------------------------
def gdb_getfield(value: "gdb.Value", name: str, default=None):
    """
    Find the field of a struct/class (or pointer/reference to struct/class) by name.
    Automatically dereferences pointer types (`t.code == t.pointer().code`) so callers
    can pass either `sem_t` or `sem_t *` transparently.
    """
    if value is None:
        return default
    t = value.type.strip_typedefs()
    ptr_code = t.pointer().code
    while t.code == ptr_code:
        if int(value) == 0:
            return default
        value = value.dereference()
        t = value.type.strip_typedefs()
    try:
        fields = t.fields()
    except Exception:
        try:
            value = value.referenced_value()
            t = value.type.strip_typedefs()
            fields = t.fields()
        except Exception:
            return default
    for f in fields:
        if name == f.name:
            return value[name]
    return default


def gdb_iter(obj):
    """Yields the values in a GDB array or value with an inclusive `type.range()`."""
    if hasattr(obj, "value"):
        obj = obj.value()
    t = obj.type.strip_typedefs()
    if t.code == 2:  # gdb.TYPE_CODE_ARRAY
        start, stop = t.range()
        for ii in range(start, stop + 1):
            yield obj[ii]


def gdb_len(obj) -> int:
    """Computes the element count of a GDB array (`type.range()` returns inclusive bounds)."""
    if hasattr(obj, "value"):
        obj = obj.value()
    t = obj.type.strip_typedefs()
    if t.code == 2:  # gdb.TYPE_CODE_ARRAY
        start, stop = t.range()
        return stop - start + 1
    return 1

def gdb_backtrace(gdb) -> str:
    """
    Unfortunately the built-in gdb command `backtrace` often crashes when
    trying to resolve function arguments whose memory is inaccessible due to
    optimizations or whose type is too complex.
    Therefore this is a simpler implementation in Python to avoid GDB crashing.

    ```
    (gdb) px4_backtrace
    #0  0x0800b3be in sched_unlock() at platforms/nuttx/NuttX/nuttx/sched/sched/sched_unlock.c:272
    #1  0x0800b59e in nxsem_post() at platforms/nuttx/NuttX/nuttx/sched/semaphore/sem_post.c:175
    #2  0x0800b5b6 in sem_post() at platforms/nuttx/NuttX/nuttx/sched/semaphore/sem_post.c:220
    #3  0x08171570 in px4::WorkQueue::SignalWorkerThread() at platforms/common/px4_work_queue/WorkQueue.cpp:151
    #4  0x08171570 in px4::WorkQueue::Add(px4::WorkItem*) at platforms/common/px4_work_queue/WorkQueue.cpp:143
    #5  0x0816f8dc in px4::WorkItem::ScheduleNow() at platforms/common/include/px4_platform_common/px4_work_queue/WorkItem.hpp:69
    #6  0x0816f8dc in uORB::SubscriptionCallbackWorkItem::call() at platforms/common/uORB/SubscriptionCallback.hpp:169
    #7  0x0816f8dc in uORB::DeviceNode::write(file*, char const*, unsigned int) at platforms/common/uORB/uORBDeviceNode.cpp:221
    #8  0x0816faca in uORB::DeviceNode::publish(orb_metadata const*, void*, void const*) at platforms/common/uORB/uORBDeviceNode.cpp:295
    #9  0x081700bc in uORB::Manager::orb_publish(orb_metadata const*, void*, void const*) at platforms/common/uORB/uORBManager.cpp:409
    #10 0x0816e6d8 in orb_publish(orb_metadata const*, orb_advert_t, void const*) at platforms/common/uORB/uORBManager.hpp:193
    #11 0x08160912 in uORB::PublicationMulti<sensor_gyro_fifo_s, (unsigned char)4>::publish(sensor_gyro_fifo_s const&) at platforms/common/uORB/PublicationMulti.hpp:92
    #12 0x08160912 in PX4Gyroscope::updateFIFO(sensor_gyro_fifo_s&) at src/lib/drivers/gyroscope/PX4Gyroscope.cpp:149
    #13 0x08040e74 in Bosch::BMI088::Gyroscope::BMI088_Gyroscope::FIFORead(unsigned long long const&, unsigned char) at src/drivers/imu/bosch/bmi088/BMI088_Gyroscope.cpp:447
    #14 0x08041102 in Bosch::BMI088::Gyroscope::BMI088_Gyroscope::RunImpl() at src/drivers/imu/bosch/bmi088/BMI088_Gyroscope.cpp:224
    #15 0x0803fb7a in I2CSPIDriver<BMI088>::Run() at platforms/common/include/px4_platform_common/i2c_spi_buses.h:343
    #16 0x0817164c in px4::WorkQueue::Run() at platforms/common/px4_work_queue/WorkQueue.cpp:187
    #17 0x08171798 in px4::WorkQueueRunner(void*) at platforms/common/px4_work_queue/WorkQueueManager.cpp:236
    #18 0x08014ccc in pthread_startup() at platforms/nuttx/NuttX/nuttx/libs/libc/pthread/pthread_create.c:59
    ```

    :return: the selected frame's backtrace without resolving function argument
    """
    try:
        frame = gdb.selected_frame()
    except Exception as exc:
        return f"<unable to select frame: {exc}>"
    index = 0
    output = []
    while frame and frame.is_valid() and index < 128:
        try:
            pc = int(frame.pc())
            if pc > 0xffff_ff00:
                output.append(f"#{index: <2} <signal handler called>")
            else:
                line = "??"
                file = "??"
                if sal := frame.find_sal():
                    line = sal.line
                    if sal.symtab:
                        file = sal.symtab.fullname()
                if func := frame.function():
                    func = func.print_name
                    if not func.endswith(")"): func += "()"
                else:
                    func = "??"
                output.append(f"#{index: <2} 0x{pc:08x} in {func} at {file}:{line}")
            frame = frame.older()
            index += 1
        except Exception as exc:
            output.append(f"#{index: <2} <backtrace unwind stopped: {exc}>")
            break
    return "\n".join(output)

def gdb_relative_location(gdb, location) -> str:
    """
    GDB can only place breakpoint on specific line number inside a file.
    However, if the file changes the line numbers can shift around, which makes
    this method brittle. Therefore this function finds the function inside
    the file and applies a offset or searches for a pattern inside that function
    to determine the correct line number.

    :param location:
        Location `function:+offset` or `function:regex`. In case the function
        uses static linkage you may also need to provide a unique part of the
        filename path to arbitrate multiple identically named static functions
        `file:function:+offset` or `file:function:regex`.

    :return: absolute location string `file:line_number`
    """
    # Split ONLY on single `:` separators so C++ `ns::Class::method` scopes stay intact!
    parts = re.split(r"(?<!:):(?!:)", location.strip())
    file_name = None
    if len(parts) == 2:
        function_name, line_pattern = parts
    elif len(parts) == 3:
        file_name, function_name, line_pattern = parts
    elif len(parts) > 3:
        if any(ch in parts[0] for ch in (".", "/", "\\")):
            file_name, function_name, line_pattern = parts[0], parts[1], ":".join(parts[2:])
        else:
            function_name, line_pattern = parts[0], ":".join(parts[1:])
    else:
        raise ValueError(
            f"Unknown location format '{location}'! Expected '[file:]function:+offset' or '[file:]function:regex'."
        )

    file = None
    func_start_line = None
    pc_range: tuple[int, int] | None = None

    primary_real = _extract_primary_elf_path(gdb)

    # 1. Prefer `gdb.decode_line(...)`, which natively resolves C++ `Class::method`,
    #    overloads, namespaces, templates, and static functions!
    candidates: list[tuple[int, str, int, tuple[int, int] | None, str]] = []
    try:
        spec = f"{file_name}:{function_name}" if file_name and "/" not in file_name else function_name
        _, sals = gdb.decode_line(spec)
        if sals:
            for sal in sals:
                if not sal or not sal.symtab:
                    continue
                fname = sal.symtab.fullname()
                if file_name and file_name not in fname:
                    continue
                obj_fn = getattr(getattr(sal.symtab, "objfile", None), "filename", None)
                rank = objfile_priority_rank(obj_fn, primary_real)
                blk_range = None
                func_label = function_name
                if sal.pc:
                    try:
                        blk = gdb.block_for_pc(int(sal.pc))
                        while blk and not blk.function:
                            blk = blk.superblock
                        if blk:
                            blk_range = (int(blk.start), int(blk.end))
                            if blk.function:
                                func_label = blk.function.print_name
                    except Exception:
                        pass
                candidates.append((rank, fname, int(sal.line), blk_range, func_label))
    except Exception:
        candidates = []

    # 2. Fallback to symbol table lookup (`lookup_global_symbol` / `lookup_static_symbols`)
    if not candidates:
        sym = lookup_global_symbol(gdb, function_name, getattr(gdb, "SYMBOL_VAR_DOMAIN", None))
        if sym is not None and sym.symtab:
            fname = sym.symtab.fullname()
            if not file_name or file_name in fname:
                obj_fn = getattr(getattr(sym.symtab, "objfile", None), "filename", None)
                rank = objfile_priority_rank(obj_fn, primary_real)
                blk_range = None
                try:
                    blk = gdb.block_for_pc(int(sym.value().address))
                    while blk and not blk.function:
                        blk = blk.superblock
                    if blk:
                        blk_range = (int(blk.start), int(blk.end))
                except Exception:
                    pass
                candidates.append((rank, fname, int(sym.line), blk_range, sym.print_name))
        else:
            if functions := gdb.lookup_static_symbols(function_name, gdb.SYMBOL_VAR_DOMAIN):
                for f in functions:
                    if not f.symtab:
                        continue
                    fname = f.symtab.fullname()
                    if file_name is not None and file_name not in fname:
                        continue
                    obj_fn = getattr(getattr(f.symtab, "objfile", None), "filename", None)
                    rank = objfile_priority_rank(obj_fn, primary_real)
                    candidates.append((rank, fname, int(f.line), None, f.print_name))

    # Prefer primary firmware ELF (`rank == 0/1`) over auxiliary `bootloader.elf` (`rank == 2`)
    # when the same NuttX source function exists in both ELFs!
    if candidates:
        best_rank = min(c[0] for c in candidates)
        if best_rank < 2 and any(c[0] == 2 for c in candidates):
            candidates = [c for c in candidates if c[0] < 2]
        candidates.sort(key=lambda c: c[0])

    # Deduplicate identical `(file, start_line)` entries
    dedup: dict[tuple[str, int], tuple[str, int, tuple[int, int] | None, str]] = {}
    for _, fn_c, ln_c, rng_c, lbl_c in candidates:
        dedup.setdefault((fn_c, ln_c), (fn_c, ln_c, rng_c, lbl_c))
    unique_cands = list(dedup.values())

    if not unique_cands:
        raise ValueError(f"Cannot find function '{function_name}'" + (f" in '{file_name}'" if file_name else ""))
    if len(unique_cands) > 1 and line_pattern.startswith("+"):
        desc = "\n - ".join(f"{c[0]}:{c[1]} ({c[3]})" for c in unique_cands)
        raise ValueError(f"Multiple functions matched '{function_name}':\n - {desc}")

    file, func_start_line, pc_range, _ = unique_cands[0]

    if line_pattern.startswith("+"):
        line = int(line_pattern[1:]) + func_start_line
        return f"{file}:{line}"

    # Regex search across the matched function(s)'s own 1-based source line range!
    for cand_file, cand_start_line, cand_pc_range, _ in unique_cands:
        if not Path(cand_file).is_file():
            raise FileNotFoundError(f"Source file not found on host: '{cand_file}'")
        src_lines = Path(cand_file).read_text(errors="replace").splitlines()
        lmin = max(1, cand_start_line)
        lmax = len(src_lines)

        try:
            # Restrict line search to linetable entries falling inside this function's PC block
            sal_probe = gdb.decode_line(f"{cand_file}:{cand_start_line}")[1]
            symtab = sal_probe[0].symtab if sal_probe else None
            if symtab is not None and cand_pc_range is not None:
                pc_lo, pc_hi = cand_pc_range
                fn_lines = [
                    int(entry.line)
                    for entry in symtab.linetable()
                    if entry.line > 0 and pc_lo <= int(entry.pc) < pc_hi
                ]
                if fn_lines:
                    lmin = min(lmin, min(fn_lines))
                    lmax = min(len(src_lines), max(fn_lines))
        except Exception:
            pass

        for lineno in range(lmin, min(lmax, len(src_lines)) + 1):
            if re.search(line_pattern, src_lines[lineno - 1]):
                return f"{cand_file}:{lineno}"

    raise ValueError(
        f"Cannot find source line matching '{line_pattern}' in function '{function_name}' "
        f"({file}:{lmin}-{lmax})."
    )


# -----------------------------------------------------------------------------
def _binary_search(array, value, lo: int, hi: int, direction: int):
    middle = (lo + hi) // 2
    if hi - lo <= 1: return middle

    nslice = [(lo, middle), (middle, hi)]
    pick_lower_half = array[middle] == value
    if direction > 0: pick_lower_half = 1 - pick_lower_half

    lo, hi = nslice[pick_lower_half]
    return _binary_search(array, value, lo, hi, direction)

def binary_search_last(array, value, lo: int = None, hi: int = None):
    """Binary search the last occurrance of value in an array"""
    if lo is None: lo = 0
    if hi is None: hi = len(array)
    return _binary_search(array, value, lo, hi, direction=-1)

def binary_search_first(array, value, lo: int = None, hi: int = None):
    """Binary search the first occurrance of value in an array"""
    if lo is None: lo = 0
    if hi is None: hi = len(array)
    return _binary_search(array, value, lo, hi, direction=1)


# -----------------------------------------------------------------------------
def chunks(iterable, chunk_size: int, fill=None):
    """Convert a iterable into a list of chunks and fill the rest with a value"""
    args = [iter(iterable)] * chunk_size
    return zip_longest(*args, fillvalue=fill)


def add_datetime(filename: str|Path):
    """
    Appends a filename with the current date and time:
    `Year_Month_Day_Hour_Minute_Second`

    Example: `path/name.txt` -> `path/name_2023_04_14_15_03_24.txt`
    """
    filename = Path(filename)
    return filename.with_stem(f"{filename.stem}_{datetime.now().strftime('%Y_%m_%d_%H_%M_%S')}")


def format_units(value: int | float | None, prefixes: dict[str, int] | str,
                 unit: str = None, fmt: str = None, if_zero: str = None) -> str:
    """
    Format a value with the largest prefix.

    The value is divided by the list of prefixes until it is smaller than the
    next largest prefix. Trailing zeros are replaced by spaces and padding is
    applied to align the prefixes and units. If the value is zero, the
    `if_zero` string is returned if defined.

    Predefined prefixes can be passed as a `group:input-prefix`:
    - `t`: time prefixes from nanoseconds to days.
    - `si`: SI prefixes from nano to Tera.

    .. note:: The micro prefix is µ, not u.

    Example:

    ```py
    format_units(123456, "t:µs", fmt=".1f")    # "123.5ms"
    format_units(0, "t:s", if_zero="-")        # "-"
    format_units(1234, "si:", "Hz", fmt=".2f") # "1.23kHz"
    format_units(1001, "si:", "Hz", fmt=".2f") # "1   kHz"
    format_units(2345, {"k": 1e3, "M": 1e3}, "Si", fmt=".1f") # "2.3MSi"
    ```

    :param value: An integer or floating point value. If None, an empty string is returned.
    :param prefixes:
        A dictionary of prefix string to ratio of the next largest prefix. The
        dictionary must be sorted from smallest to largest prefix. The prefix of
        the input value must be the first entry.
    :param unit: A unit string to be appended to the formatted value.
    :param fmt: A format specifier to be applied when formatting the value.
    :param if_zero: A string to be returned when the value is zero.
    """
    if value is None: return ""
    if isinstance(value, float) and (value != value or abs(value) == float("inf")):
        return str(value)
    if if_zero is not None and value == 0: return if_zero

    # Find the correct prefix from a list of predefined common prefixes
    _found = False
    if isinstance(prefixes, str) and prefixes.startswith("t:"):
        time_units = {"ns": 1e3, "µs": 1e3, "ms": 1e3, "s": 60, "m": 60, "h": 24, "d": 365.25/12}
        prefixes = prefixes.split(":")[1]
        prefixes = {k:v for k, v in time_units.items() if _found or (_found := (k == prefixes))}
    elif isinstance(prefixes, str) and prefixes.startswith("si:"):
        prefixes = prefixes.split(":")[1]
        prefixes = {k:1e3 for k in ["n", "µ", "m", "", "k", "M", "G", "T"]
                    if _found or (_found := (k == prefixes))}

    # Divide the value until its magnitude is smaller than the next largest prefix
    prefix = ""
    for prefix, factor in prefixes.items():
        if abs(value) < factor: break
        value /= factor

    # Format the value (only strip trailing fractional zeros after a decimal point!)
    value_str = f"{value:{fmt or ''}}"
    if "." in value_str:
        value_stripped = value_str.rstrip("0").rstrip(".")
    else:
        value_stripped = value_str
    if value_stripped in ("-0", ""):
        value_stripped = "0"
    if if_zero is not None and value_stripped == "0": return if_zero
    # pad the value to the right to align it
    padding = max(len(p) for p in prefixes.keys()) - len(prefix)
    padding += len(value_str) - len(value_stripped)
    return f"{value_stripped}{padding * ' '}{prefix}{unit or ''}"


# -----------------------------------------------------------------------------
def format_table(fmtstr: str, header: list[str], rows: list[list[str]], columns: int = 1) -> str:
    """
    DEPRECATED: Use `rich.table.Table` instead!

    Formats a list of rows into a table of multiple meta-columns based on the format string.
    Example for formatting an array of registers into a table with three meta-columns:

    ```py
    fmtstr = "{:%d}  {:>%d}  {:>%d}"
    header = ["NAME", "HEX VALUE", "INT VALUE"]
    rows = [[reg, hex(value), value] for reg, value in registers.items()]
    table = utils.format_table(fmtstr, header, rows, 3)
    ```

    :param fmtstr: A string describing the spacing between columns and their
                   alignment. Must have exactly as many entries as the header a
                   rows. Example: two columns, aligned right and left with a
                   brace formatter: `"{:>%d} ({:%d})"` The `%d` is replaced by
                   the max column width by this function.
    :param header: A list of names for the header row. If you specify more than
                   one column, the header will be duplicated.
    :param rows: a list of lists of entries in the table. Each entry will be
                 converted to `str` to count the maximal length of each column.
    :param columns: If a table is very long, the header can be duplicated to the
                    right side of the table to fill more screen space.
    """
    # duplicate and join the format string for each column
    split_horizontal = columns > 0
    columns = abs(columns)
    fmtstr = "      :      ".join([fmtstr] * columns)
    fmtcnt = fmtstr.count("%d")
    column_width = [0] * fmtcnt

    # Interleave the rows for the later chunking
    fill = [""] * (fmtcnt // columns)
    if split_horizontal:
        rows = [val for tup in zip(*chunks(rows, math.ceil(len(rows) / columns), fill)) for val in tup]
    # prepend the duplicated header before the rows
    if header is not None:
        rows = [header] * columns + rows
    # Group the individual rows into multiple columns per row
    rows = [sum(rs, []) for rs in chunks(rows, columns, fill)]

    # collect each line and compute the column width
    lines = []
    for row in rows:
        if len(row) != fmtcnt:
            raise ValueError("Each row have the same number of entries as the format string")
        line = [str(l) for l in row]
        lines.append(line)
        column_width = [max(w, len(l)) for w, l in zip(column_width, line)]

    # Format the format string with the column width first
    fmtstr = fmtstr % tuple(column_width)
    # Now format the actual lines with the formatted format string
    return "\n".join(fmtstr.format(*line).rstrip() for line in lines) + "\n"


# -----------------------------------------------------------------------------
class _Singleton(type):
    _instances = {}
    def __call__(cls, *args, **kwargs):
        if cls not in cls._instances:
            cls._instances[cls] = super(_Singleton, cls).__call__(*args, **kwargs)
        return cls._instances[cls]
