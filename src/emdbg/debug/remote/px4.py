# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

import gdb, argparse, shlex, re, traceback, functools
from collections import defaultdict
from pathlib import Path
from rich.console import Console
# The import is relative only to the emdbg/debug folder, so that we do not pull
# in any other dependencies
import px4

_CONSOLE = Console(force_terminal=True, width=200)

def report_exception(f):
    @functools.wraps(f)
    def inner(*args, **kwargs):
        try:
            return f(*args, **kwargs)
        except gdb.GdbError:
            raise
        except SystemExit:
            # argparse `-h` / parse error inside GDB command
            raise gdb.GdbError(f"Invalid arguments for {f.__qualname__}")
        except Exception as exc:
            raise gdb.GdbError(f"{type(exc).__name__}: {exc}")
    return inner


# Wrap functionality into user commands
class PX4_Discover(gdb.Command):
    """
    Find out what device we are connected to.
    """
    def __init__(self):
        super().__init__("px4_discover", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        _CONSOLE.print(px4.discover_device(gdb, px4._TARGET))


class PX4_Tasks(gdb.Command):
    """
    Print a table of all NuttX tasks and their current state.
    """
    def __init__(self):
        super().__init__("px4_tasks", gdb.COMMAND_USER)
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("-f", "--files", default=False, action="store_true",
                                 help="Print the names of the open files.")

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        table, output = px4.all_tasks_as_table(gdb, with_file_names=args.files)
        if table is not None:
            _CONSOLE.print(table)
            print(output)
        else:
            print("No tasks found!")


class PX4_Files(gdb.Command):
    """
    Print a table of all open files and who is holding them.
    """
    def __init__(self):
        super().__init__("px4_files", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        table = px4.all_files_as_table(gdb)
        if table is not None:
            _CONSOLE.print(table)
        else:
            print("No tasks found!")


class PX4_Dmesg(gdb.Command):
    """
    Print the dmesg buffer.
    """
    def __init__(self):
        super().__init__("px4_dmesg", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        gdb.execute("print g_console_buffer")


class PX4_Perf(gdb.Command):
    """
    Print the perf counters.
    """
    def __init__(self):
        super().__init__("px4_perf", gdb.COMMAND_USER)
        self.header = ["pointer", "name", "events", "elapsed", "average", "least", "most", "rms", "interval", "first", "last"]
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("name", help="Regex filter for perf counter names.", nargs='?')
        self.parser.add_argument("-s", "--sort", help="Column name to sort the table by.",
                                 choices=self.header)

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        def _perf_filter(pc):
            if args.name is not None and not re.search(args.name, pc.name):
                return False
            return True
        attr = args.sort
        def _sort_key(pc):
            if attr == "pointer":
                return (0, int(pc._perf), pc.name)
            if attr == "name":
                return (0, pc.name, "")
            value = getattr(pc, attr)
            if value is None:
                return (1, 0.0, pc.name)
            return (0, -float(value), pc.name)

        table = px4.all_perf_counters_as_table(gdb, _perf_filter,
                        None if args.sort is None else _sort_key)

        if table is not None:
            _CONSOLE.print(table)
        else:
            print("No perf counters found!")


class PX4_Registers(gdb.Command):
    """
    Print a table of all Cortex-M registers.
    Optional argument is number of columns.
    """
    def __init__(self):
        super().__init__("px4_registers", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        _CONSOLE.print(px4.all_registers_as_table(gdb, int(argument or 3)))


class PX4_Interrupts(gdb.Command):
    """
    Print a table of all registered NuttX interrupts.
    EPA = Enabled/Pending/Active, P = (Shifted) Priority
    Optional argument is number of columns.
    """
    def __init__(self):
        super().__init__("px4_interrupts", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        _CONSOLE.print(px4.vector_table_as_table(gdb, int(argument or 1)))


class PX4_Gpios(gdb.Command):
    """
    Print a table of all GPIOs, their configuration and their FMU specific names.
    You can sort the table with the `-s COLUMN` option and filter it by pin name

    """
    def __init__(self):
        super().__init__("px4_gpios", gdb.COMMAND_USER)
        self.header = ["pin", "config", "in", "out", "af", "name", "function"]
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("-f", "--filter", help="Regex filter for FMU names.")
        self.parser.add_argument("-ff", "--function-filter", help="Regex filter for FMU functions.")
        self.parser.add_argument("-pf", "--pin-filter", help="Regex filter for GPIO pin names.")
        self.parser.add_argument("-s", "--sort", help="Column name to sort the table by.",
                                 choices=self.header)
        self.parser.add_argument("-c", "--columns", type=int, default=2,
                                 help="Number of columns to print.")

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        pinout = px4.pinout(gdb, px4._TARGET)
        columns = args.columns
        if args.pin_filter or args.filter or args.function_filter:
            columns = 1
        def pin_filter(row):
            if args.pin_filter is not None and not re.search(args.pin_filter, row[0]):
                return False
            if len(row) > 5:
                if args.filter is not None and not re.search(args.filter, row[5]):
                    return False
                if args.function_filter is not None and not re.search(args.function_filter, row[6]):
                    return False
            return True
        sort_by = self.header.index(args.sort) if args.sort is not None else None
        _CONSOLE.print(px4.all_gpios_as_table(gdb, pinout, pin_filter, sort_by, columns))


class PX4_Backtrace(gdb.Command):
    """
    Print a backtrace of the current frame.
    This works like `backtrace`, except it doesn't fail internal GDB assertions.
    """
    def __init__(self):
        super().__init__("px4_backtrace", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        print(px4.backtrace(gdb))


class PX4_Switch_Task(gdb.Command):
    """
    Switch to a task PID to inspect the task.
    """
    def __init__(self):
        super().__init__("px4_switch_task", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        pid = int(argument, 0) if argument else -1
        px4.task_switch(gdb, pid)


class PX4_Relative_Breakpoint(gdb.Command):
    """
    Finds the absolute location of a relative line number offset and then sets
    a breakpoint on that location. Backslashes in the regex pattern are preserved.

    Location format: `file:function:+offset` or `file:function:regex`.
    """
    def __init__(self):
        super().__init__("px4_rbreak", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        location = px4.utils.gdb_relative_location(gdb, argument)
        gdb.execute(f"break {location}")


class PX4_Coredump(gdb.Command):
    """
    Dump the volatile memories and registers.
    Optional argument is the filename.
    """
    def __init__(self):
        super().__init__("px4_coredump", gdb.COMMAND_USER)
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("--memory", action="append",
                                 help="Memory range in `start:size` format.")
        self.parser.add_argument("--flash", action="store_true", default=False,
                                 help="Also dump the non-volatile memory.")
        self.parser.add_argument("--peripherals", action="store_true", default=False,
                                 help="Also dump all SVD peripheral registers (WARNING: drains live UART/SPI/SDMMC FIFOs).")
        self.parser.add_argument("--file",
                                 help="Coredump filename, defaults to `coredump_{datetime}.txt`.")

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        memories = None
        if args.memory:
            memories = [[int(h, 0) for h in m.split(":")] for m in args.memory]
        px4.coredump(gdb, memories, args.flash, args.file, with_peripherals=args.peripherals)


class PX4_Watch_Peripheral(gdb.Command):
    """
    Visualize the differences in peripheral registers on every GDB stop event.
    """
    def __init__(self, filename):
        super().__init__("px4_pwatch", gdb.COMMAND_USER)
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("name", nargs="*",
                                 help="One or more peripheral or peripheral register names: PER or PER.REG .")
        self.parser.add_argument("--add", "-a", action="store_true", default=False,
                                 help="Add these peripherals.")
        self.parser.add_argument("--remove", "-r", action="store_true", default=False,
                                 help="Remove these peripherals.")
        self.parser.add_argument("--reset", "-R", action="store_true", default=False,
                                 help="Reset watcher to peripheral reset values.")
        self.parser.add_argument("--quiet", "-q", action="store_true", default=False,
                                 help="Stop automatically reporting.")
        self.parser.add_argument("--loud", "-l", action="store_true", default=False,
                                 help="Automatically report on GDB stop event.")
        self.parser.add_argument("--all", "-x", action="store_true", default=False,
                                 help="Show all logged changes.")
        self.parser.add_argument("--watch-write", "-ww", action="store_true", default=False,
                                 help="Add a write watchpoint on registers.")
        self.parser.add_argument("--watch-read", "-wr", action="store_true", default=False,
                                 help="Add a read watchpoint on registers.")
        self.do_report = True
        self.last_report = {}
        self.all_report = {}
        self.watchpoints = {}
        self.svd = None
        if filename is None:
            try:
                filename = px4.device.Device(gdb)._SVD_FILE
            except Exception:
                filename = None
        if filename is not None:
            self.svd = px4.PeripheralWatcher(gdb, filename)
        gdb.events.stop.connect(self.on_stop)

    def _ensure_svd(self):
        if self.svd is None:
            fname = px4._SVD_FILE
            if fname is None:
                try:
                    fname = px4.device.Device(gdb)._SVD_FILE
                except Exception:
                    fname = None
            if fname is not None:
                self.svd = px4.PeripheralWatcher(gdb, fname)
        if self.svd is None:
            raise gdb.GdbError("No CMSIS-SVD file loaded for this MCU.")
        return self.svd

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        self._ensure_svd()
        if args.add:
            for name in args.name:
                report = self.svd.watch(name)
                if args.loud: print(report)
                arange = self.svd.address(name).values()
                amin, amax = min(a[0] for a in arange), max(a[1] for a in arange)
                match (args.watch_read, args.watch_write):
                    case (False, False): command = None
                    case (True,  False): command = "rwatch"
                    case (False, True):  command = "watch"
                    case (True,  True):  command = "awatch"
                if command:
                    ceil2 = 1 << (amax - amin - 1).bit_length()
                    command = f"{command} *(uint8_t[{ceil2}]*){hex(amin)}"
                    print(command)
                    output = gdb.execute(command, to_string=True)
                    print(output)
                    if match := re.search(r"watchpoint\s+(\d+):", output, re.IGNORECASE):
                        self.watchpoints[name] = int(match.group(1))
        elif args.remove:
            for name in args.name:
                self.svd.unwatch(name)
                if name in list(self.watchpoints.keys()):
                    gdb.execute(f"delete {self.watchpoints.pop(name)}")
            if not args.name:
                self.svd.unwatch()
                for name in list(self.watchpoints.keys()):
                    gdb.execute(f"delete {self.watchpoints.pop(name)}")
        elif args.reset:
            for name in args.name:
                self.svd.reset(name)
            if not args.name:
                self.svd.reset()
        elif args.quiet:
            self.do_report = False
        elif args.loud:
            self.do_report = True
        else:
            for name in (args.name or [None]):
                print(self.report(name, args.all))

    @report_exception
    def report(self, name=None, show_all=False):
        report_map = self.all_report if show_all else self.last_report
        output = []
        if name is not None:
            for register in sorted(self.svd._find(name), key=lambda r: r[1].address_offset):
                if report := report_map.get(register, ""):
                    output.append(report)
        else:
            peripherals = defaultdict(list)
            for register in report_map:
                peripherals[register[0]].append(register)
            for peripheral in sorted(peripherals, key=lambda p: p.base_address):
                if report := self.report(peripherals[peripheral], show_all):
                    output.append(f"Differences for {peripheral.name}:")
                    output.append(report)
        return "\n".join(output)

    @report_exception
    def on_stop(self, event):
        if self.svd is None:
            return
        self.last_report = {}
        for reg in self.svd._watched:
            if report := self.svd.report(reg):
                self.last_report[reg] = report
                self.all_report[reg] = report
        if self.do_report:
            print(self.report())
        self.svd.update()


class PX4_Show_Peripheral(gdb.Command):
    """
    Show the value and descriptions of one peripheral and optional register.
    Supports both STM32 SVD peripherals (case-insensitive & prefix-tolerant) AND
    ARMv7-M core peripherals (`MPU`, `SCB`, `CACHE`, `TCM`, `NVIC`, `SYSTICK`, `FPU`, `DWT`).
    Note: Reading data registers (e.g. `RDR`/`DR`) may have hardware read side-effects!
    """
    def __init__(self, filename):
        super().__init__("px4_pshow", gdb.COMMAND_USER)
        if filename is None:
            try:
                filename = px4.device.Device(gdb)._SVD_FILE
            except Exception:
                filename = None
        if filename is not None:
            q_fn = str(filename).replace("\\", "\\\\").replace('"', '\\"')
            gdb.execute(f'arm loadfile st "{q_fn}"')

    @report_exception
    def invoke(self, argument, from_tty):
        tokens = shlex.split(argument)
        if not tokens:
            raise gdb.GdbError("Usage: px4_pshow <PERIPHERAL> [REGISTER]")
        req_periph = tokens[0]
        req_reg = tokens[1] if len(tokens) > 1 else None

        # 1. ARMv7-M Core Peripherals (not present in ST's vendor SVD files!)
        core_out = px4.core_peripheral_report(gdb, req_periph, req_reg)
        if core_out is not None:
            print(core_out)
            return

        # 2. Case-insensitive, alias-aware & prefix-tolerant SVD lookup
        import arm_gdb.svd as _arm_svd
        svd_dev = _arm_svd.devices.get("st")
        if svd_dev is None:
            fallback_svd = px4._SVD_FILE or px4.device.Device(gdb)._SVD_FILE
            if fallback_svd is not None:
                q_fn = str(fallback_svd).replace("\\", "\\\\").replace('"', '\\"')
                gdb.execute(f'arm loadfile st "{q_fn}"')
                svd_dev = _arm_svd.devices.get("st")
        if svd_dev is None:
            raise gdb.GdbError(
                "No CMSIS-SVD file loaded for this MCU. Core peripherals (SCB, MPU, CACHE, TCM, "
                "NVIC, SYSTICK, FPU, DWT) remain available, or pass `svd_file` explicitly."
            )

        matched_periph = px4.match_svd_peripheral(svd_dev, req_periph)
        if matched_periph is None:
            cands = px4.suggest_svd_peripherals(svd_dev, req_periph)
            hint = f" Did you mean: {', '.join(cands)}?" if cands else ""
            raise gdb.GdbError(
                f"Unknown peripheral '{req_periph}'.{hint} "
                "(Core peripherals also supported: SCB, MPU, CACHE, TCM, NVIC, SYSTICK, FPU, DWT)"
            )

        # Ensure inherited register widths are populated before `arm inspect` reads them
        dev_bits = getattr(svd_dev, "size", None) or 32
        per_bits = getattr(matched_periph, "size", None) or dev_bits
        for r in (matched_periph.registers or []):
            if getattr(r, "size", None) is None:
                r.size = per_bits or 32

        if req_reg:
            matched_reg = px4.match_svd_register(matched_periph, req_reg)
            if matched_reg is None:
                avail = ", ".join(r.name for r in (matched_periph.registers or [])[:40])
                raise gdb.GdbError(
                    f"Unknown register '{req_reg}' in peripheral '{matched_periph.name}'. "
                    f"Available registers: {avail}"
                )
            gdb.execute(f"arm inspect /hab st {matched_periph.name} {matched_reg.name}")
        else:
            gdb.execute(f"arm inspect /hab st {matched_periph.name}")


class PX4_Cache_Mpu(gdb.Command):
    """Inspect Cortex-M7 I/D-Cache, ITCM/DTCM, and ARMv7-M MPU regions."""
    def __init__(self):
        super().__init__("px4_cache_mpu", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        sum_tbl, mpu_tbl, footer = px4.cache_mpu_report(gdb)
        _CONSOLE.print(sum_tbl)
        _CONSOLE.print(mpu_tbl)
        print(footer)


class PX4_Dma(gdb.Command):
    """Inspect active STM32 DMA1/DMA2/BDMA/MDMA/DMAMUX/Ethernet_DMA channels & D-Cache coherency."""
    def __init__(self):
        super().__init__("px4_dma", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        tbl, summary = px4.dma_report(gdb)
        _CONSOLE.print(tbl)
        print(summary)


class PX4_Rtos(gdb.Command):
    """Inspect NuttX g_mmheap fragmentation, g_intstackalloc ISR stack, and Cortex-M BASEPRI/PRIMASK."""
    def __init__(self):
        super().__init__("px4_rtos", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        _CONSOLE.print(px4.rtos_report(gdb))


class PX4_Uorb(gdb.Command):
    """Inspect C++ uORB::DeviceMaster topic nodes, callbacks, and optional decoded ring-buffer payloads."""
    def __init__(self):
        super().__init__("px4_uorb", gdb.COMMAND_USER)
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("filter", nargs="?", default=None, help="Optional regex filter for topic/callback names.")
        self.parser.add_argument("-d", "--decode", action="store_true", default=False,
                                 help="Decode latest uORB message struct payload(s) using DWARF types.")
        self.parser.add_argument("-n", "--samples", type=int, default=1,
                                 help="Number of recent ring-buffer samples to decode when `--decode` is set.")

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        tbl, summary = px4.uorb_report(
            gdb,
            topic_filter=args.filter,
            decode_data=args.decode,
            max_samples=args.samples,
        )
        if tbl is not None:
            _CONSOLE.print(tbl)
        print(summary)


class PX4_WorkQueue(gdb.Command):
    """Inspect C++ px4::WorkQueue threads, pending queue depths, and attached WorkItem rates/intervals."""
    def __init__(self):
        super().__init__("px4_wq", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        tokens = shlex.split(argument)
        filt = tokens[0] if tokens else None
        tbl, summary = px4.work_queue_report(gdb, wq_filter=filt)
        if tbl is not None:
            _CONSOLE.print(tbl)
        print(summary)


class PX4_Params(gdb.Command):
    """Inspect active PX4 runtime parameters (`user_config`, `runtime_defaults`, and `px4::parameters`)."""
    def __init__(self):
        super().__init__("px4_params", gdb.COMMAND_USER)
        self.parser = argparse.ArgumentParser(self.__doc__)
        self.parser.add_argument("filter", nargs="?", default=None, help="Optional regex filter (e.g. 'SER_|EKF2_').")
        self.parser.add_argument("-a", "--all", action="store_true", default=False,
                                 help="Include unmodified firmware default parameters even without a regex filter.")

    @report_exception
    def invoke(self, argument, from_tty):
        args = self.parser.parse_args(shlex.split(argument))
        tbl, summary = px4.params_report(gdb, param_filter=args.filter, include_defaults=args.all)
        if tbl is not None:
            _CONSOLE.print(tbl)
        print(summary)


# Instantiate all user commands
PX4_Discover()
PX4_Tasks()
PX4_Files()
PX4_Dmesg()
PX4_Perf()
PX4_Registers()
PX4_Interrupts()
PX4_Gpios()
PX4_Switch_Task()
PX4_Relative_Breakpoint()
PX4_Backtrace()
PX4_Coredump()
_P_WATCH_INSTANCE = PX4_Watch_Peripheral(px4._SVD_FILE)
PX4_Show_Peripheral(px4._SVD_FILE)
PX4_Cache_Mpu()
PX4_Dma()
PX4_Rtos()
PX4_Uorb()
PX4_WorkQueue()
PX4_Params()


# Functions for use in GDB scripts
class PX4_Relative_Location(gdb.Function):
    """
    Finds the absolute location of a relative line number offset.
    Note that backslashes in the regex must be double escaped!!!
    """
    def __init__(self):
        super().__init__("px4_rloc")

    @report_exception
    def invoke(self, location):
        return px4.utils.gdb_relative_location(gdb, location.string())


class PX4_IsValid(gdb.Function):
    """Is a variable valid? = not <optimized out> and not <unavailable>."""
    def __init__(self):
        super().__init__("px4_valid")

    def invoke(self, var):
        if var.is_optimized_out:
            return 0
        descr = str(var)
        if descr in ["<optimized out>", "<unavailable>"]:
            return 0
        else:
            return 1


class PX4_UptimeUs(gdb.Function):
    """Returns current PX4 HRT uptime in microseconds across any STM32 HRT timer (`TIM1..TIM17`)."""
    def __init__(self):
        super().__init__("px4_uptime_us")

    def invoke(self):
        try:
            return int(px4.Device(gdb).uptime)
        except Exception:
            return 0


# Instantiate all user functions
PX4_Relative_Location()
PX4_IsValid()
PX4_UptimeUs()


# Internal development helpers
class PX4_Reload(gdb.Command):
    """
    Reloads the px4 module internally. This can have unwanted side-effects!
    """
    def __init__(self):
        super().__init__("px4_reload", gdb.COMMAND_USER)

    @report_exception
    def invoke(self, argument, from_tty):
        px4.utils._Singleton._instances = {}
        import importlib
        # importlib.reload(px4)
        importlib.reload(px4.base)
        importlib.reload(px4.device)
        importlib.reload(px4.data)
        importlib.reload(px4.semaphore)
        importlib.reload(px4.buffer)
        importlib.reload(px4.perf)
        importlib.reload(px4.svd)
        importlib.reload(px4.cortex_m)
        importlib.reload(px4.uorb)
        importlib.reload(px4.params)
        importlib.reload(px4.system_load)
        importlib.reload(px4.task)
        importlib.reload(px4.utils)
        gdb.events.stop.disconnect(_P_WATCH_INSTANCE.on_stop)
        gdb.execute(f"source {Path(__file__).resolve()}")

# Instantiate all internal commands
PX4_Reload()

# Pretty Printers
def _px4_pretty_printer(val):
    stype = str(val.type)
    if stype == "sem_t" or stype == "struct sem_s":
        return px4.Semaphore(gdb, val)
    if stype == "struct uart_buffer_s":
        return px4.UartBuffer(gdb, val)
    if stype == "ConsoleBuffer" or stype == "class ConsoleBuffer":
        return px4.ConsoleBuffer(gdb, val)
    return None
gdb.pretty_printers[:] = [
    p for p in gdb.pretty_printers if getattr(p, "__name__", "") != "_px4_pretty_printer"
]
gdb.pretty_printers.append(_px4_pretty_printer)
