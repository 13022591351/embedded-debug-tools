# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
from functools import cached_property
from . import utils
from .base import Base
from .device import Device
import logging
LOGGER = logging.getLogger(__name__)


class SystemLoad(Base):
    """
    PX4 system load monitor using the `cpuload.cpp` module inside PX4.
    Do not use this class directly, instead access the cpu load information via
    the `emdbg.debug.px4.task.all_tasks_as_table()` function.
    """
    def __init__(self, gdb):
        super().__init__(gdb)
        self._device = Device(gdb)
        self._system_load = self.lookup_global_symbol_ptr("system_load")
        self._monitor = self.lookup_static_symbol_ptr("cpuload_monitor_all_count")
        self._psl = None
        self.restart()

    def _running_tcb_addr(self) -> int:
        try:
            rtr = utils.lookup_global_symbol(self._gdb, "g_readytorun")
            if rtr is not None:
                head = rtr.value()["head"]
                return int(head)
        except Exception:
            pass
        return 0

    def _load(self):
        sl = self._system_load.dereference()
        now_us = Device(self._gdb).uptime
        running_tcb = self._running_tcb_addr()
        tasks = {"hrt": now_us, "start": int(sl["start_time"]), "tasks": {}}
        for task in utils.gdb_iter(sl["tasks"]):
            if not task["valid"]:
                continue
            tcb = int(task["tcb"])
            total = int(task["total_runtime"])
            # Include the currently executing task's un-flushed in-flight time slice
            # (`now_us - curr_start_time`) so it isn't dumped into the NEXT interval!
            if running_tcb and tcb == running_tcb:
                try:
                    curr_start = int(task["curr_start_time"])
                    if 0 < curr_start < now_us and (now_us - curr_start) < 30_000_000:
                        total += (now_us - curr_start)
                except Exception:
                    pass
            tasks["tasks"][tcb] = total
        return tasks

    def restart(self):
        """
        Enables the cpuload monitor in PX4 (on live targets only) and loads the first reference value.
        """
        if self._system_load is None:
            return
        import sys
        _px4_mod = sys.modules.get(__package__)
        is_offline = bool(getattr(_px4_mod, "_IS_OFFLINE", False))
        if not is_offline and self._monitor is not None:
            try:
                mon_deref = self._monitor.dereference()
                mon_val = int(utils.gdb_getfield(mon_deref, "_value", mon_deref))
                if mon_val == 0:
                    now_us = Device(self._gdb).uptime
                    self._gdb.execute("set cpuload_monitor_all_count = 1", to_string=True)
                    self._gdb.execute(f"set system_load.start_time = {now_us}", to_string=True)
                    tasks_arr = self._system_load.dereference()["tasks"]
                    start_idx, stop_idx = tasks_arr.type.range()
                    # Also reset slot 0 (`Idle_Task`) to the new `start_time` baseline!
                    for ii in range(max(0, start_idx), stop_idx + 1):
                        self._gdb.execute(f"set system_load.tasks[{ii}].total_runtime = 0", to_string=True)
                        cur_st = now_us if ii == 0 else 0
                        self._gdb.execute(f"set system_load.tasks[{ii}].curr_start_time = {cur_st}", to_string=True)
            except Exception as exc:
                LOGGER.debug(f"Skipping live cpuload monitor write: {exc}")
        self._psl = self._load()


    def stop(self):
        """Disables the cpuload monitor"""
        if self._monitor is None: return
        self._gdb.execute("set cpuload_monitor_all_count = 0")

    @cached_property
    def sample(self) -> tuple[int, int, dict[int, tuple[int, int]]]:
        """
        Samples the cpuload monitor and computes the difference to the last
        sample.
        :return: a tuple of (start time since enabled [µs], interval from last
                 sample [µs], tasks dict[tcb [ptr] -> (total runtime [µs], difference
                 from last sample [µs])]).
        """
        if self._system_load is None or not self._system_load["initialized"]:
            return (0, 0, {})

        sl = self._load()
        # If target rebooted / reset (`hrt` went backwards or `start_time` changed), reset baseline!
        if (
            self._psl is None
            or sl["hrt"] < self._psl["hrt"]
            or sl["start"] != self._psl["start"]
            or any(total < self._psl["tasks"].get(tcb, 0) for tcb, total in sl["tasks"].items())
        ):
            self.restart()
            sl = self._load()

        # compute the delta running times
        sample = {}
        for tcb, total in sl["tasks"].items():
            ptotal = self._psl["tasks"].get(tcb, total)
            sample[tcb] = (total, max(0, total - ptotal))
        interval = max(0, sl["hrt"] - self._psl["hrt"])
        # remember the new system load as previous load
        self._psl = sl
        return (sl["start"], interval, sample)


_SYSTEM_LOAD = None
def system_load(gdb):
    """
    :return: The SystemLoad singleton object.
    """
    global _SYSTEM_LOAD
    if _SYSTEM_LOAD is None:
        _SYSTEM_LOAD = SystemLoad(gdb)
    return _SYSTEM_LOAD


def restart_system_load_monitor(gdb):
    """
    Starts the system load monitor if not started, else resets the sample
    interval to right now.
    """
    system_load(gdb).sample
    system_load(gdb).restart()
