# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
from functools import cached_property
from dataclasses import dataclass
from . import utils
from .base import Base


class Semaphore(Base):
    """
    Accessor for a NuttX semaphore
    """

    @dataclass
    class Holder:
        task: "emdbg.debug.px4.task.Task"
        """The task this holder belongs to"""
        count: int
        """How many times the task is holding this semaphore"""

    def __init__(self, gdb, sem_ptr: "gdb.Value"):
        super().__init__(gdb)
        t = sem_ptr.type.strip_typedefs()
        self._unreadable = False
        try:
            if t.code == t.pointer().code:
                if int(sem_ptr) == 0:
                    self._unreadable = True
                    self._sem = None
                    self.count = 0
                    return
                self._sem = sem_ptr.dereference()
            else:
                self._sem = sem_ptr
            self.count: int = int(self._sem["semcount"])
        except Exception:
            self._unreadable = True
            self._sem = None
            self.count = 0
        """Semaphore count, positive if available, 0 if taken, negative if tasks are waiting"""

    @cached_property
    def flags(self) -> int:
        """:return: The flags field of the semaphore"""
        if self._unreadable or self._sem is None:
            return 0b1
        try:
            return int(utils.gdb_getfield(self._sem, "flags", 0b1))
        except Exception:
            return 0b1

    @cached_property
    def holders(self) -> list[Holder]:
        """:return: a list of semaphore holders"""
        if self._unreadable or self._sem is None:
            return []
        from .task import Task

        holders: list[Semaphore.Holder] = []
        try:
            # CONFIG_SEM_PREALLOCHOLDERS == 0 (`holder` is inline `struct semholder_s[2]` or single struct)
            holder_field = utils.gdb_getfield(self._sem, "holder")
            if holder_field is not None:
                ht = holder_field.type.strip_typedefs()
                entries = list(utils.gdb_iter(holder_field)) if ht.code == 2 else [holder_field]
                for sh in entries:
                    htcb = utils.gdb_getfield(sh, "htcb")
                    if htcb is not None and int(htcb) not in (0, 0xFEEDC0DE):
                        holders.append(self.Holder(Task(self._gdb, htcb), int(sh["counts"])))
                return holders

            # CONFIG_SEM_PREALLOCHOLDERS > 0 (`hhead` linked list)
            holder = utils.gdb_getfield(self._sem, "hhead")
            seen: set[int] = set()
            while holder:
                h_addr = int(holder)
                if h_addr in (0, 0xFEEDC0DE) or h_addr in seen or len(seen) >= 64:
                    break
                seen.add(h_addr)
                htcb = holder["htcb"]
                if int(htcb) not in (0, 0xFEEDC0DE):
                    holders.append(self.Holder(Task(self._gdb, htcb), int(holder["counts"])))
                holder = holder["flink"]
        except Exception:
            pass
        return holders

    @property
    def has_priority_inheritance(self) -> bool:
        """:return: `True` if the semaphore supports priority inheritance"""
        return not (self.flags & 0b1)

    def to_string(self) -> str:
        if self._unreadable:
            return "<unreadable>"
        sc = self.count
        state = "taken" if sc <= 0 else "available"
        ostr = f"{state} ({sc}{'i' if self.has_priority_inheritance else ''})"
        if hstr := [f"{h.count}x {h.task.name}" for h in self.holders]:
            ostr += f" holders: {', '.join(hstr)}"
        return ostr
