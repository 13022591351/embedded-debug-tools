# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

from __future__ import annotations
from .base import Base
from .utils import gdb_len


class UartBuffer(Base):
    """
    Pretty Printing UART buffers
    """

    def __init__(self, gdb, buf_ptr: "gdb.Value"):
        super().__init__(gdb)
        self._buf = buf_ptr

    def children(self) -> Iterator[tuple[str, Any]]:
        size, head, tail = int(self._buf['size']), int(self._buf['head']), int(self._buf['tail'])
        if size <= 0 or not (0 <= head < size and 0 <= tail < size):
            yield ("sem", self._buf['sem'])
            yield ("size", size)
            yield ("buffer", self._buf['buffer'])
            yield ("tail -> head", f"{tail} -> {head}: <invalid indices for size {size}>")
            return
        used = head - tail if (tail <= head) else size - tail + head
        free = size - used
        yield ("sem", self._buf['sem'])
        yield ("size", size)
        yield ("buffer", self._buf['buffer'])
        yield ("tail -> head", f"{tail} -> {head}: {used} used, {free} free")
        if used:
            # In NuttX `struct uart_buffer_s`, `buffer` is a `char *` pointer (NOT an inline array!)
            buf_field = self._buf['buffer']
            if buf_field.type.strip_typedefs().code == buf_field.type.pointer().code:
                ptr = int(buf_field)
            else:
                ptr = int(buf_field.address)
            if ptr == 0:
                return
            if tail < head:
                memories = [self.read_memory(ptr + tail, used)]
            else:
                memories = [self.read_memory(ptr + tail, size - tail),
                            self.read_memory(ptr, head)]
            content = "".join(chr(v) if (32 <= v < 127) else f"\\{v:02x}"
                              for memory in memories
                              for v in memory.tobytes())
            yield ("content", content)


class ConsoleBuffer(Base):
    """
    Pretty Printing Console buffers
    """
    def __init__(self, gdb, buf_ptr: "gdb.Value"):
        super().__init__(gdb)
        self._buf = buf_ptr

    def to_string(self) -> str:
        ptr = int(self._buf['_buffer'].address)
        size = gdb_len(self._buf['_buffer'])
        head, tail = int(self._buf['_tail']), int(self._buf['_head'])
        if size <= 0 or not (0 <= head < size and 0 <= tail < size):
            return f"ConsoleBuffer(<invalid indices head={head}, tail={tail}, size={size}>)"
        used = head - tail if (tail <= head) else size - tail + head
        header = f"ConsoleBuffer({used}B/{size}B: "
        if tail <= head: header += f"[{tail} -> {head}]) =\n"
        else: header += f"{head}] <- [{tail}) =\n"
        if used:
            if tail <= head:
                memories = [self.read_memory(ptr + tail, used)]
            else:
                memories = [self.read_memory(ptr + tail, size - tail),
                            self.read_memory(ptr, head)]
            raw_bytes = b"".join(bytes(memory.tobytes()) for memory in memories)
            header += raw_bytes.decode("utf-8", errors="replace")
        return header
