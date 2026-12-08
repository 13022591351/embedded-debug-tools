# PX4 / NuttX Hardware Debugger MCP Server (`emdbg.mcp`)

`emdbg.mcp` exposes `embedded-debug-tools` (`emdbg`) as a stateful [Model Context Protocol (MCP)](https://modelcontextprotocol.io/) server for AI coding agents (Antigravity `agy`, Claude Code, Cursor, Codex).

## Highlights

- **Universal Debug Probes & Built-in Coredump RSP**: First-class support for **ST-Link V3 / V2-1 / V2** (`stlink`), **DAPLink / CMSIS-DAP v1 & v2** (`daplink`), **SEGGER J-Link** (`jlink`), custom OpenOCD `.cfg` scripts, remote `gdbserver` endpoints, and offline `coredump*.txt` / PX4 `hardfault.log` replay (with a built-in zero-dependency pure-Python GDB RSP server when external `CrashDebug` is not installed).
- **Per-Client Session Isolation**: Concurrent MCP clients over Streamable HTTP, SSE, stdio, or in-process sessions receive isolated session managers and default targets, with automatic cleanup and hardware FPB breakpoint disarm on client disconnect.
- **Generic Mode by Default (`board="generic"`)**: Automatically detects the STM32 family (`STM32F427`, `STM32F765`, `STM32H723`, `STM32H743`, `STM32H745`, `STM32H753`, including dual-bank `FMUv6C`), PX4 source tree, and `_SEGGER_RTT` control block address directly from `.elf` symbols—no board configuration required to debug PX4 modules, uORB topics, or NuttX RTOS state.
- **Optional Board Overlay**: Pass `board="fmu-v5x"`, `board="fmu-v6x"`, `board="fmu-v6s"`, `board="fmu-v6c"`, or a path to PX4 `board_config.h` / `.px4board` (automatically merging sibling `nuttx-config/include/board.h`) when inspecting schematic GPIO pin names.
- **PX4, NuttX & Cortex-M7 Deep Introspection**:
  - Tasks, stack watermarks, open files (including `<socket>` / `<anon>` unnamed NuttX inodes), and semaphore priority-inheritance chains (`px4_tasks`).
  - Atomic sleeping-task stack unwinding with multi-frame `#0..#11` argument/local collection and positive register-restoration verification (`px4_task_backtrace`).
  - In-RAM `ConsoleBuffer` `dmesg` (`px4_dmesg`), `perf` counters, and single-cycle ARM `DWT->CYCCNT` (~2.08 ns @ 480 MHz) function/ISR/point-to-point hardware cycle profiling (`px4_perf`).
  - Hardware & system views (`px4_system_io`): `files`, `uorb` (in-memory C++ `uORB::DeviceMaster` topics, callbacks, and `decode_data=True` DWARF struct ring-buffer payload decoding), `wq` (in-memory C++ `px4::WorkQueue` threads, pending queue depths, active `WorkItem`, and non-destructive run rates/intervals), `params` (active PX4 runtime parameters from `user_config` / `runtime_defaults` / `px4::parameters`), `interrupts` (including direct `SCB->VTOR` zero-latency ISRs), `gpios`, `discover`, `cache_mpu` (Cortex-M7 I/D-Cache, ITCM/DTCM, ARMv7-M MPU regions), `dma` (STM32H7 & F4/F7 `DMA1`/`DMA2`/`BDMA`/`MDMA`/`DMAMUX`/`Ethernet_DMA` + D-Cache coherency audit), and `rtos` (`g_mmheap`, `g_intstackalloc` ISR stack watermark, `BASEPRI`/`PRIMASK`). CPU registers are available via `inspect_memory(include_registers=True)`.
  - Case-insensitive & prefix-tolerant CMSIS-SVD + ARMv7-M core peripheral (`SCB`, `MPU`, `CACHE`, `TCM`, `NVIC`, `SYSTICK`, `FPU`, `DWT`) bitfield decoder (`px4_peripheral_read`).
  - One-shot Cortex-M fault analysis (`SCB->CFSR/HFSR/DFSR/MMFAR/BFAR/ABFSR`) and safe SRAM coredump export (`px4_fault_analyze`).
- **GDB + NSH (USB CDC-ACM / UART / Ethernet Telnet) + RTT/SWO Co-Debugging**:
  - Coordinate NSH commands with GDB breakpoints (`nsh_command`), with automatic USB CDC prompt synchronization, pre-reset fd release, strict USB serial re-enumeration matching, quote-aware `;` splitting for `CONFIG_NSH_LINELEN`, background execution (`run_in_background=True`), and stateful TCP-fragmented Telnet `IAC` negotiation.
  - Non-blocking SEGGER RTT and ITM/SWO trace streaming (`trace_stream`), with fail-closed STM32H7 `PB3` (`JTDO/TRACESWO` vs `SPI6_SCK`) pin conflict protection.

## Available MCP Tools (23 Tools)

| Category | Tools |
|---|---|
| Discovery & Session | `probe_discover`, `session_connect`, `session_status`, `session_disconnect` |
| Target Execution & Flash | `target_flash`, `target_reset`, `target_halt`, `target_continue`, `target_step`, `breakpoint_manage` |
| Context, Memory & Raw GDB | `inspect_context`, `inspect_eval`, `inspect_memory`, `gdb_execute` |
| PX4 / NuttX / Cortex-M | `px4_tasks`, `px4_task_backtrace`, `px4_dmesg`, `px4_perf`, `px4_system_io`, `px4_peripheral_read`, `px4_fault_analyze` |
| NSH & Real-Time Streams | `nsh_command`, `trace_stream` |

## Installation & Quick Start

```bash
pip3 install -e ".[mcp]"
```

### Environment Self-Check

```bash
python3 -m emdbg.mcp --doctor
# or via installed console script:
emdbg-mcp --doctor
```

### Environment Variables (Optional)

| Variable | Purpose |
|---|---|
| `EmbeddedToolChain_DIR` | Root directory searched for bundled `arm-none-eabi-gdb-py3`, `openocd`, and `CrashDebug` binaries |
| `PX4_GDB_PY3` / `PX4_GDB` | Explicit path to `arm-none-eabi-gdb-py3` (or `gdb-multiarch` with Python 3) |
| `PX4_OPENOCD` | Explicit path to `openocd` binary (`>= 0.12.0` recommended) |
| `PX4_JLINK_GDB_SERVER` | Explicit path to `JLinkGDBServerCLExe` |
| `PX4_CRASHDEBUG_BINARY` | Optional explicit path to `CrashDebug` binary (when unset and absent from `PATH`, the built-in pure-Python Coredump RSP server is used automatically) |

### MCP Client Configuration (`mcp_config.json`)

```json
{
  "mcpServers": {
    "emdbg-px4": {
      "command": "/path/to/venv/bin/python",
      "args": ["-m", "emdbg.mcp"]
    }
  }
}
```
