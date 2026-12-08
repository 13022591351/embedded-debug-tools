---
name: px4-debug
description: >-
  Hardware and offline debugging workflow for PX4 Autopilot and NuttX RTOS on STM32 / ARM Cortex-M
  via the `emdbg-px4` MCP server (supporting ST-Link V3/V2, DAPLink/CMSIS-DAP, J-Link, USB CDC-ACM
  and Ethernet Telnet NSH, SEGGER RTT/SWO, and CrashDebug coredumps). Triggers on: "debug PX4",
  "connect flight controller", "ST-Link", "DAPLink", "CMSIS-DAP", "J-Link", "HardFault",
  "breakpoint", "px4_tasks", "NuttX task stack", "flash firmware", "RTT log", "SWO trace",
  "NSH console", "DMA coherency", "MPU", "coredump".
---

# PX4 / NuttX Hardware & System Debugging Workflow (`emdbg-px4`)

Use the `emdbg-px4` MCP tools to inspect, control, flash, and diagnose PX4 Autopilot and NuttX firmware on live hardware or offline coredumps.

## 1. Safety & Session Isolation
- **Bench Only for Intrusive Actions**: Halting the MCU stops real-time control loops. Ensure propellers are removed before calling `target_halt`, `target_step`, `breakpoint_manage`, `target_reset`, or `target_flash`.
- **Non-Intrusive Live Attach**: When attaching to a running flight controller to inspect health (`px4_tasks`, `px4_dmesg`, `px4_perf`, `px4_system_io`), pass `halt_on_connect=False` in `session_connect`. Read-only inspection tools automatically take a brief `auto_interrupt` snapshot and resume execution.
- **Per-Client Session Isolation**: Hardware sessions and default session IDs are isolated per MCP client connection (`mcp-session-id` / client connection scope) and automatically cleaned up (including hardware FPB breakpoint disarm) on client disconnect.
- **Non-Readonly Tool Annotations**: `inspect_eval` (arbitrary GDB expressions), `inspect_memory` (`write_uint32`), `px4_fault_analyze` (`export_coredump_path`), and `px4_perf` (`DWT->CYCCNT` control & temporary hardware breakpoints) are marked non-readonly (`read_only_hint=False`).

## 2. Generic Mode vs Board Overlay (Crucial Rule)
- **Default to `board="generic"`**:
  - Upper-layer PX4 modules (`commander`, `ekf2`, `mc_rate_control`, `mavlink`, `uxrce_dds_client`), uORB topics, NuttX tasks/stacks/semaphores, `px4_dmesg`, `px4_perf`, CPU registers, ARMv7-M core peripherals, SVD peripherals (`px4_peripheral_read`), NSH, and RTT are **100% board-agnostic**.
  - Pass `elf="/path/to/px4_firmware.elf"` to `session_connect`. `emdbg-px4` automatically detects the STM32 family (`stm32h743`, `stm32h745`, `stm32h753`, `stm32h723`, `stm32f765`, `stm32f427`, etc., including dual-bank `fmu-v6c` -> `stm32h743`), PX4 source tree, and `_SEGGER_RTT` control block address from ELF symbols.
- **When to specify `board`**:
  - Only pass `board="fmu-v5x"`, `board="fmu-v6x"`, `board="fmu-v6s"`, `board="fmu-v6c"`, or a custom board path (`board="/path/to/board_config.h"` or `board="/path/to/board.px4board"`, which automatically merges sibling `nuttx-config/include/board.h`) when inspecting schematic GPIO pin names via `px4_system_io(view="gpios")`.

## 3. Standard Workflows

### A. Probe Discovery, Connection & NSH (USB CDC-ACM, UART, or Ethernet Telnet)
1. Call `probe_discover()` to list plugged-in debug probes (`stlink` for ST-Link V3/V2, `daplink` for CMSIS-DAP v1/v2, `jlink`) and serial ports (`/dev/ttyACM*`, `/dev/serial/by-id/*`).
2. Call `session_connect(probe="auto", serial=..., elf="/path/to/build/.../*.elf", board="generic", nsh_port=..., halt_on_connect=False)`:
   - When `probe="auto"` is combined with `serial`, discovery filters by that probe serial number first before selecting the backend.
   - `session_connect` deterministically verifies the GDB target stack (`maint print target-stack`) and `continue_nowait()` state before reporting success.
   - `nsh_port` accepts **either** a serial device (`"/dev/ttyACM0"`) **or** an Ethernet NuttX `telnetd` host/URL (`"192.168.1.100"` / `"telnet://192.168.1.100:23"`). If `nsh_port` is temporarily unreachable during `session_connect`, the SWD session is preserved and NSH lazily reconnects on the next `nsh_command`.
   - **USB CDC-ACM Resilience**: Automatically drains initial ModemManager/banner bytes, strips echoed prompts, closes target USB CDC file descriptors *before* `target_flash` / `target_reset` to prevent `/dev/ttyACMx` numbering drift, and strictly matches the original USB serial / `by-id` identity upon re-enumeration (never substituting another attached board of the same VID:PID). Explicitly passing a different `port` switches to the new port cleanly.
   - **Compound, Reboot & Long-Running NSH Commands**:
     - Long `;`-chained commands exceeding NuttX `CONFIG_NSH_LINELEN` are split at top-level `;` (respecting quotes and escapes); if an intermediate subcommand times out, remaining subcommands are queued in `pending_subcommands` and automatically resumed via `nsh_command(command=None)`.
     - `reboot` / `reboot -b` / `shutdown` commands return promptly once reboot is triggered instead of waiting for a prompt that never arrives.
     - Silent ports without `nshterm` or binary MAVLink ports return `no_nsh_response=True, still_running=False`.
     - For long-running commands (>10s) in an active session, pass `run_in_background=True` and poll incremental output via `nsh_command(command=None, timeout=30)`.
   - **Standalone NSH (No SWD Session)**: One-shot synchronous commands are supported via `nsh_command(port="192.168.1.100", command="dmesg")` (`run_in_background=True` and `command=None` require an active session).
   - For custom OpenOCD configurations (e.g. dual-core STM32H745), pass `custom_cfg="/path/to/openocd.cfg"`.

### B. Co-Debugging PX4 Modules with GDB + NSH
1. Set a breakpoint on a function, C++ method, watchpoint, or line-edit-resilient relative location:
   - `breakpoint_manage(action="add", location="Commander::run")` (supports `temporary=True` -> `tbreak`/`thbreak` and `hardware=True` -> `hbreak`/`thbreak`)
   - `breakpoint_manage(action="add_relative", location="Commander.cpp:Commander::run:handle_command")`
   - Conditional breakpoints/watchpoints automatically roll back and delete the newly created breakpoint if GDB rejects `condition`.
2. Trigger the code path from NSH and catch the breakpoint in one call:
   - `nsh_command(command="commander takeoff", wait_for_breakpoint_timeout=5.0)`
3. Inspect stack frames, local variables, C++ expressions, and disassembly:
   - `inspect_context(frame=0)` (always explicitly selects and validates the requested frame)
   - `inspect_eval(expression="gnss::GNSS::_instances[0]")` and `inspect_memory(address_or_expr="px4::WorkQueue::Run", unit="i", count=8)` (both automatically retry with `with language c++ --` when halted inside a C frame such as `nx_start.c` or `arm_idle.c`)
4. Step or resume:
   - `target_step(mode="next")` or `target_continue(wait_timeout=0)`

### C. Diagnosing Deadlocks, Task Hangs, uORB Topics & WorkQueues
1. Call `px4_tasks(with_files=True)`:
   - Compare `Stack Usage` against `Avail Stack` (`>90%` indicates imminent overflow).
   - Inspect `Open File Names` (VFS devices and `<socket>` network descriptors) and `State` (`w:sem`) / `Waiting For` (including priority-inheritance markers `(Ni)` and `CONFIG_SEM_PREALLOCHOLDERS=0` holder chains) to identify contention or priority inversion.
2. Inspect modern C++ `uORB` topics (including decoded message payloads), `WorkQueue` schedules, and active PX4 parameters directly over SWD or offline coredumps (no NSH required):
   - `px4_system_io(view="uorb", function_filter="sensor_gps|vehicle_attitude", decode_data=True, max_samples=2)`: Traverses `uORB::DeviceMaster::_node_list` and decodes the latest ring-buffer message frame(s) into `field: value` pairs using DWARF `struct <topic>_s` types (an SWD/post-mortem `listener <topic>`, including alias topics).
   - `px4_system_io(view="wq", function_filter="INS0|rate_ctrl")`: Traverses `px4::_wq_manager_wqs_list` non-destructively to show each `WorkQueue` thread, pending FIFO depth, currently executing `WorkItem` (`RUN` / `QUEUED` / `IDLE`), and average rate/interval.
   - `px4_system_io(view="params", function_filter="SER_|EKF2_|IMU_")`: Reads active runtime PX4 parameters from `user_config` / `runtime_defaults` / `px4::parameters` (shows modified non-default parameters when unfiltered, or all matching parameters including firmware defaults when `function_filter` or `include_defaults=True` is passed).
3. Unwind any sleeping or blocked NuttX task safely:
   - Call `px4_task_backtrace(task="ekf2", include_locals=True)` (accepts task name or PID, including `wq:*` pthreads, and walks frames `#0..#11` to surface non-empty arguments & locals past `#0 arm_switchcontext`).
   - Hardware registers are restored and positively verified (`__RESTORED_OK__`) before resuming a running target; if restoration cannot be confirmed, the target is kept halted to prevent execution with another task's `SP`/`PC`.

### D. Diagnosing HardFaults, Offline Coredumps & Precision DWT Cycle Profiling
1. Attach to live hardware halted in `arm_hardfault` / `up_assert`, or load an offline dump via `session_connect(elf=..., coredump="coredump_fault.txt")` (works out-of-the-box via the built-in pure-Python `PythonCoredumpRspServer` even when no external `CrashDebug` binary is installed).
2. Call `px4_fault_analyze(export_coredump_path="coredump_fault.txt")` to decode `SCB->CFSR/HFSR/DFSR/MMFAR/BFAR/ABFSR` bits, registers, and backtrace in one step:
   - Distinguishes unreadable SCB fault registers (`scb_available: false, has_fault: null`) from zero values.
   - Coredump export dumps safe SRAM + SCB regions by default without draining live UART/SPI/SDMMC FIFOs.
3. Call `px4_dmesg()` to inspect the in-RAM `ConsoleBuffer` leading up to the crash.
4. Measure exact CPU clock cycles (~2.08 ns single-cycle resolution at 480 MHz) via `DWT->CYCCNT` without modifying or recompiling firmware:
   - Function or direct ISR entry-to-return: `px4_perf(action="dwt_measure_function", target="px4::WorkQueue::Run", samples=3, timeout=5.0)`
   - Point-to-point between two symbols/lines/addresses: `px4_perf(action="dwt_measure_between", target="icm42688p.cpp:210", end_target="icm42688p.cpp:248", samples=5)`
   - Non-intrusive live counter / MHz check: `px4_perf(action="dwt_read", window_ms=50)`

### E. Cache / MPU / DMA Coherency & RTOS Heap / ISR Stack Auditing
1. Inspect Cortex-M7 I/D-Cache, ITCM/DTCM, and ARMv7-M MPU regions (no vendor SVD required):
   - `px4_system_io(view="cache_mpu")` or `px4_peripheral_read(peripheral="MPU")` / `peripheral="SCB"`.
2. Scan active `DMA1`/`DMA2`/`BDMA`/`MDMA`/`DMAMUX`/`Ethernet_DMA` channels (using MCU-family base addresses for STM32H7 vs STM32F4/F7, separate D3 `SRAM4` and `Backup SRAM` bounds for `BDMA`, and `MDMA` `TEIF` vs `CTCIF` flags):
   - `px4_system_io(view="dma")` (flags unaligned Write-Back D-Cache buffers as `WARN`, 32-byte cache-line-aligned buffers as `INFO`, and DTCM / out-of-domain bus hazards as `ERR`).
   - Read individual peripheral bitfields (case-insensitive and prefix-tolerant): `px4_peripheral_read(peripheral="eth_dma")` or `px4_peripheral_read(peripheral="DMAMUX1", register="C0CR")`.
3. Audit NuttX `g_mmheap` fragmentation, `g_intstackalloc` ISR stack high-water mark, `PRIMASK`/`BASEPRI` masking, and NVIC + direct `SCB->VTOR` zero-latency ISRs:
   - `px4_system_io(view="rtos")` and `px4_system_io(view="interrupts")`.

### F. High-Speed Real-Time Logging via SEGGER RTT / SWO
1. Start non-blocking capture over the active SWD session:
   - `trace_stream(action="start", kind="rtt", channel=0)` (note: J-Link RTT TCP port serves `channel=0` only; use OpenOCD for non-zero RTT channels).
   - For SWO (`kind="swo"`), STM32H7 sessions enable `DBGMCU_CR` trace clocks before OpenOCD `stm32h7x.swo enable` and guard `PB3` (`JTDO/TRACESWO` vs `SPI6_SCK`) fail-closed unless `force_swo_pin=True`. Note that standard CMSIS-DAP / DAPLink firmware often lacks `DAP_SWO_Transport`; prefer `kind="rtt"` over 2-wire SWD on DAPLink.
2. Poll buffered lines incrementally without blocking:
   - `trace_stream(action="read", kind="rtt", max_lines=200, pattern="ERROR|WARN")`
3. Stop capture when finished:
   - `trace_stream(action="stop", kind="rtt")`
