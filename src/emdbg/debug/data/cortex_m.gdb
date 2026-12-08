# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

define killme
    !killall -9 orbuculum
    !killall -9 orbtrace
    !killall -9 JLinkGDBServer
    !killall -9 openocd
    !killall -9 CrashDebug
    !killall -9 arm-none-eabi-gdb-py3
end
define hook-load
    px4_reset
end
define hookpost-load
    px4_reset
end
# Default no-op stub when GDB is launched without Python (`--python` omitted);
# overwritten by `PX4_Switch_Task` when `remote/px4.py` is loaded.
define px4_switch_task
end
define px4_backtrace
    backtrace
end
define hook-quit
    px4_switch_task -1
end
define hook-continue
    px4_switch_task -1
end
define hook-backtrace
    set disassemble-next-line off
end
define hookpost-backtrace
    set disassemble-next-line on
end

# Can be overwritten by the debug probe
define px4_reset
    monitor reset halt
    px4_enable_vector_catch
end
# Can be overwritten by the debug probe
define px4_enable_vector_catch
    monitor cortex_m vector_catch hard_err int_err bus_err state_err chk_err nocp_err mm_err
end

define px4_log_start
    set pagination off
    set style enabled off
    set logging file $arg0
    set logging overwrite on
    set logging enabled on
end

define px4_log_stop
    set logging enabled off
    set style enabled on
end

define px4_fbreak
    break $arg0
    commands
        finish
        continue
    end
end

define px4_btfbreak
    break $arg0
    commands
        px4_backtrace
        finish
        continue
    end
end


define px4_commands_backtrace
    commands
        px4_backtrace
        continue
    end
end
define px4_commands_backtrace10
    commands
        px4_backtrace
        continue 10
    end
end
define px4_commands_backtrace100
    commands
        px4_backtrace
        continue 100
    end
end

define px4_breaktrace
    break $arg0
    px4_commands_backtrace
end

define px4_breaktrace10
    break $arg0
    px4_commands_backtrace10
end

define px4_breaktrace100
    break $arg0
    px4_commands_backtrace100
end

define px4_configure_orbuculum
    # send out sync packets every CYCCNT[28] ~268M cycles
    dwtSyncTap 3
    # enable the CYCCNT
    dwtCycEna 1
    # enable exception tracing
    dwtTraceException 1
    # Set POSTCNT source to CYCCNT[10] /1024
    dwtPostTap 1
    # Set POSTCNT init/reload value to /1 -> every 1024*2=2048 cycles = 9.5µs @ 216MHz
    dwtPostReset 2
    # enable PC sampling
    dwtSamplePC 0

    # Set the ITM ID to 1
    ITMId 1
    # Use processor clock
    ITMSWOEna 0
    # send global timestamp every 8192 cycles ~38µs, STM32 doesn't support this
    # ITMGTSFreq 2
    # timestamp prescaler /64, STM32 doesn't support this
    # ITMTSPrescale 3
    # Enable local timestamp generation
    ITMTSEna 1
    # DWT packets are forwarded to the ITM
    ITMTXEna 1
    # Sync packets are transmitted
    ITMSYNCEna 1

    # Enable ITM ports
    set $TER = $arg0
    # Write the TER to the device
    ITMTER 0 $TER
    # Enable the ITM
    ITMEna 1
end

# $arg0: SWO baudrate (Hz)
# $arg1 (optional): SWO trace clock in Hz (rcc_pclk4 / traceclk, default 120000000)
# $arg2 (optional): 1 to configure PB3 as AF0 (TRACESWO), 0 to leave PB3 mux untouched (default 1)
define px4_enable_swo_stm32h7
    _setAddressesSTM32

    set $_swo_traceclk = 120000000
    if ($argc >= 2)
        set $_swo_traceclk = $arg1
    end
    set $_swo_cfg_pb3 = 1
    if ($argc >= 3)
        set $_swo_cfg_pb3 = $arg2
    end

    # DBGMCU_CR D3DBGCKEN D1DBGCKEN TRACECLKEN
    set *0x5C001004 = 0x00700007

    # Unlock SWTF_LAR
    set *($SWTFBASE+0xFB0) = 0xC5ACCE55
    # Enable ITM input of SWO trace funnel SWFT_CTRL
    set *($SWTFBASE+0x000) |= 0x00000001

    # Unlock SWO_LAR
    set *($SWOBASE+0xFB0) = 0xC5ACCE55
    # SWO current output divisor register: SWO_CODR = (traceclk / SWO) - 1
    set *($SWOBASE+0x010) = (($_swo_traceclk / $arg0) - 1)
    # SWO selected pin protocol register SWO_SPPR (2 = UART/NRZ)
    set *($SWOBASE+0x0F0) = 0x00000002

    if ($_swo_cfg_pb3 != 0)
        enableSTM32Pin 1 3 3
    end
end

define px4_enable_trace_stm32h7
    _setAddressesSTM32

    # Setup PE2, PE3, PE4, PE5, and PE6
    enableSTM32Pin 4 2 3
    enableSTM32Pin 4 3 3
    if ($arg0 >= 2)
        enableSTM32Pin 4 4 3
    end
    if ($arg0 == 4)
        enableSTM32Pin 4 5 3
        enableSTM32Pin 4 6 3
    end

    # DBGMCU_CR D3DBGCKEN D1DBGCKEN TRACECLKEN
    set *0x5C001004 = 0x00700007

    # Unlock CSTF_LAR
    set *($CSTFBASE+0xFB0) = 0xC5ACCE55
    # Enable ITM input ENS1 of CoreSight trace funnel CSTF_CTRL
    set *($CSTFBASE+0x000) |= 0x00000003

    # Unlock ETF_LAR
    set *($ETFBASE+0xFB0) = 0xC5ACCE55
    # set Hardware FIFO mode in ETF_MODE
    set *($ETFBASE+0x028) = 0x00000002
    # Set EnFT and EnTI bits in ETF_FFCR
    set *($ETFBASE+0x304) = 0x00000003
    # Enable the trace capture in ETF_CTL
    set *($ETFBASE+0x020) = 0x00000001

    # Unlock TPIU_LAR
    set *($TPIUBASE+0xFB0) = 0xC5ACCE55
    # Write port size into TPIU_CURPSIZE
    set *($TPIUBASE+0x004) = (1 << ($arg0 - 1))
    # Set ENFCONT and TRIGIN in TPIU_FFCR
    set *($TPIUBASE+0x304) = 0x00000102
end

define px4_etm_trace_tpiu_swo_stm32f7
    px4_reset

    enableSTM32TRACE 4 3 1

    px4_configure_orbuculum $arg0

    startETM

    # -o trace.swo dumps the RAW data, not the demuxed data!!!
    shell killall orbuculum
    shell orbuculum -O "-T4" &
    shell sleep 1
    shell nc localhost 3443 > trace.swo &
end


define px4_trace_tpiu_swo_stm32f7
    px4_reset
    tbreak nx_start
    continue

    enableSTM32TRACE 4 3 1

    px4_configure_orbuculum $arg0

    # -o trace.swo dumps the RAW data, not the demuxed data!!!
    shell killall orbuculum
    shell orbuculum -O "-T4" -t1 &
    shell sleep 1
    shell nc localhost 3443 > trace.swo &
end

define px4_etm_trace_tpiu_swo_stm32h7
    px4_reset

    px4_enable_trace_stm32h7 4

    px4_configure_orbuculum $arg0

    startETM

    # -o trace.swo dumps the RAW data, not the demuxed data!!!
    shell killall orbuculum
    shell orbuculum -O "-T4" &
    shell sleep 1
    shell nc localhost 3443 > trace.swo &
end

define px4_trace_tpiu_swo_stm32h7
    px4_reset
    tbreak nx_start
    continue

    px4_enable_trace_stm32h7 4

    px4_configure_orbuculum $arg0

    # -o trace.swo dumps the RAW data, not the demuxed data!!!
    shell killall orbuculum
    shell orbuculum -O "-T4" -t1 &
    shell sleep 1
    shell nc localhost 3443 > trace.swo &
end
