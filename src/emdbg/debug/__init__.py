# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

"""
# Debug Tools

This module manages the configuration and lifetime of debuggers and debug probes.
In particular, it orchestrates the setup of debug probes and GDB and provides
scripting access to the GDB Python API and extends it with custom commands.

Several debug probes are supported:

- J-Link via `emdbg.debug.jlink`.
- OpenOCD (ST-Link V2/V2-1/V3 and CMSIS-DAP / DAPLink) via `emdbg.debug.openocd`.
- CrashDebug via `emdbg.debug.crashdebug`.

The debug probes have been tested with the J-Link EDU Mini, J-Link BASE Compact,
ST-Link V3-MINIE / V2, and CMSIS-DAP v1/v2 (DAPLink).
"""

from . import jlink
from . import openocd
from . import gdb
from . import px4
from . import presets

from .backend import ProbeBackend
from .crashdebug import CrashProbeBackend
from .jlink import JLinkBackend
from .openocd import OpenOcdBackend
