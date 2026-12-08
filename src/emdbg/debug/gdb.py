# Copyright (c) 2020-2022, Niklas Hauser
# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: gdb.md

## Python API
"""

from __future__ import annotations
import os
import sys
import shutil
import subprocess
import signal
import tempfile
import shlex
import time
from pathlib import Path
from contextlib import contextmanager

import logging
LOGGER = logging.getLogger("debug:gdb")

from .utils import listify
from .backend import ProbeBackend
from . import remote


def resolve_gdb_binary(with_python: bool = True) -> str:
    """
    Resolves `arm-none-eabi-gdb-py3` (or `arm-none-eabi-gdb`) from:
    1. PX4_GDB environment variable
    2. Sibling EmbeddedToolChain/arm-none-eabi-gcc-*/bin/
    3. System PATH
    """
    if env_gdb := os.environ.get("PX4_GDB"):
        return env_gdb

    preferred = ["arm-none-eabi-gdb-py3", "arm-none-eabi-gdb"] if with_python else ["arm-none-eabi-gdb"]

    candidates: list[Path] = []
    if tc_env := os.environ.get("EmbeddedToolChain_DIR"):
        candidates.append(Path(tc_env))
    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root.parent)

    for base in candidates:
        if not base.is_dir():
            continue
        for gcc_dir in sorted(base.glob("arm-none-eabi-gcc-*"), reverse=True):
            for name in preferred:
                bin_path = gcc_dir / "bin" / name
                if bin_path.is_file() and os.access(bin_path, os.X_OK):
                    return str(bin_path)

    for name in preferred:
        if found := shutil.which(name):
            return found
    return preferred[0]

def _gdb_quote_path(path: Path | str) -> str:
    """Quotes a file path for GDB CLI commands (`source`, `dir`, `file`, `load`)."""
    s = str(path).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{s}"'


def command_args(backend: ProbeBackend, source: Path = None,
                 config: list[Path] = None, commands: list[str] = None,
                 ui: str = None, svd: Path = None, socket: Path = None,
                 with_python: bool = True, coredump: Path = None) -> list[str]:
    """
    Constructs a shell-free argument vector (`list[str]`) to launch GDB safely,
    even when file paths or commands contain spaces or quotes.
    """
    import json

    debug_dir = Path(__file__).parent.resolve()
    # Note: GDB's `source` command takes the entire remainder of the line literally
    # (including spaces) and must NOT be wrapped in double quotes!
    cmds = [
        "set pagination off", "set print pretty on", "set history save on",
        "set mem inaccessible-by-default off", "set confirm off",
        "set breakpoint pending off", "set tcp connect-timeout 4",
        "set filename-display absolute", "set disassemble-next-line on",
        "maintenance set internal-error backtrace on",
        "maintenance set internal-warning backtrace on",
        "set substitute-path /__w/PX4_firmware_private/PX4_firmware_private/ .",
        f"source {debug_dir / 'data/orbuculum.gdb'}",
        f"source {debug_dir / 'data/cortex_m.gdb'}",
    ]
    if (backend_gdb := debug_dir / f"data/{backend.name}.gdb").exists():
        cmds.append(f"source {backend_gdb}")
    cmds += listify(backend.init(source))

    gdb_args: list[str] = []
    if coredump:
        gdb_args += ["-c", str(coredump)]
    for cmd in cmds:
        gdb_args += ["-ex", cmd]
    gdb_args.append("-q")
    for cfg in listify(config):
        gdb_args += ["-x", str(cfg)]

    gdb_bin = resolve_gdb_binary(with_python=bool(with_python or socket))
    if with_python or socket:
        gdb_args += ["-ex", f"python import sys; sys.path.append({json.dumps(str(debug_dir))})"]
        for path in sys.path:
            if "-packages" in path:
                gdb_args += ["-ex", f"python import sys; sys.path.append({json.dumps(str(path))})"]
        gdb_args += [
            "-ex", "python exec('try: import cmsis_svd;\\nexcept: pass\\nimport cmsis_svd')",
            "-ex", "python exec('try: import arm_gdb;\\nexcept: pass\\nimport arm_gdb')",
        ]
        if svd:
            gdb_args += ["-ex", f"python import px4; px4._SVD_FILE={json.dumps(str(svd))}"]
        if backend.name == "crashdebug" or coredump is not None:
            gdb_args += ["-ex", "python import px4; px4._IS_OFFLINE = True"]
        gdb_args += ["-ex", f"source {debug_dir / 'remote/px4.py'}"]

    if socket:
        gdb_args += [
            "-ex", f"python socket_path = {json.dumps(str(socket))}",
            "-ex", f"source {debug_dir / 'remote/gdb_api_bridge.py'}",
        ]

    for user_cmd in listify(commands):
        gdb_args += ["-ex", str(user_cmd)]

    src_list = [str(source)] if source else []

    if socket:
        return [gdb_bin, "-nx", "-nh", *gdb_args, *src_list]
    if ui is None or "batch" in ui:
        return [gdb_bin, "-nx", "-nh", "-batch", *gdb_args, *src_list]
    if "mi" in ui:
        return [gdb_bin, "-nx", "-nh", "--interpreter=mi3", *gdb_args, *src_list]
    if "cmd" in ui:
        return [gdb_bin, *gdb_args, *src_list]
    if "tui" in ui:
        return [gdb_bin, "-tui", "-ex", "layout split", "-ex", "focus cmd", *gdb_args, "-ex", "refresh", *src_list]
    if "gdbgui" in ui:
        inner = shlex.join([gdb_bin, *gdb_args, *src_list])
        return ["gdbgui", *src_list, f"--gdb-cmd={inner}"]
    raise ValueError(f"Unknown UI mode! '{ui}'")


# -----------------------------------------------------------------------------
def command_string(backend: ProbeBackend, source: Path = None,
                   config: list[Path] = None, commands: list[str] = None,
                   ui: str = None, svd: Path = None, socket: Path = None,
                   with_python: bool = True, coredump: Path = None) -> str:
    """
    Constructs a shell-escaped command string to launch GDB with the correct options.
    """
    return shlex.join(command_args(
        backend=backend,
        source=source,
        config=config,
        commands=commands,
        ui=ui,
        svd=svd,
        socket=socket,
        with_python=with_python,
        coredump=coredump,
    ))


# -----------------------------------------------------------------------------
@contextmanager
def call_rpyc(backend: ProbeBackend, source: Path, config: list[Path] = None,
              commands: list[str] = None, svd: Path = None) -> remote.rpyc.Gdb:
    """
    Launches GDB in the background and connects to it transparently via a RPyC
    bridge. You can therefore use the [GDB Python API][gdbpy] as well as the
    modules in `emdbg.debug.px4` directly from within this process instead of
    using the GDB command line.

    This function returns a `remote.rpyc.Gdb` object, which can be used as a
    substitute for `import gdb`, which is only available *inside* the GDB
    Python environment.
    Note, however, that the access is quite slow, since everything has to be
    communicated through asynchronous IPC.

    [gdbpy]: https://sourceware.org/gdb/onlinedocs/gdb/Python-API.html

    :param backend: a debug backend implementation.
    :param source: Path to a ELF file.
    :param config: List of GDB configuration files.
    :param commands: List of GDB commands to execute during launch.
    :param svd: Path to the CMSIS-SVD file for the connected device.

    :return: `remote.rpyc.Gdb` object which can be used instead of `import gdb`.
    """
    from rpyc import BgServingThread
    from rpyc.utils.factory import unix_connect

    with tempfile.TemporaryDirectory() as socket_dir, backend.scope():
        socket = Path(socket_dir) / "socket"
        gdb_command = command_string(backend, source, config, commands, svd=svd, socket=socket)
        rgdb = None
        rgdb_process = None
        try:
            LOGGER.debug(gdb_command)
            rgdb_process = subprocess.Popen(gdb_command, cwd=os.getcwd(),
                                            stdin=subprocess.PIPE, stdout=subprocess.DEVNULL,
                                            stderr=subprocess.DEVNULL,
                                            start_new_session=True, shell=True)
            LOGGER.info(f"Starting {rgdb_process.pid}...")
            deadline = time.monotonic() + 15.0
            while True:
                try:
                    conn = unix_connect(str(socket))
                    break
                except (ConnectionRefusedError, FileNotFoundError) as exc:
                    if rgdb_process.poll() is not None:
                        raise RuntimeError(f"GDB RPyC server exited prematurely (code {rgdb_process.returncode}).") from exc
                    if time.monotonic() >= deadline:
                        raise TimeoutError("Timed out waiting 15s for GDB RPyC socket.") from exc
                    time.sleep(0.1)

            BgServingThread(conn, callback=lambda: None)
            rgdb = remote.rpyc.Gdb(conn, backend, rgdb_process)
            yield rgdb

        except KeyboardInterrupt:
            pass

        finally:
            if rgdb_process is not None:
                LOGGER.info(f"Stopping {rgdb_process.pid}.")
                if rgdb is not None:
                    rgdb.quit()
                elif rgdb_process.poll() is None:
                    try:
                        os.killpg(os.getpgid(rgdb_process.pid), signal.SIGQUIT)
                    except ProcessLookupError:
                        pass
                try:
                    rgdb_process.wait(timeout=3.0)
                except Exception:
                    pass

# -----------------------------------------------------------------------------
def start_mi(backend: ProbeBackend, source: Path = None, config: list[Path] = None,
             commands: list[str] = None, svd: Path = None,
             with_python: bool = True) -> remote.mi.Gdb:
    """
    Starts `backend` and launches GDB/MI as a persistent controller without a `with` block.
    Waits until all `-ex` initialization commands complete before returning.
    Call `rgdb.quit()` and `backend.stop()` when finished.
    """
    from pygdbmi.gdbcontroller import GdbController

    argv = command_args(backend, source, config, commands, "mi", svd, with_python=with_python)

    backend.start()
    rgdb = None
    try:
        LOGGER.info("Starting GDB/MI...")
        LOGGER.debug(shlex.join(argv))
        mi = GdbController(argv)
        rgdb = remote.mi.Gdb(backend, mi)
        startup_out, startup_logs = rgdb.wait_ready(timeout=12.0)
        rgdb.startup_output = startup_out
        rgdb.startup_logs = startup_logs
        return rgdb
    except Exception:
        if rgdb is not None:
            rgdb.quit()
        backend.stop()
        raise


@contextmanager
def call_mi(backend: ProbeBackend, source: Path = None, config: list[Path] = None,
            commands: list[str] = None, svd: Path = None,
            with_python: bool = True) -> remote.mi.Gdb:
    """
    Launches GDB in the background using [pygdbmi][] and connects to its command
    prompt via the [GDB/MI Protocol][gdbmi].
    """
    rgdb = None
    try:
        rgdb = start_mi(backend, source, config, commands, svd, with_python=with_python)
        yield rgdb
    finally:
        if rgdb is not None:
            try:
                rgdb.quit()
            finally:
                backend.stop()
        LOGGER.info("Stopping.")


# -----------------------------------------------------------------------------
def _empty_signal_handler(sig, frame):
    pass

def call(backend: ProbeBackend, source: Path = None, config: list[Path] = None,
         commands: list[str] = None, ui: str = None, svd: Path = None,
         with_python: bool = True, coredump: Path = None) -> int:
    """
    Launches the backend in the background and GDB as a blocking process in
    the foreground for user interaction.

    :param backend: a debug backend implementation.
    :param source: Path to a ELF file.
    :param config: List of GDB configuration files.
    :param commands: List of GDB commands to execute during launch.
    :param ui: The frontend configuration for GDB
               - `cmd`: Default GDB UI with only a command prompt available.
               - `tui`: Launches in text user interface with layout split.
               - `gdbgui`: Launches in background using GDBGUI as frontend.
    :param svd: Path to the CMSIS-SVD file for the connected device.
    :param with_python: Uses `arm-none-eabi-gdb-py3` and loads the Python
                        debug modules in `emdbg.debug.px4` as `px4`.
    """
    gdb_command = command_string(backend, source, config, commands, ui, svd,
                                 with_python=with_python, coredump=coredump)

    prev_sigint = signal.signal(signal.SIGINT, _empty_signal_handler)
    try:
        with backend.scope():
            try:
                LOGGER.info("Starting...")
                LOGGER.debug(gdb_command)
                # This call is now blocking
                return subprocess.call(gdb_command, cwd=os.getcwd(), shell=True)
            except KeyboardInterrupt:
                return 130
            finally:
                LOGGER.info("Stopping.")
    finally:
        signal.signal(signal.SIGINT, prev_sigint)


# -----------------------------------------------------------------------------
def _add_subparser(subparser):
    parser = subparser.add_parser("remote", help="Use a generic extended remote as Backend.")
    parser.add_argument(
        "--port",
        default="localhost:3333",
        help="Connect to this host:port.")
    parser.set_defaults(backend=lambda args: ProbeBackend(args.port))

# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse, emdbg
    from . import jlink, crashdebug, openocd

    parser = argparse.ArgumentParser(description="Debug with GDB")
    parser.add_argument(
        "--elf",
        dest="source",
        type=Path,
        help="The ELF files to use for debugging.")
    parser.add_argument(
        "--ui",
        default="cmd",
        choices=["tui", "gdbgui", "cmd", "batch"],
        help="Use GDB via TUI or GDBGUI.")
    parser.add_argument(
        "-py", "--python",
        dest="with_python",
        action="store_true",
        default=False,
        help="Use GDB with Python API and load PX4 tools.")
    parser.add_argument(
        "-c", "--core",
        type=Path,
        default=None,
        help="Use coredump file.")
    parser.add_argument(
        "--svd",
        type=Path,
        help="The CMSIS-SVD file to use for this device, requires `--python` flag.")
    parser.add_argument(
        "-x",
        dest="config",
        action="append",
        type=Path,
        help="Use these GDB init files.")
    parser.add_argument(
        "-ex",
        dest="commands",
        action="append",
        help="Extra GDB commands.")
    parser.add_argument(
        "-v",
        dest="verbosity",
        action="count",
        default=0,
        help="Verbosity level.")

    subparsers = parser.add_subparsers(title="Backend", dest="backend")

    # Add generic backends
    _add_subparser(subparsers)
    # Add specific backends
    crashdebug._add_subparser(subparsers)
    jlink._add_subparser(subparsers)
    openocd._add_subparser(subparsers)

    args = parser.parse_args()
    emdbg.logger.configure(args.verbosity)

    call(args.backend(args) if args.backend else ProbeBackend(), ui=args.ui,
         source=args.source, config=args.config, commands=args.commands,
         svd=args.svd, with_python=args.with_python, coredump=args.core)

