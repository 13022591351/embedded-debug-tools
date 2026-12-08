# Copyright (c) 2020-2022, Niklas Hauser
# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: openocd.md
"""

from __future__ import annotations
import os
import time
import shutil
import signal
import socket
import logging
import tempfile
import platform
import subprocess
from pathlib import Path

from . import utils
from .backend import ProbeBackend

LOGGER = logging.getLogger("debug:openocd")


def resolve_openocd_toolchain() -> tuple[str, Path | None]:
    """
    Resolves the OpenOCD binary and scripts directory from:
    1. PX4_OPENOCD / OPENOCD_SCRIPTS environment variables
    2. Sibling EmbeddedToolChain/openocd-*/ installation
    3. System PATH
    """
    env_bin = os.environ.get("PX4_OPENOCD")
    env_scripts = os.environ.get("OPENOCD_SCRIPTS")
    scripts_dir = Path(env_scripts) if env_scripts and Path(env_scripts).is_dir() else None

    if env_bin:
        return env_bin, scripts_dir

    # Check EmbeddedToolChain directory if set or sibling to repo root
    candidates: list[Path] = []
    if tc_env := os.environ.get("EmbeddedToolChain_DIR"):
        candidates.append(Path(tc_env))
    # src/emdbg/debug/openocd.py -> repo root is parents[3], parent toolchain dir is parents[4]
    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root.parent)

    for base in candidates:
        if not base.is_dir():
            continue
        for ocd_dir in sorted(base.glob("openocd-*"), reverse=True):
            bin_path = ocd_dir / "bin" / "openocd"
            if bin_path.is_file() and os.access(bin_path, os.X_OK):
                if scripts_dir is None:
                    for rel in ("openocd/scripts", "share/openocd/scripts", "scripts"):
                        s_dir = ocd_dir / rel
                        if s_dir.is_dir():
                            scripts_dir = s_dir
                            break
                return str(bin_path), scripts_dir

    return shutil.which("openocd") or "openocd", scripts_dir


def _is_tcp_port_open(host: str, port: int, timeout: float = 0.1) -> bool:
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _tcl_escape(value: str | Path) -> str:
    """Escapes a string for safe inclusion inside OpenOCD Tcl double quotes."""
    s = str(value)
    return (
        s.replace("\\", "\\\\")
        .replace('"', '\\"')
        .replace("$", "\\$")
        .replace("[", "\\[")
        .replace("]", "\\]")
    )


# -----------------------------------------------------------------------------
class OpenOcdBackend(ProbeBackend):
    """
    OpenOCD specific debug backend implementation. Starts `openocd` in
    its own subprocess and connects GDB to `gdb_port` (default `3333`) of localhost.

    See `call()` for additional information.
    """
    def __init__(self, commands: list[str] = None, config: list[Path] = None,
                 search: list[Path] = None, serial: str = None,
                 pre_commands: list[str] = None, gdb_port: int = 3333,
                 tcl_port: int = 6666, telnet_port: int = 4444,
                 startup_timeout: float = 6.0):
        """
        :param commands: list of commands to execute after `init` on launch.
        :param config: list of configuration files to execute on launch.
        :param search: list of directories to search configuration files in.
        :param serial: serial number of debug probe.
        :param pre_commands: list of Tcl commands to execute BEFORE `-f` config files.
        :param gdb_port: TCP port for GDB server (default 3333).
        :param tcl_port: TCP port for OpenOCD Tcl server (default 6666).
        :param telnet_port: TCP port for OpenOCD Telnet server (default 4444).
        :param startup_timeout: max seconds to wait for GDB port to become ready.
        """
        super().__init__(f"127.0.0.1:{gdb_port}")
        self.commands = utils.listify(commands)
        self.pre_commands = utils.listify(pre_commands)
        self.config = utils.listify(config)
        self.search = utils.listify(search)
        self.serial = serial
        self.gdb_port = gdb_port
        self.tcl_port = tcl_port
        self.telnet_port = telnet_port
        self.startup_timeout = startup_timeout
        self.process: subprocess.Popen | None = None
        self._log_file: Path | None = None
        self.name = "openocd"

    def read_log(self) -> str:
        if self._log_file and self._log_file.is_file():
            return self._log_file.read_text(errors="replace")
        return ""

    def start(self):
        if _is_tcp_port_open("127.0.0.1", self.gdb_port, timeout=0.05):
            raise RuntimeError(
                f"TCP port 127.0.0.1:{self.gdb_port} is already in use by another process. "
                f"Stop the conflicting GDB server or choose a free gdb_port."
            )

        fd, log_path = tempfile.mkstemp(prefix="emdbg_openocd_", suffix=".log")
        os.close(fd)
        self._log_file = Path(log_path)

        pre_init = [
            "bindto 127.0.0.1",
            f"gdb port {self.gdb_port}",
            f"tcl port {self.tcl_port}",
            f"telnet port {self.telnet_port}",
        ]
        self.process = call(
            commands=self.commands,
            config=self.config,
            search=self.search,
            blocking=False,
            log_output=self._log_file,
            serial=self.serial,
            pre_commands=self.pre_commands,
            pre_init_commands=pre_init,
        )
        LOGGER.info(f"Starting OpenOCD (pid={self.process.pid}, gdb_port={self.gdb_port})...")

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            rc = self.process.poll()
            if rc is not None:
                log_text = self.read_log().strip()
                self._cleanup_log()
                self.process = None
                hint = ""
                if "cannot read IDR" in log_text or "all ones" in log_text:
                    hint = (
                        "\nHint: Debug probe USB initialized OK, but target MCU SWD Debug Port did not respond. "
                        "Check physical SWD wiring: (1) SWDIO/SWCLK not swapped, (2) GND and 3.3V VTref connected, "
                        "(3) SWD connector firmly seated and target MCU powered."
                    )
                raise RuntimeError(
                    f"OpenOCD exited early with code {rc}.\n"
                    f"OpenOCD log:\n{log_text or '(empty)'}{hint}"
                )
            if _is_tcp_port_open("127.0.0.1", self.gdb_port):
                return
            time.sleep(0.05)

        # Deadline expired without GDB port opening -> capture log, kill hung process, and fail clearly
        log_text = self.read_log().strip()
        self.stop()
        raise RuntimeError(
            f"OpenOCD timed out after {self.startup_timeout:.1f}s waiting for GDB port {self.gdb_port}.\n"
            f"OpenOCD log:\n{log_text or '(empty)'}"
        )

    def _cleanup_log(self):
        if self._log_file is not None:
            try:
                self._log_file.unlink(missing_ok=True)
            except OSError:
                pass
            self._log_file = None

    def stop(self):
        if self.process is not None:
            pid = self.process.pid
            LOGGER.info(f"Stopping OpenOCD ({pid}).")
            try:
                if self.process.poll() is None:
                    pgid = os.getpgid(pid)
                    os.killpg(pgid, signal.SIGTERM)
                    self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(pid), signal.SIGKILL)
                    self.process.wait(timeout=1)
                except OSError:
                    pass
            except (ProcessLookupError, ChildProcessError, OSError):
                pass
            finally:
                self.process = None
        self._cleanup_log()


def call(commands: list[str] = None, config: list[Path] = None,
         search: list[Path] = None, log_output: Path | bool = None,
         flags: str = None, blocking: bool = True, serial: str = None,
         pre_commands: list[str] = None,
         pre_init_commands: list[str] = None) -> "int | subprocess.Popen":
    """
    Starts `openocd` and connects to the microcontroller without resetting the
    device. Uses direct `argv` execution (`shell=False`) to prevent shell injection
    and handle paths/quotes cleanly.
    """
    import shlex

    if log_output is False:
        log_output = "/dev/null"

    binary, scripts_dir = resolve_openocd_toolchain()
    search_dirs = list(utils.listify(search))
    if scripts_dir and scripts_dir not in search_dirs:
        search_dirs.insert(0, scripts_dir)

    # All config-stage port/serial bindings run BEFORE `-f` files so user configs
    # that invoke `init` internally still honor port, bindto, and serial settings.
    early_cmds: list[str] = []
    if log_output is not None:
        early_cmds.append(f'log_output "{_tcl_escape(log_output)}"')
    early_cmds.extend(utils.listify(pre_init_commands))
    if serial is not None:
        early_cmds.append(f'adapter serial "{_tcl_escape(serial)}"')
    early_cmds.extend(utils.listify(pre_commands))

    post_cmds = ["init"] + list(utils.listify(commands))
    config = utils.listify(config)

    argv: list[str] = [binary]
    if flags:
        argv.extend(shlex.split(flags))
    for s in search_dirs:
        argv.extend(["-s", str(s)])
    for c in early_cmds:
        argv.extend(["-c", str(c)])
    for f in config:
        argv.extend(["-f", str(f)])
    for c in post_cmds:
        argv.extend(["-c", str(c)])

    LOGGER.debug(shlex.join(argv))

    env = os.environ.copy()
    if scripts_dir and "OPENOCD_SCRIPTS" not in env:
        env["OPENOCD_SCRIPTS"] = str(scripts_dir)

    kwargs: dict = {"cwd": os.getcwd(), "env": env}
    if blocking:
        return subprocess.call(argv, **kwargs)

    # Start OpenOCD in its own session ID, and isolate stdio so it never
    # pollutes an MCP server's stdout stream.
    kwargs["start_new_session"] = True
    kwargs["stdin"] = subprocess.DEVNULL
    kwargs["stdout"] = subprocess.DEVNULL
    kwargs["stderr"] = subprocess.DEVNULL
    return subprocess.Popen(argv, **kwargs)


# -----------------------------------------------------------------------------
def itm(backend, fcpu: int, baudrate: int = None) -> int:
    """
    Launches `openocd` and configured ITM output on the SWO pin.
    The data is written into a temporary file, which is `tail`'ed for display.

    :param backend: A OpenOCD backend.
    :param fcpu: CPU frequency of the target.
    :param baudrate: optional frequency of the SWO connection.

    :return: the process return code
    """
    if not fcpu:
        raise ValueError("fcpu must be the CPU/HCLK frequency!")

    with tempfile.NamedTemporaryFile() as tmpfile:
        backend.commands += [
            "tpiu create itm.tpiu -dap [dap names] -ap-num 0 -protocol uart",
           f"itm.tpiu configure -traceclk {fcpu} -pin-freq {baudrate or 2000000} -output {_tcl_escape(tmpfile.name)}",
            "itm.tpiu enable",
            "tpiu init",
            "itm port 0 on",
        ]
        # Start OpenOCD in the background
        with backend.scope():
            # Start a blocking call to monitor the log file
            # TODO: yield out new log lines in the future
            try:
                subprocess.call(["tail", "-f", tmpfile.name], cwd=os.getcwd())
            except KeyboardInterrupt:
                pass
    return 0

def rtt(backend, channel: int = 0) -> int:
    """
    Launches the backend in the background and connects a telnet client to the
    Real-Time Transfer process. You can disconnect with Ctrl+D.

    :param backend: A OpenOCD backend object.
    :param channel: The RTT channel to connect to.

    :return: the process return code
    """
    backend.commands += [
        "rtt setup 0x20000000 256000",
        "rtt start",
        "rtt polling_interval 1",
       f"rtt server start {9090 + channel} {channel}",
    ]
    import telnetlib
    # Start OpenOCD in the background
    with backend.scope():
        with telnetlib.Telnet("localhost", 9090+channel) as tn:
            try:
                tn.interact()
            except KeyboardInterrupt:
                pass
    return 0


# -----------------------------------------------------------------------------
def program(source: Path, commands: list[str] = None, config: list[Path] = None,
            search: list[Path] = None, serial: str = None) -> int:
    """
    Loads the source file into the microcontroller and resets the device.

    :param commands: list of commands to execute on launch.
    :param config: list of configuration files to execute on launch.
    :param search: list of directories to search configuration files in.
    :param source: path to a `.elf` file to upload.
    :param serial: serial number of debug probe.

    :return: the process return code of openocd
    """
    commands = utils.listify(commands) + \
        [f"program {_tcl_escape(Path(source).absolute())} verify reset exit"]
    return call(commands=commands, config=config, search=search, serial=serial)

    # Unfortunately, some older OpenOCD versions seems to erase Flash sector 0
    # even if the ELF file has an offset. This overwrites the bootloader and
    # bricks the FMU, so we must use GDB instead.
    # from .gdb import call as gdb_call
    # backend = OpenOcdBackend(commands, config, search, serial)
    # gdb_cmds = ["monitor reset halt", "load", "monitor reset run", "quit"]
    # return gdb_call(backend, source, ui="batch", commands=gdb_cmds, with_python=False)


def reset(commands: list[str] = None, config: list[Path] = None,
          search: list[Path] = None, serial: str = None) -> int:
    """
    Resets the device via OpenOCD.

    :param commands: list of commands to execute on launch.
    :param config: list of configuration files to execute on launch.
    :param search: list of directories to search configuration files in.
    :param serial: serial number of debug probe.

    :return: the process return code of OpenOCD
    """
    commands = utils.listify(commands) + ["reset", "shutdown"]
    return call(commands, config, search, serial=serial)


# -----------------------------------------------------------------------------
def _add_subparser(subparser):
    parser = subparser.add_parser("openocd", help="Use OpenOCD as Backend.")
    parser.add_argument(
        "-f",
        dest="oconfig",
        action="append",
        help="Use these OpenOCD config files.")
    parser.add_argument(
        "-s",
        dest="osearch",
        action="append",
        help="Search in these paths for config files.")
    parser.add_argument(
        "-c",
        dest="ocommands",
        action="append",
        help="Extra OpenOCD commands.")
    parser.add_argument(
        "--speed",
        dest="ospeed",
        type=int,
        default=8000,
        choices=[24000, 8000, 3300, 1000, 200, 50, 5],
        help="SWD baudrate in kHz.")
    parser.add_argument(
        "--serial",
        dest="oserial",
        default=None,
        help="Serial number of debug probe.")
    parser.set_defaults(backend=lambda args:
        OpenOcdBackend([f"adapter speed {args.ospeed}"] +
                       utils.listify(args.ocommands),
                       args.oconfig, args.osearch, args.oserial))
    return parser


# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    import emdbg

    parser = argparse.ArgumentParser(
        description="OpenOCD debug probe: Upload, reset, and logging")
    parser.add_argument(
        "-f",
        dest="config",
        action="append",
        help="Use these OpenOCD config files.")
    parser.add_argument(
        "-s",
        dest="searchdirs",
        action="append",
        help="Search in these paths for config files.")
    parser.add_argument(
        "-c",
        dest="commands",
        action="append",
        help="Extra OpenOCD commands.")
    parser.add_argument(
        "--speed",
        type=int,
        default=8000,
        choices=[24000, 8000, 3300, 1000, 200, 50, 5],
        help="SWD baudrate in kHz.")
    parser.add_argument(
        "--serial",
        default=None,
        help="Serial number of debug probe.")
    parser.add_argument(
        "-v",
        dest="verbosity",
        action="count",
        help="Verbosity level.")

    subparsers = parser.add_subparsers(title="Command", dest="command")

    subparsers.add_parser("reset", help="Reset the device.")

    subparsers.add_parser("run", help="Run OpenOCD.")

    upload_parser = subparsers.add_parser("upload", help="Upload firmware.")
    upload_parser.add_argument(
        "--source",
        required=True,
        help="The firmware to upload: `.elf` file")

    args = parser.parse_args()
    emdbg.logger.configure(args.verbosity)

    commands = [f"adapter speed {args.speed}"] + utils.listify(args.commands)
    if not (config := args.config):
        config = ["interface/stlink.cfg", "target/stm32f7x.cfg"]

    if args.command == "reset":
        exit(reset(commands, config, args.searchdirs, args.serial))

    if args.command == "run":
        exit(call(commands, config, args.searchdirs, blocking=True, serial=args.serial))

    if args.command == "upload":
        exit(program(args.source, commands, config, args.searchdirs, args.serial))

    LOGGER.error("Unknown command!")
    exit(1)
