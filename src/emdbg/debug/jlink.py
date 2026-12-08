# Copyright (c) 2023, Auterion AG
# SPDX-License-Identifier: BSD-3-Clause

"""
.. include:: jlink.md
"""

from __future__ import annotations
import os
import time
import signal
import platform
import subprocess
import logging
import tempfile
from pathlib import Path

from .backend import ProbeBackend
from . import gdb

LOGGER = logging.getLogger("debug:jlink")


def resolve_jlink_gdb_server() -> str:
    if env_bin := os.environ.get("PX4_JLINK_GDB_SERVER"):
        return env_bin
    import shutil
    # Prefer CLI headless server on Linux/macOS so it works without an X11 display
    for candidate in ("JLinkGDBServerCLExe", "JLinkGDBServer"):
        if found := shutil.which(candidate):
            return found
    return "JLinkGDBServer"


# -----------------------------------------------------------------------------
class JLinkBackend(ProbeBackend):
    """
    J-Link specific debug backend implementation. Starts the `JLinkGDBServer` in
    its own subprocess and connects GDB to `port` (default `2331`) of localhost.

    See `call()` for additional information.
    """
    def __init__(self, device: str, speed: int = 12000, serial: str = None,
                 rtos: Path = None, port: int = 2331, startup_timeout: float = 6.0):
        """
        :param device: part name of the microcontroller to debug.
        :param speed: SWD connection baudrate in kHz.
        :param serial: Serial number of J-Link for selection.
        :param rtos: Path to RTOS plugin for thread-aware debugging.
        :param port: GDB TCP port (default 2331).
        :param startup_timeout: max seconds to wait for GDB port to become ready.
        """
        super().__init__(f"127.0.0.1:{port}")
        self.device = device
        self.speed = speed
        self.serial = serial
        self.rtos = rtos
        self.port = port
        self.startup_timeout = startup_timeout
        self.process: subprocess.Popen | None = None
        self.name = "jlink"

    @staticmethod
    def _is_port_open(port: int) -> bool:
        import socket
        for host in ("127.0.0.1", "::1"):
            try:
                with socket.create_connection((host, port), timeout=0.1):
                    return True
            except OSError:
                continue
        return False

    def start(self):
        if self._is_port_open(self.port):
            raise RuntimeError(f"TCP port {self.port} is already in use before starting JLinkGDBServer.")

        self.process = call(self.device, self.speed, self.serial, self.rtos,
                            blocking=False, silent=True, port=self.port)
        LOGGER.info(f"Starting JLinkGDBServer (pid={self.process.pid}, port={self.port})...")

        deadline = time.monotonic() + self.startup_timeout
        while time.monotonic() < deadline:
            rc = self.process.poll()
            if rc is not None:
                self.process = None
                raise RuntimeError(f"JLinkGDBServer exited early with code {rc} (check USB/SWD target connection).")
            if self._is_port_open(self.port):
                return
            time.sleep(0.05)

        self.stop()
        raise RuntimeError(f"JLinkGDBServer timed out after {self.startup_timeout:.1f}s waiting for port {self.port}.")

    def stop(self):
        if self.process is not None:
            pid = self.process.pid
            LOGGER.info(f"Stopping JLinkGDBServer ({pid}).")
            try:
                if self.process.poll() is None:
                    pgid = os.getpgid(pid)
                    os.killpg(pgid, signal.SIGINT)
                    self.process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    pgid = os.getpgid(pid)
                    os.killpg(pgid, signal.SIGTERM)
                    self.process.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(pid), signal.SIGKILL)
                        self.process.wait(timeout=1)
                    except OSError:
                        pass
                except OSError:
                    pass
            except (ProcessLookupError, ChildProcessError, OSError):
                pass
            finally:
                self.process = None


# -----------------------------------------------------------------------------
def call(device: str, speed: int, serial: str = None, rtos: Path = None,
         blocking: bool = True, silent: bool = False, port: int = 2331) -> "int | subprocess.Popen":
    """
    Starts the `JLinkGDBServer` and connects to the microcontroller without
    resetting the device and without GUI, using shell-free `argv` execution.
    """
    import shlex

    binary = resolve_jlink_gdb_server()
    argv: list[str] = [
        binary,
        "-device", str(device),
        "-speed", str(speed),
        "-port", str(port),
        "-if", "swd",
        "-noreset",
        "-nogui",
    ]
    if serial:
        argv.extend(["-SelectEmuBySN", str(serial)])
    if rtos:
        argv.extend(["-rtos", str(Path(rtos).absolute())])
    if silent:
        argv.append("-silent")

    LOGGER.debug(shlex.join(argv))

    kwargs: dict = {"cwd": os.getcwd()}
    if blocking:
        return subprocess.call(argv, **kwargs)

    # Disconnect the JLink process from this process, and isolate stdio so it
    # never pollutes an MCP server's stdout stream.
    kwargs["start_new_session"] = True
    kwargs["stdin"] = subprocess.DEVNULL
    kwargs["stdout"] = subprocess.DEVNULL
    kwargs["stderr"] = subprocess.DEVNULL
    return subprocess.Popen(argv, **kwargs)


# -----------------------------------------------------------------------------
def itm(device: str, baudrate: int = None, port: int = None, serial: str = None) -> int:
    """
    Launches `JLinkSWOViewer`, connects to the microcontroller. You can
    overwrite the default binary by exporting an alternative in your environment:

    ```sh
    export PX4_JLINK_SWO_VIEWER=path/to/JLinkSWOViewer
    ```

    :param device: part name of the microcontroller to debug.
    :param baudrate: optional frequency of the SWO connection.
    :param port: ITM port to display at startup. You can modify this at runtime.
    :param serial: Serial number of J-Link for selection.

    :return: the process return code
    """
    binary = os.environ.get("PX4_JLINK_SWO_VIEWER", "JLinkSWOViewer")
    argv = [binary, "-device", str(device), "-itmport", str(port or 0)]
    if baudrate:
        argv += ["-swofreq", str(baudrate)]
    if serial:
        argv += ["-selectemubysn", str(serial)]
    try:
        return subprocess.call(argv)
    except KeyboardInterrupt:
        return 130


def rtt(backend: JLinkBackend, channel: int = 0) -> int:
    """
    Launches the backend in the background and connects a telnet client to the
    Real-Time Transfer process. You can disconnect with Ctrl+D.

    :param backend: A J-Link backend object.
    :param channel: The RTT channel to connect to.

    :return: the process return code
    """
    import telnetlib
    # Start JLinkGDBServer in the background
    with backend.scope():
        with telnetlib.Telnet("localhost", 19021) as tn:
            try:
                tn.interact()
            except KeyboardInterrupt:
                pass
    return 0

# -----------------------------------------------------------------------------
def erase(device: str, speed: int, address_range: tuple[int, int] = None,
          serial: str = None) -> int:
    """
    Erases (part of) the device via JLink.

    :param device: part name of the microcontroller to program. You can
                   overwrite the default binary by exporting an alternative in
                   your environment:
                   ```sh
                   export PX4_JLINK=path/to/JLinkExe
                   ```
    :param speed: SWD connection baudrate in kHz.
    :param address_range: Optional [start, end] address to erase only part of device.
    :param serial: Serial number of J-Link for selection.

    :return: the process return code of JLink
    """
    binary = os.environ.get("PX4_JLINK", "JLinkExe")
    if address_range is not None:
        address_range = f"{address_range[0]} {address_range[1]}"
    with tempfile.NamedTemporaryFile() as fcmd:
        commands = f"Erase {address_range or ''}\nExit"
        Path(fcmd.name).write_text(commands)
        argv = [
            binary, "-device", str(device), "-speed", str(speed), "-ExitOnError", "1",
            "-if", "swd", "-autoconnect", "1", "-nogui", "1", "-commandfile", fcmd.name,
        ]
        if serial:
            argv += ["-SelectEmuBySN", str(serial)]
        LOGGER.debug(f"{argv}\n{commands}")
        return subprocess.call(argv)

def program(source: Path, device: str, speed: int, serial: str = None, load_addr: int = None) -> int:
    """
    Loads the source file into the microcontroller and resets the device. You can
    overwrite the default binary by exporting an alternative in your environment:

    ```sh
    export PX4_JLINK=path/to/JLinkExe
    ```

    :param source: path to a `.bin`, `.hex`, or `.elf` file to upload.
    :param device: part name of the microcontroller to program.
    :param speed: SWD connection baudrate in kHz.
    :param serial: Serial number of J-Link for selection.
    :param load_addr: Specifies the start address to load a `.bin` file.

    :return: the process return code of JLink
    """
    binary = os.environ.get("PX4_JLINK", "JLinkExe")
    if load_addr is None and Path(source).suffix == ".bin":
        load_addr = hex(0x0800_0000)
    with tempfile.NamedTemporaryFile() as fcmd:
        # LoadFile erases the correct amount of sectors, then writes the new
        # binary or hex file. We still need to reset afterwards.
        q_src = f'"{source}"' if " " in str(source) else str(source)
        commands = f"LoadFile {q_src} {load_addr or ''}\nReset\nExit"
        Path(fcmd.name).write_text(commands)
        argv = [
            binary, "-device", str(device), "-speed", str(speed), "-ExitOnError", "1",
            "-if", "swd", "-autoconnect", "1", "-nogui", "1", "-commandfile", fcmd.name,
        ]
        if serial:
            argv += ["-SelectEmuBySN", str(serial)]
        LOGGER.debug(f"{argv}\n{commands}")
        return subprocess.call(argv)

def reset(device: str, speed: int, serial: str = None) -> int:
    """
    Resets the device via JLink.

    :param device: part name of the microcontroller to program. You can
                   overwrite the default binary by exporting an alternative in
                   your environment:
                   ```sh
                   export PX4_JLINK=path/to/JLinkExe
                   ```
    :param speed: SWD connection baudrate in kHz.
    :param serial: Serial number of J-Link for selection.

    :return: the process return code of JLink
    """
    binary = os.environ.get("PX4_JLINK", "JLinkExe")
    with tempfile.NamedTemporaryFile() as fcmd:
        commands = "Reset\nExit"
        Path(fcmd.name).write_text(commands)
        argv = [
            binary, "-device", str(device), "-speed", str(speed), "-ExitOnError", "1",
            "-if", "swd", "-autoconnect", "1", "-nogui", "1", "-commandfile", fcmd.name,
        ]
        if serial:
            argv += ["-SelectEmuBySN", str(serial)]
        LOGGER.debug(f"{argv}\n{commands}")
        return subprocess.call(argv)


# -----------------------------------------------------------------------------
def _add_subparser(subparser):
    parser = subparser.add_parser("jlink", help="Use JLink as Backend.")
    parser.add_argument(
            "-device",
            required=True,
            help="Connect to this device.")
    parser.add_argument(
            "-speed",
            type=int,
            default=12000,
            help="SWD baudrate in kHz.")
    parser.add_argument(
            "-serial",
            default=None,
            help="Serial of the J-Link.")
    parser.set_defaults(backend=lambda args: JLinkBackend(args.device, args.speed, args.serial))
    return parser


# -----------------------------------------------------------------------------
if __name__ == "__main__":
    import argparse
    import emdbg

    parser = argparse.ArgumentParser(
        description="JLink debug probe: Upload, reset, and logging")
    parser.add_argument(
        "-device",
        required=True,
        help="Connect to this device.")
    parser.add_argument(
        "-speed",
        type=int,
        default=12000,
        help="SWD baudrate in kHz.")
    parser.add_argument(
        "-serial",
        default=None,
        help="Serial of the J-Link.")
    parser.add_argument(
        "-v",
        dest="verbosity",
        action="count",
        help="Verbosity level.")

    subparsers = parser.add_subparsers(title="Command", dest="command")

    subparsers.add_parser("reset", help="Reset the device.")

    subparsers.add_parser("run", help="Run JLinkGDBServer.")

    erase_parser = subparsers.add_parser("erase", help="Erase devices.")
    erase_parser.add_argument(
        "--range",
        help="The range of addresses to erase as a tuple separated by comma. "
             "For example: --range 0x0800_0000,0x0800_1000")

    upload_parser = subparsers.add_parser("upload", help="Upload firmware.")
    upload_parser.add_argument(
        "--source",
        required=True,
        help="The firmware to upload: `.bin`, `.hex`, or `.elf` file")
    upload_parser.add_argument(
        "--load-addr",
        help="The load address of the binary file")

    rtt_parser = subparsers.add_parser("rtt", help="Connect to an RTT channel.")
    rtt_parser.add_argument(
        "--channel",
        type=int,
        default=0,
        help="The RTT channel to connect to.")

    itm_parser = subparsers.add_parser("itm", help="Show ITM log output.")
    itm_parser.add_argument(
        "--baudrate",
        type=int,
        help="Force a baudrate instead of auto-selecting it.")
    itm_parser.add_argument(
        "--channel",
        type=int,
        help="The channel to output.")

    args = parser.parse_args()
    emdbg.logger.configure(args.verbosity)

    if args.command == "reset":
        exit(reset(args.device, args.speed, args.serial))

    if args.command == "run":
        exit(call(args.device, args.speed, args.serial, blocking=True))

    if args.command == "erase":
        addr_range = [int(a, 0) for a in args.range.split(",")] if args.range else None
        exit(erase(args.device, args.speed, addr_range, args.serial))

    if args.command == "upload":
        exit(program(os.path.abspath(args.source), args.device, args.speed, args.serial, args.load_addr))

    if args.command == "rtt":
        backend = JLinkBackend(args.device, args.speed, args.serial)
        exit(rtt(backend, args.channel))

    if args.command == "itm":
        exit(itm(args.device, args.baudrate, args.channel, args.serial))

    LOGGER.error("Unknown command!")
    exit(1)
