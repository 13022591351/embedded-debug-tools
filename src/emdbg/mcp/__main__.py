# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Entry point for `python -m emdbg.mcp` and `emdbg-mcp`.

Ensures all Python logging is routed strictly to `sys.stderr` so MCP Stdio
JSON-RPC frames on `sys.stdout` are never corrupted, and registers `SIGTERM`/`SIGHUP`
handlers so probe subprocesses (`openocd`, `JLinkGDBServer`) are cleanly reaped.
"""

from __future__ import annotations
import argparse
import logging
import os
import signal
import sys

from .toolchain import configure_toolchain_env


def _configure_stderr_logging(level: str = "WARNING"):
    root = logging.getLogger()
    for handler in list(root.handlers):
        root.removeHandler(handler)
    stderr_handler = logging.StreamHandler(sys.stderr)
    stderr_handler.setFormatter(
        logging.Formatter("[%(asctime)s] %(levelname)s %(name)s: %(message)s")
    )
    root.addHandler(stderr_handler)
    root.setLevel(getattr(logging, level.upper(), logging.WARNING))


def main(argv: list[str] | None = None):
    parser = argparse.ArgumentParser(
        prog="emdbg-mcp",
        description="PX4 / NuttX Hardware & Offline Debugger MCP Server (ST-Link V3, DAPLink, J-Link)",
    )
    parser.add_argument(
        "--transport",
        choices=["stdio", "streamable-http", "sse"],
        default="stdio",
        help="MCP transport protocol (default: stdio).",
    )
    parser.add_argument(
        "--log-level",
        choices=["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"],
        default="WARNING",
        help="Stderr logging verbosity (default: WARNING).",
    )
    parser.add_argument(
        "--doctor",
        action="store_true",
        help="Run toolchain & USB probe self-check on stdout and exit.",
    )
    args = parser.parse_args(argv)

    _configure_stderr_logging(args.log_level)
    configure_toolchain_env()

    if args.doctor:
        import json
        from .discovery import discover_probes_and_ports
        from .toolchain import run_environment_doctor

        report = {
            "toolchain": run_environment_doctor(),
            "discovery": discover_probes_and_ports(),
        }
        print(json.dumps(report, indent=2, ensure_ascii=False))
        return

    from .server import create_server
    from .session import DebugSessionManager

    mgr = DebugSessionManager()
    shutting_down = False

    def _shutdown_signal_handler(signum, _frame):
        nonlocal shutting_down
        if shutting_down:
            os._exit(128 + signum)
        shutting_down = True
        import threading as _th
        t = _th.Thread(target=mgr.close_all, daemon=True)
        t.start()
        t.join(timeout=1.5)
        if t.is_alive():
            mgr.force_terminate_subprocesses()
        os._exit(128 + signum)

    for sig_name in ("SIGTERM", "SIGHUP"):
        if sig := getattr(signal, sig_name, None):
            signal.signal(sig, _shutdown_signal_handler)

    server = create_server(manager=mgr, log_level=args.log_level)
    try:
        server.run(transport=args.transport)
    finally:
        mgr.close_all()


if __name__ == "__main__":
    main()
