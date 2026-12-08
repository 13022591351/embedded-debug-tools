# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
Toolchain discovery and environment health check (`doctor`) for EmbeddedToolChain.
"""

from __future__ import annotations
import os
import shutil
import subprocess
import sys
from dataclasses import dataclass, asdict
from pathlib import Path

from ..debug.gdb import resolve_gdb_binary
from ..debug.openocd import resolve_openocd_toolchain
from ..debug.jlink import resolve_jlink_gdb_server


@dataclass
class ToolStatus:
    name: str
    found: bool
    path: str | None
    version: str | None = None
    note: str | None = None


def configure_toolchain_env() -> Path | None:
    """
    Auto-configures PATH and OPENOCD_SCRIPTS if running inside EmbeddedToolChain
    without having sourced `env-gcc.sh` beforehand.
    """
    candidates: list[Path] = []
    if tc_env := os.environ.get("EmbeddedToolChain_DIR"):
        candidates.append(Path(tc_env))
    repo_root = Path(__file__).resolve().parents[3]
    candidates.append(repo_root.parent)

    venv_bin = Path(sys.executable).parent
    if venv_bin.is_dir():
        cur_path = os.environ.get("PATH", "")
        cur_entries = cur_path.split(os.pathsep) if cur_path else []
        if str(venv_bin) not in cur_entries:
            os.environ["PATH"] = os.pathsep.join([str(venv_bin), *cur_entries])

    for base in candidates:
        if not base.is_dir():
            continue
        added_paths: list[str] = []
        found_toolchain = False
        for gcc_dir in sorted(base.glob("arm-none-eabi-gcc-*"), reverse=True):
            bin_dir = gcc_dir / "bin"
            if bin_dir.is_dir():
                added_paths.append(str(bin_dir))
                found_toolchain = True
                break
        for ocd_dir in sorted(base.glob("openocd-*"), reverse=True):
            bin_dir = ocd_dir / "bin"
            if bin_dir.is_dir():
                added_paths.append(str(bin_dir))
                found_toolchain = True
            for rel in ("openocd/scripts", "share/openocd/scripts", "scripts"):
                scripts_dir = ocd_dir / rel
                if scripts_dir.is_dir():
                    found_toolchain = True
                    if "OPENOCD_SCRIPTS" not in os.environ:
                        os.environ["OPENOCD_SCRIPTS"] = str(scripts_dir)
                    break
            break
        if found_toolchain:
            cur_path = os.environ.get("PATH", "")
            cur_entries = cur_path.split(os.pathsep) if cur_path else []
            new_entries = [p for p in added_paths if p not in cur_entries]
            if new_entries:
                os.environ["PATH"] = os.pathsep.join(new_entries + cur_entries)
            return base
    return None


def _probe_executable(cmd: list[str]) -> tuple[bool, str | None, str | None]:
    """
    Runs `cmd` (`--version`) and verifies zero exit status and absence of Python/runtime
    crash tracebacks. Returns `(is_working, version_line, error_note)`.
    """
    try:
        proc = subprocess.run(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            timeout=3.0,
        )
        lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
        first_line = lines[0] if lines else None
        if proc.returncode != 0 or "Traceback (most recent call last)" in proc.stdout:
            err_tail = lines[-1] if lines else f"exit code {proc.returncode}"
            return False, None, f"Broken executable (exit {proc.returncode}): {err_tail}"
        return True, first_line, None
    except Exception as exc:
        return False, None, f"Failed to execute: {exc}"


def run_environment_doctor() -> dict:
    """
    Checks availability of GDB (with Python 3), OpenOCD, pyOCD, J-Link, CrashDebug,
    and Linux udev permissions.
    """
    tc_root = configure_toolchain_env()
    tools: list[ToolStatus] = []

    # 1. arm-none-eabi-gdb-py3
    gdb_bin = resolve_gdb_binary(with_python=True)
    gdb_path = shutil.which(gdb_bin) if not os.path.isabs(gdb_bin) else (gdb_bin if os.path.isfile(gdb_bin) else None)
    gdb_ok, gdb_ver, gdb_err = _probe_executable([gdb_path, "--version"]) if gdb_path else (False, None, None)
    tools.append(ToolStatus(
        name="arm-none-eabi-gdb-py3",
        found=bool(gdb_path and gdb_ok),
        path=gdb_path,
        version=gdb_ver,
        note=gdb_err or ("Required for PX4/NuttX Python plugins" if not gdb_path else None),
    ))

    # 2. OpenOCD
    ocd_bin, ocd_scripts = resolve_openocd_toolchain()
    ocd_path = shutil.which(ocd_bin) if not os.path.isabs(ocd_bin) else (ocd_bin if os.path.isfile(ocd_bin) else None)
    ocd_ok, ocd_ver, ocd_err = _probe_executable([ocd_path, "--version"]) if ocd_path else (False, None, None)
    tools.append(ToolStatus(
        name="openocd",
        found=bool(ocd_path and ocd_ok),
        path=ocd_path,
        version=ocd_ver,
        note=ocd_err or (f"scripts={ocd_scripts}" if ocd_scripts else None),
    ))

    # 3. pyOCD (optional helper)
    pyocd_path = shutil.which("pyocd")
    pyocd_ok, pyocd_ver, pyocd_err = _probe_executable([pyocd_path, "--version"]) if pyocd_path else (False, None, None)
    tools.append(ToolStatus(
        name="pyocd",
        found=bool(pyocd_path and pyocd_ok),
        path=pyocd_path,
        version=pyocd_ver,
        note=pyocd_err,
    ))

    # 4. J-Link (optional; OpenOCD jlink.cfg is used if not installed)
    jlink_bin = resolve_jlink_gdb_server()
    jlink_path = shutil.which(jlink_bin) if not os.path.isabs(jlink_bin) else (jlink_bin if os.path.isfile(jlink_bin) else None)
    tools.append(ToolStatus(
        name="jlink_gdb_server",
        found=jlink_path is not None,
        path=jlink_path,
        note="Optional; falls back to OpenOCD interface/jlink.cfg if absent" if not jlink_path else None,
    ))

    # 5. CrashDebug (built-in pure-Python Coredump RSP fallback is always available)
    crash_bin = os.environ.get("PX4_CRASHDEBUG_BINARY", "CrashDebug")
    crash_path = (
        crash_bin
        if (os.path.isabs(crash_bin) and os.path.isfile(crash_bin))
        else shutil.which(crash_bin)
    )
    tools.append(ToolStatus(
        name="CrashDebug",
        found=True,
        path=crash_path or "builtin:PythonCoredumpRspServer",
        note=(
            "Built-in pure-Python Coredump GDB RSP server active (external CrashDebug binary optional)"
            if not crash_path
            else None
        ),
    ))

    # 6. Check Linux udev rules
    udev_dir = Path("/etc/udev/rules.d")
    udev_rules = []
    if udev_dir.is_dir():
        udev_rules = [p.name for p in sorted(udev_dir.glob("*.rules"))
                      if any(k in p.name.lower() for k in ("openocd", "stlink", "jlink", "cmsis", "dap"))]

    return {
        "toolchain_root": str(tc_root) if tc_root else None,
        "tools": [asdict(t) for t in tools],
        "udev_rules": udev_rules,
    }
