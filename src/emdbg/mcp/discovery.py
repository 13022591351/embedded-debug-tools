# Copyright (c) 2026, Embedded Debug Tools Contributors
# SPDX-License-Identifier: BSD-3-Clause

"""
USB debug probe (ST-Link V3/V2, DAPLink/CMSIS-DAP v1 & v2, SEGGER J-Link) and
companion serial port (PX4 NSH VCP / USB-UART) auto-discovery.

Uses Linux sysfs (`/sys/bus/usb/devices`) + `pyusb` fallback so probe model,
VID:PID, serial number, and USB device node R/W permissions are accurately
reported even before udev rules are configured.
"""

from __future__ import annotations
import os
import re
from dataclasses import dataclass, asdict, field
from pathlib import Path
from serial.tools import list_ports


# Known ST-Link product IDs (VID 0x0483)
_STLINK_PIDS: dict[int, str] = {
    0x3744: "ST-LINK/V1",
    0x3748: "ST-LINK/V2",
    0x374B: "ST-LINK/V2-1",
    0x3752: "ST-LINK/V2-1",
    0x374D: "STLINK-V3E",
    0x374E: "STLINK-V3",
    0x374F: "STLINK-V3 (2VCP)",
    0x3753: "STLINK-V3 (2VCP/Bridge)",
    0x3754: "STLINK-V3PWR / V3MINIE",
    0x3755: "STLINK-V3",
    0x3757: "STLINK-V3",
}

# Known CMSIS-DAP / DAPLink VIDs or VID:PID pairs
_DAPLINK_VID_PIDS: dict[tuple[int, int], str] = {
    (0x0D28, 0x0204): "ARM DAPLink CMSIS-DAP",
    (0x2E8A, 0x000C): "Raspberry Pi Debugprobe (CMSIS-DAP)",
    (0x1A86, 0x8011): "WCH-Link (CMSIS-DAP)",
    (0x1A86, 0x8012): "WCH-LinkE (CMSIS-DAP)",
    (0xC251, 0xF001): "Keil ULINK2/CMSIS-DAP",
    (0xC251, 0x2750): "Keil ULINKplus (CMSIS-DAP)",
}


@dataclass
class DiscoveredProbe:
    probe_type: str  # "stlink", "daplink", "jlink", "bmp"
    model: str
    vid_pid: str
    serial: str | None
    manufacturer: str | None = None
    usb_access_ok: bool = True
    companion_serial_ports: list[str] = field(default_factory=list)
    permission_hint: str | None = None


@dataclass
class DiscoveredSerialPort:
    device: str
    description: str
    vid_pid: str | None
    serial: str | None
    manufacturer: str | None = None
    likely_role: str = "generic_uart"
    by_id_path: str | None = None
    usb_interface: str | None = None


def _extract_usb_interface(by_id_path: str | None, location: str | None = None) -> str | None:
    if by_id_path:
        if m := re.search(r"-(if\d+)(?:-port\d+)?$", by_id_path):
            return m.group(1)
    if location:
        if m := re.search(r":\d+\.(\d+)$", str(location)):
            return f"if{int(m.group(1)):02d}"
    return None


def build_serial_by_id_map() -> dict[str, str]:
    """Maps resolved `/dev/tty*` device paths to stable `/dev/serial/by-id/...` symlinks on Linux."""
    mapping: dict[str, str] = {}
    by_id_dir = Path("/dev/serial/by-id")
    if not by_id_dir.is_dir():
        return mapping
    try:
        for entry in sorted(by_id_dir.iterdir()):
            try:
                resolved = str(entry.resolve())
                mapping.setdefault(resolved, str(entry))
            except OSError:
                continue
    except OSError:
        pass
    return mapping


def inspect_serial_port_identity(port: str) -> dict:
    """
    Captures USB VID:PID, serial number, `/dev/serial/by-id/...` symlink, and whether
    `port` is a target-MCU USB CDC-ACM device (which disconnects & re-enumerates on MCU reset)
    versus a debug-probe companion UART or external USB-UART bridge.
    """
    resolved = port
    if port.startswith("/dev/"):
        try:
            if Path(port).exists():
                resolved = str(Path(port).resolve())
        except OSError:
            pass

    by_id_map = build_serial_by_id_map()
    by_id_path = port if port.startswith("/dev/serial/by-id/") else by_id_map.get(resolved)

    disc = discover_probes_and_ports()
    companion_ports: set[str] = set()
    for pr in disc.get("probes", []):
        for cp in pr.get("companion_serial_ports", []):
            companion_ports.add(cp)
            try:
                companion_ports.add(str(Path(cp).resolve()))
            except OSError:
                pass

    vid_pid: str | None = None
    serial_num: str | None = None
    usb_iface: str | None = _extract_usb_interface(by_id_path)
    role = ""
    for sp in disc.get("serial_ports", []):
        sp_dev = sp.get("device", "")
        if sp_dev == resolved or sp_dev == port or sp.get("by_id_path") == port:
            vid_pid = sp.get("vid_pid")
            serial_num = sp.get("serial")
            role = sp.get("likely_role", "")
            by_id_path = by_id_path or sp.get("by_id_path")
            usb_iface = usb_iface or sp.get("usb_interface") or _extract_usb_interface(by_id_path)
            break

    is_probe_vcp = (
        resolved in companion_ports
        or port in companion_ports
        or "probe_vcp" in role
    )
    is_tty_acm = resolved.startswith("/dev/ttyACM") or port.startswith("/dev/ttyACM")
    is_target_usb_cdc = bool((is_tty_acm or role == "px4_usb_cdc") and not is_probe_vcp)

    return {
        "requested_port": port,
        "resolved_device": resolved,
        "by_id_path": by_id_path,
        "usb_interface": usb_iface,
        "vid_pid": vid_pid,
        "serial": serial_num,
        "is_target_usb_cdc": is_target_usb_cdc,
    }


def resolve_reconnected_serial_port(
    identity: dict | None,
    fallback_port: str | None = None,
    allow_raw_fallback: bool = True,
) -> str | None:
    """
    Resolves the current `/dev/tty*` node for a target USB CDC-ACM port after MCU reset/re-enumeration,
    preferring `/dev/serial/by-id/...` and exact USB serial matching so `/dev/ttyACMx` minor drift is
    recovered transparently while NEVER substituting a different board that merely shares `VID:PID`.
    """
    disc_cache: dict | None = None

    def _get_disc() -> dict:
        nonlocal disc_cache
        if disc_cache is None:
            disc_cache = discover_probes_and_ports()
        return disc_cache

    if identity:
        by_id = identity.get("by_id_path")
        if by_id and os.path.exists(by_id):
            try:
                return str(Path(by_id).resolve())
            except OSError:
                return by_id

        want_serial = identity.get("serial")
        want_vid_pid = identity.get("vid_pid")
        want_iface = identity.get("usb_interface") or _extract_usb_interface(by_id)
        if want_serial:
            # Unique USB serial is known: NEVER fall back to another device with different serial,
            # AND on dual-CDC composite flight controllers (`-if00` MAVLink + `-if02` NSH), NEVER
            # bind to a different USB interface while waiting for `-if02` to finish re-enumerating!
            for sp in _get_disc().get("serial_ports", []):
                if "probe_vcp" in sp.get("likely_role", "") or "bmp_gdb_server" in sp.get("likely_role", ""):
                    continue
                if sp.get("serial") != want_serial:
                    continue
                if want_vid_pid and sp.get("vid_pid") != want_vid_pid:
                    continue
                sp_by_id = sp.get("by_id_path")
                sp_iface = sp.get("usb_interface") or _extract_usb_interface(sp_by_id)
                if want_iface and sp_iface and sp_iface != want_iface:
                    continue
                if by_id and sp_by_id and sp_by_id != by_id:
                    continue
                if by_id and want_iface and not sp_iface and not sp_by_id:
                    continue
                return sp["device"]
            return None

        if by_id:
            # Unique `/dev/serial/by-id/...` symlink was known and is not present yet: wait for it!
            if not allow_raw_fallback:
                return None

        if want_vid_pid:
            # Only match by VID:PID when the original device had NO USB serial descriptor at all
            for sp in _get_disc().get("serial_ports", []):
                if "probe_vcp" in sp.get("likely_role", "") or "bmp_gdb_server" in sp.get("likely_role", ""):
                    continue
                sp_iface = sp.get("usb_interface") or _extract_usb_interface(sp.get("by_id_path"))
                if want_iface and sp_iface and sp_iface != want_iface:
                    continue
                if sp.get("vid_pid") == want_vid_pid and not sp.get("serial"):
                    return sp["device"]
            if not allow_raw_fallback:
                return None

    if not allow_raw_fallback:
        return None

    cand = fallback_port or (identity.get("requested_port") if identity else None)
    if cand:
        if not cand.startswith("/dev/") or os.path.exists(cand):
            try:
                resolved_cand = str(Path(cand).resolve()) if cand.startswith("/dev/serial/by-id/") else cand
            except OSError:
                resolved_cand = cand
            # Verify `resolved_cand` hasn't been claimed by a DIFFERENT USB serial!
            if identity and identity.get("serial"):
                for sp in _get_disc().get("serial_ports", []):
                    if sp.get("device") == resolved_cand and sp.get("serial") != identity["serial"]:
                        return None
            return resolved_cand
    return None


def _classify_usb_device(
    vid: int,
    pid: int,
    product: str,
    manufacturer: str,
    interface_names: list[str],
) -> tuple[str, str] | None:
    """Returns `(probe_type, model_description)` if this USB device is a debug probe."""
    prod_upper = f"{product} {' '.join(interface_names)}".upper()

    if vid == 0x0483 and pid in _STLINK_PIDS:
        return "stlink", product or _STLINK_PIDS[pid]

    if (vid, pid) in _DAPLINK_VID_PIDS:
        return "daplink", product or _DAPLINK_VID_PIDS[(vid, pid)]

    if "CMSIS-DAP" in prod_upper or "DAPLINK" in prod_upper:
        return "daplink", product or "CMSIS-DAP Debug Probe"

    if vid == 0x1366 or "J-LINK" in prod_upper or "JLINK" in prod_upper:
        return "jlink", product or "SEGGER J-Link"

    if (vid == 0x1D50 and pid == 0x6018) or "BLACK MAGIC PROBE" in prod_upper:
        return "bmp", product or "Black Magic Probe"

    return None


def _read_sysfs_str(path: Path) -> str:
    try:
        return path.read_text(errors="replace").strip()
    except OSError:
        return ""


def _scan_linux_sysfs_usb() -> list[DiscoveredProbe] | None:
    sys_usb = Path("/sys/bus/usb/devices")
    if not sys_usb.is_dir():
        return None

    probes: list[DiscoveredProbe] = []
    for dev_dir in sorted(sys_usb.iterdir()):
        # Skip USB interface sub-directories (which contain ':')
        if ":" in dev_dir.name or not (dev_dir / "idVendor").is_file():
            continue
        try:
            vid = int(_read_sysfs_str(dev_dir / "idVendor"), 16)
            pid = int(_read_sysfs_str(dev_dir / "idProduct"), 16)
        except ValueError:
            continue

        product = _read_sysfs_str(dev_dir / "product")
        manufacturer = _read_sysfs_str(dev_dir / "manufacturer")
        serial = _read_sysfs_str(dev_dir / "serial") or None

        iface_names: list[str] = []
        for iface_dir in dev_dir.glob(f"{dev_dir.name}:*"):
            if iname := _read_sysfs_str(iface_dir / "interface"):
                iface_names.append(iname)

        classified = _classify_usb_device(vid, pid, product, manufacturer, iface_names)
        if not classified:
            continue

        probe_type, model = classified
        # Check /dev/bus/usb/<busnum>/<devnum> read+write permission
        access_ok = True
        perm_hint = None
        busnum_s = _read_sysfs_str(dev_dir / "busnum")
        devnum_s = _read_sysfs_str(dev_dir / "devnum")
        if busnum_s.isdigit() and devnum_s.isdigit():
            dev_node = Path(f"/dev/bus/usb/{int(busnum_s):03d}/{int(devnum_s):03d}")
            if dev_node.exists() and not os.access(dev_node, os.R_OK | os.W_OK):
                access_ok = False
                perm_hint = (
                    f"No write permission on {dev_node}. Install OpenOCD udev rules "
                    f"(60-openocd.rules) and replug the probe."
                )

        probes.append(DiscoveredProbe(
            probe_type=probe_type,
            model=model,
            vid_pid=f"{vid:04x}:{pid:04x}",
            serial=serial,
            manufacturer=manufacturer or None,
            usb_access_ok=access_ok,
            permission_hint=perm_hint,
        ))
    return probes


def _scan_pyusb_fallback() -> list[DiscoveredProbe]:
    probes: list[DiscoveredProbe] = []
    try:
        import usb.core
        import usb.util
        for dev in usb.core.find(find_all=True) or []:
            vid = int(dev.idVendor)
            pid = int(dev.idProduct)
            product = ""
            manufacturer = ""
            serial = None
            access_ok = True
            try:
                product = usb.util.get_string(dev, dev.iProduct) or ""
                manufacturer = usb.util.get_string(dev, dev.iManufacturer) or ""
                serial = usb.util.get_string(dev, dev.iSerialNumber) or None
            except Exception:
                access_ok = False
            classified = _classify_usb_device(vid, pid, product, manufacturer, [])
            if classified:
                probe_type, model = classified
                probes.append(DiscoveredProbe(
                    probe_type=probe_type,
                    model=model,
                    vid_pid=f"{vid:04x}:{pid:04x}",
                    serial=serial,
                    manufacturer=manufacturer or None,
                    usb_access_ok=access_ok,
                    permission_hint=None if access_ok else "USB string read denied; check udev rules.",
                ))
    except Exception:
        pass
    return probes


def discover_probes_and_ports() -> dict:
    """
    Discovers all connected debug probes (ST-Link V3/V2, DAPLink/CMSIS-DAP, J-Link, BMP)
    and serial ports, automatically correlating companion VCP serial ports on probes.
    """
    probes = _scan_linux_sysfs_usb()
    if probes is None:
        probes = _scan_pyusb_fallback()

    probe_serials = {p.serial: p for p in probes if p.serial}
    by_id_map = build_serial_by_id_map()
    serial_ports: list[DiscoveredSerialPort] = []

    for p in sorted(list_ports.comports(), key=lambda item: item.device):
        # Skip unpopulated Linux legacy /dev/ttyS* phantom nodes to keep LLM output concise
        if (
            p.device.startswith("/dev/ttyS")
            and (not p.description or p.description == "n/a")
            and (not p.hwid or p.hwid == "n/a")
        ):
            continue
        vid_pid = f"{p.vid:04x}:{p.pid:04x}" if p.vid is not None and p.pid is not None else None
        desc = p.description or ""
        desc_lower = f"{desc} {p.manufacturer or ''} {p.product or ''}".lower()

        by_id_p = by_id_map.get(p.device)
        usb_iface = _extract_usb_interface(by_id_p, getattr(p, "location", None))
        role = "generic_uart"
        if p.serial_number and p.serial_number in probe_serials:
            matched_probe = probe_serials[p.serial_number]
            if matched_probe.probe_type == "bmp" and (usb_iface == "if00" or "gdb" in desc_lower):
                role = "bmp_gdb_server (Black Magic Probe GDB RSP port; pass via `remote=`)"
            else:
                matched_probe.companion_serial_ports.append(p.device)
                role = f"probe_vcp ({matched_probe.probe_type} companion UART, often PX4 NSH)"
        elif any(k in desc_lower for k in ("px4", "fmu", "pixhawk", "auterion", "mavlink")):
            role = "px4_usb_cdc"
        elif any(k in desc_lower for k in ("stlink", "st-link", "cmsis-dap", "daplink", "j-link")):
            role = "probe_vcp"
        elif any(k in desc_lower for k in ("ftdi", "cp210", "ch340", "ch341", "pl2303", "uart")):
            role = "usb_uart_bridge (candidate PX4 NSH)"

        serial_ports.append(DiscoveredSerialPort(
            device=p.device,
            description=desc,
            vid_pid=vid_pid,
            serial=p.serial_number,
            manufacturer=p.manufacturer,
            likely_role=role,
            by_id_path=by_id_p,
            usb_interface=usb_iface,
        ))

    supported_probes = [pr for pr in probes if pr.probe_type in ("stlink", "daplink", "jlink")]
    recommended_probe = supported_probes[0].probe_type if supported_probes else None
    recommended_nsh = None
    for sp in serial_ports:
        if "probe_vcp" in sp.likely_role or "usb_uart_bridge" in sp.likely_role:
            recommended_nsh = sp.device
            break

    return {
        "probes": [asdict(pr) for pr in probes],
        "serial_ports": [asdict(sp) for sp in serial_ports],
        "recommended": {
            "probe": recommended_probe,
            "probe_serial": supported_probes[0].serial if len(supported_probes) == 1 else None,
            "nsh_port": recommended_nsh,
        },
    }
