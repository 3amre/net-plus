#!/usr/bin/env python3
"""
net_probe.py — Zero-Dependency Network & Local OS Telemetry Probe
=================================================================

Purpose:
    Provides cross-platform (Linux, macOS, Windows) network reachability checks
    (TCP socket connect + HTTP status probing) and local host resource inspection
    (OS/kernel metadata, CPU count, disk usage, and memory statistics) using ONLY
    the Python 3 standard library.

Why this matters in infrastructure engineering:
    Production monitoring agents (Datadog, Prometheus exporters, Zabbix) often
    run in constrained environments. Understanding how a TCP 3-way handshake,
    HTTP status timing, and OS kernel interfaces (/proc on Linux, Win32 API via
    ctypes on Windows) actually work under the hood lets you debug network and
    system issues without relying on external black-box tools.

CLI Usage:
    python3 net_probe.py --mode local
    python3 net_probe.py --mode tcp --host 127.0.0.1 --port 8080
    python3 net_probe.py --mode http --host 127.0.0.1 --port 8080 --path /api/health
"""

from __future__ import annotations

import argparse
import ctypes
import json
import os
import platform
import shutil
import socket
import subprocess
import time
import urllib.error
import urllib.request
from typing import Any, Dict, Optional


def _round_ms(start_perf: float) -> float:
    """Convert elapsed time since `start_perf` (from time.perf_counter) to ms."""
    # time.perf_counter() uses the highest-resolution monotonic clock available
    # on the OS, avoiding wall-clock jumps from NTP adjustments.
    return round((time.perf_counter() - start_perf) * 1000.0, 2)


def _get_memory_info() -> Dict[str, Any]:
    """
    Collect physical RAM statistics cross-platform using Python stdlib only.

    - Linux: Parses /proc/meminfo (MemTotal, MemAvailable) directly from procfs.
    - Windows: Calls kernel32.GlobalMemoryStatusEx via built-in `ctypes`.
    - macOS: Queries `vm_stat` / `sysctl hw.memsize` via subprocess as a fallback.
    """
    system = platform.system().lower()

    if system == "linux":
        try:
            meminfo: Dict[str, int] = {}
            with open("/proc/meminfo", "r", encoding="utf-8") as fh:
                for line in fh:
                    parts = line.split(":")
                    if len(parts) == 2:
                        key = parts[0].strip()
                        # Values in /proc/meminfo are typically in kB (e.g., "16384256 kB")
                        val_tokens = parts[1].strip().split()
                        if val_tokens and val_tokens[0].isdigit():
                            meminfo[key] = int(val_tokens[0]) * 1024
            total = meminfo.get("MemTotal", 0)
            available = meminfo.get("MemAvailable", meminfo.get("MemFree", 0))
            used = max(0, total - available)
            percent = round((used / total) * 100.0, 1) if total > 0 else 0.0
            return {
                "total_mb": round(total / (1024 * 1024), 1),
                "used_mb": round(used / (1024 * 1024), 1),
                "available_mb": round(available / (1024 * 1024), 1),
                "used_percent": percent,
                "source": "/proc/meminfo",
            }
        except OSError:
            pass

    if system == "windows":
        try:
            # Define the Win32 MEMORYSTATUSEX struct for GlobalMemoryStatusEx.
            class MEMORYSTATUSEX(ctypes.Structure):
                _fields_ = [
                    ("dwLength", ctypes.c_ulong),
                    ("dwMemoryLoad", ctypes.c_ulong),
                    ("ullTotalPhys", ctypes.c_ulonglong),
                    ("ullAvailPhys", ctypes.c_ulonglong),
                    ("ullTotalPageFile", ctypes.c_ulonglong),
                    ("ullAvailPageFile", ctypes.c_ulonglong),
                    ("ullTotalVirtual", ctypes.c_ulonglong),
                    ("ullAvailVirtual", ctypes.c_ulonglong),
                    ("sullAvailExtendedVirtual", ctypes.c_ulonglong),
                ]

            stat = MEMORYSTATUSEX()
            stat.dwLength = ctypes.sizeof(MEMORYSTATUSEX)
            if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(stat)):
                total = stat.ullTotalPhys
                avail = stat.ullAvailPhys
                used = max(0, total - avail)
                return {
                    "total_mb": round(total / (1024 * 1024), 1),
                    "used_mb": round(used / (1024 * 1024), 1),
                    "available_mb": round(avail / (1024 * 1024), 1),
                    "used_percent": float(stat.dwMemoryLoad),
                    "source": "Win32 GlobalMemoryStatusEx",
                }
        except Exception:
            pass

    if system == "darwin":
        try:
            out = subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True, timeout=2)
            total = int(out.strip())
            return {
                "total_mb": round(total / (1024 * 1024), 1),
                "used_mb": None,
                "available_mb": None,
                "used_percent": None,
                "source": "sysctl hw.memsize",
            }
        except Exception:
            pass

    return {
        "total_mb": None,
        "used_mb": None,
        "available_mb": None,
        "used_percent": None,
        "source": "unavailable",
    }


def _get_uptime_and_load() -> Dict[str, Any]:
    """Read OS uptime and load average where supported by the host platform."""
    system = platform.system().lower()
    uptime_seconds: Optional[float] = None
    load_avg: Optional[list] = None

    if hasattr(os, "getloadavg"):
        try:
            load_avg = [round(x, 2) for x in os.getloadavg()]
        except OSError:
            load_avg = None

    if system == "linux":
        try:
            with open("/proc/uptime", "r", encoding="utf-8") as fh:
                uptime_seconds = round(float(fh.read().split()[0]), 1)
        except OSError:
            pass
    elif system == "windows":
        try:
            # GetTickCount64 returns milliseconds since system boot (64-bit unsigned).
            get_tick = ctypes.windll.kernel32.GetTickCount64
            get_tick.restype = ctypes.c_ulonglong
            uptime_seconds = round(get_tick() / 1000.0, 1)
        except Exception:
            pass

    return {"os_uptime_seconds": uptime_seconds, "load_average": load_avg}


def get_local_system_metrics(disk_path: Optional[str] = None) -> Dict[str, Any]:
    """
    Inspect local host health using standard library primitives:
    - platform.uname() for OS, hostname, kernel release, and CPU architecture
    - os.cpu_count() for logical processor count
    - shutil.disk_usage() for filesystem capacity and free space
    - _get_memory_info() for cross-platform RAM telemetry
    """
    target_path = disk_path or os.path.abspath(os.sep)
    uname = platform.uname()
    disk = shutil.disk_usage(target_path)
    disk_used_pct = round((disk.used / disk.total) * 100.0, 1) if disk.total > 0 else 0.0

    metrics = {
        "hostname": uname.node,
        "os": uname.system,
        "os_release": uname.release,
        "os_version": uname.version,
        "architecture": uname.machine,
        "python_version": platform.python_version(),
        "cpu_cores": os.cpu_count() or 1,
        "disk": {
            "path": target_path,
            "total_gb": round(disk.total / (1024 ** 3), 2),
            "used_gb": round(disk.used / (1024 ** 3), 2),
            "free_gb": round(disk.free / (1024 ** 3), 2),
            "used_percent": disk_used_pct,
        },
        "memory": _get_memory_info(),
        "telemetry": _get_uptime_and_load(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }
    return metrics


def probe_tcp(host: str, port: int, timeout: float = 2.5) -> Dict[str, Any]:
    """
    Perform a real Layer-4 TCP 3-way handshake test against (host, port).

    How it works:
        socket.create_connection() resolves DNS (supporting IPv4 & IPv6), opens
        a SOCK_STREAM socket, sends SYN, waits for SYN-ACK up to `timeout`
        seconds, completes ACK, and then immediately closes the socket cleanly.
        Measuring perf_counter() around connect gives the TCP RTT latency.
    """
    start = time.perf_counter()
    try:
        with socket.create_connection((host, int(port)), timeout=timeout) as sock:
            peer_ip = sock.getpeername()[0]
            latency_ms = _round_ms(start)
            status = "degraded" if latency_ms > 500.0 else "online"
            return {
                "reachable": True,
                "mode": "tcp",
                "host": host,
                "resolved_ip": peer_ip,
                "port": int(port),
                "latency_ms": latency_ms,
                "status": status,
                "detail": f"TCP handshake succeeded to {peer_ip}:{port} in {latency_ms} ms",
            }
    except socket.timeout:
        latency_ms = _round_ms(start)
        return {
            "reachable": False,
            "mode": "tcp",
            "host": host,
            "port": int(port),
            "latency_ms": latency_ms,
            "status": "offline",
            "detail": f"TCP connection timed out after {timeout}s (firewall drop or unreachable host)",
        }
    except OSError as exc:
        latency_ms = _round_ms(start)
        return {
            "reachable": False,
            "mode": "tcp",
            "host": host,
            "port": int(port),
            "latency_ms": latency_ms,
            "status": "offline",
            "detail": f"TCP connection failed: {exc}",
        }


def probe_http(
    host: str,
    port: int = 80,
    path: str = "/api/health",
    timeout: float = 3.0,
    use_https: bool = False,
) -> Dict[str, Any]:
    """
    Perform an Application-Layer (L7) HTTP/HTTPS probe using `urllib.request`.

    Why L7 matters beyond L4 TCP:
        A server's TCP port 80/443/8080 can accept connections even when the
        upstream web worker is deadlocked or returning HTTP 502/503 errors.
        Checking the actual HTTP status code verifies end-to-end application health.
    """
    if host.startswith("http://") or host.startswith("https://"):
        url = host
    else:
        scheme = "https" if (use_https or int(port) == 443) else "http"
        clean_path = path if path.startswith("/") else f"/{path}"
        url = f"{scheme}://{host}:{int(port)}{clean_path}"

    req = urllib.request.Request(
        url,
        method="GET",
        headers={"User-Agent": "NetPulse-Master-Probe/1.0"},
    )
    start = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            http_code = resp.getcode()
            latency_ms = _round_ms(start)
            # 2xx/3xx responses indicate healthy/redirecting HTTP endpoints;
            # >= 500 or high latency marks the node degraded.
            if 200 <= http_code < 400:
                status = "degraded" if latency_ms > 800.0 else "online"
            else:
                status = "degraded"
            return {
                "reachable": True,
                "mode": "http",
                "url": url,
                "http_status": http_code,
                "latency_ms": latency_ms,
                "status": status,
                "detail": f"HTTP {http_code} from {url} in {latency_ms} ms",
            }
    except urllib.error.HTTPError as exc:
        # HTTPError means the server responded, just with an error status (4xx/5xx).
        latency_ms = _round_ms(start)
        return {
            "reachable": exc.code < 500,
            "mode": "http",
            "url": url,
            "http_status": exc.code,
            "latency_ms": latency_ms,
            "status": "degraded" if exc.code < 500 else "offline",
            "detail": f"HTTP {exc.code} {exc.reason} from {url}",
        }
    except Exception as exc:
        latency_ms = _round_ms(start)
        return {
            "reachable": False,
            "mode": "http",
            "url": url,
            "http_status": None,
            "latency_ms": latency_ms,
            "status": "offline",
            "detail": f"HTTP probe failed for {url}: {exc}",
        }


def probe_device(
    ip_address: str,
    port: int,
    probe_mode: str = "tcp",
    timeout: float = 2.0,
) -> Dict[str, Any]:
    """
    Unified dispatcher called by server.py when probing any monitored device.
    Supports 'local', 'http', and 'tcp' modes.
    """
    mode = (probe_mode or "tcp").strip().lower()

    if mode == "local":
        start = time.perf_counter()
        metrics = get_local_system_metrics()
        latency_ms = _round_ms(start)
        disk_pct = metrics["disk"]["used_percent"]
        mem_pct = metrics["memory"].get("used_percent") or 0.0
        status = "degraded" if (disk_pct > 90.0 or mem_pct > 92.0) else "online"
        return {
            "reachable": True,
            "mode": "local",
            "host": ip_address,
            "port": int(port),
            "latency_ms": latency_ms,
            "status": status,
            "detail": (
                f"Local OS {metrics['os']} ({metrics['cpu_cores']} vCPU, "
                f"Disk {disk_pct}% used, RAM {mem_pct}% used)"
            ),
            "system_metrics": metrics,
        }

    if mode == "http":
        # For local server self-checks, target /api/health if probing port 8080 on loopback.
        path = "/api/health" if (ip_address in ("127.0.0.1", "localhost") and int(port) == 8080) else "/"
        return probe_http(ip_address, int(port), path=path, timeout=timeout)

    return probe_tcp(ip_address, int(port), timeout=timeout)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NetPulse Master — Zero-Dependency Network & Local OS Probe"
    )
    parser.add_argument(
        "--mode",
        choices=["local", "tcp", "http"],
        default="local",
        help="Probe mode: local OS metrics, TCP port handshake, or HTTP status check",
    )
    parser.add_argument("--host", default="127.0.0.1", help="Target hostname or IP")
    parser.add_argument("--port", type=int, default=8080, help="Target TCP/HTTP port")
    parser.add_argument("--path", default="/api/health", help="HTTP URI path")
    parser.add_argument("--timeout", type=float, default=2.5, help="Socket timeout (seconds)")
    args = parser.parse_args()

    if args.mode == "local":
        result = get_local_system_metrics()
    elif args.mode == "http":
        result = probe_http(args.host, args.port, path=args.path, timeout=args.timeout)
    else:
        result = probe_tcp(args.host, args.port, timeout=args.timeout)

    print(json.dumps(result, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
