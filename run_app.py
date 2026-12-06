#!/usr/bin/env python3
"""
run_app.py — One-Command Launcher for NetPulse Master
=====================================================

Purpose:
    Initializes the SQLite database (`netpulse.db`), seeds realistic sample
    enterprise devices and alerts if the tables are empty, and starts the
    multi-threaded zero-dependency HTTP server on port 8080.

Usage:
    python3 run_app.py
    python3 run_app.py --host 0.0.0.0 --port 8080
"""

from __future__ import annotations

import argparse
import os

import server


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Launch NetPulse Master (Zero-Dependency Infra Monitor & Study Lab)"
    )
    parser.add_argument(
        "--host",
        default=os.environ.get("NETPULSE_HOST", "127.0.0.1"),
        help="Bind IP address (default: 127.0.0.1)",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=int(os.environ.get("NETPULSE_PORT", "8080")),
        help="HTTP port (default: 8080)",
    )
    args = parser.parse_args()

    print("=" * 64)
    print("  NetPulse Master — Zero-Dependency Ops & Training Platform")
    print("=" * 64)
    print(f"  Database : {server.DB_PATH}")
    print(f"  Dashboard: http://{args.host}:{args.port}")
    print(f"  API Check: http://{args.host}:{args.port}/api/health")
    print("  Demo Auth: username=admin  |  password=NetPulse2026!")
    print("  CLI Drill: python3 drill_cli.py")
    print("=" * 64)

    server.run_server(host=args.host, port=args.port)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
