#!/usr/bin/env python3
"""
server.py — Zero-Dependency Multi-Threaded HTTP Server, REST API & SQLite Store
================================================================================

Purpose:
    Implements the NetPulse Master backend using ONLY Python 3 standard library
    modules (`http.server`, `sqlite3`, `json`, `hmac`, `hashlib`, `base64`,
    `threading`, `urllib.parse`, `os`, `mimetypes`, `secrets`, `time`).

Architecture Highlights (for study & technical interviews):
    1. Multi-Threaded HTTP Server:
       Uses `http.server.ThreadingHTTPServer` so concurrent browser requests
       and network probes do not block each other (each request runs on its own
       worker thread).
    2. Safe SQLite Persistence:
       Uses `sqlite3` with `PRAGMA foreign_keys = ON`, `Row` dictionary mapping,
       parameterized SQL (`?` placeholders) to eliminate SQL injection, and a
       `threading.Lock()` around write transactions.
    3. Stateless HMAC-SHA256 Token Auth (JWT Pattern without PyJWT):
       Passwords are stored using salted `hashlib.pbkdf2_hmac('sha256', ...)`.
       On `POST /api/login`, the server issues a Base64URL-encoded
       `header.payload.signature` token signed with HMAC-SHA256 and verified in
       constant time via `hmac.compare_digest()` to prevent timing attacks.
    4. Path Traversal Protection:
       Static web files (`web/`) and reference files (`reference-pack/`) are
       resolved with `os.path.realpath()` and verified to reside inside their
       designated base directories before reading.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import mimetypes
import os
import re
import secrets
import sqlite3
import threading
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

import net_probe

# ---------------------------------------------------------------------------
# Configuration & Constants
# ---------------------------------------------------------------------------

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DB_PATH = os.environ.get("NETPULSE_DB", os.path.join(BASE_DIR, "netpulse.db"))
WEB_DIR = os.path.join(BASE_DIR, "web")
REF_DIR = os.path.join(BASE_DIR, "reference-pack")

# Token signing key: in production, inject via environment secret manager.
# Generating a random runtime fallback guarantees no hard-coded secret is reused
# across restarts unless NETPULSE_SECRET is explicitly configured.
TOKEN_SECRET = os.environ.get("NETPULSE_SECRET") or secrets.token_hex(32)
TOKEN_TTL_SECONDS = 3600  # 1 hour token lifetime

SERVER_START_TIME = time.time()
DB_WRITE_LOCK = threading.Lock()

# Allowed values for strict input validation
ALLOWED_DEVICE_TYPES = {"router", "switch", "linux-server", "database", "api-gateway", "local", "firewall"}
ALLOWED_PROBE_MODES = {"tcp", "http", "local"}
ALLOWED_ENVIRONMENTS = {"prod", "staging", "lab"}


# ---------------------------------------------------------------------------
# Password Hashing & Stateless HMAC Token Helpers
# ---------------------------------------------------------------------------

def hash_password(password: str, salt: Optional[str] = None) -> Tuple[str, str]:
    """
    Derive a salted PBKDF2-HMAC-SHA256 password hash.
    Using 120,000 iterations slows down offline brute-force attacks while
    remaining fast enough for interactive logins.
    """
    salt_hex = salt or secrets.token_hex(16)
    derived = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt_hex.encode("utf-8"),
        120_000,
    )
    return derived.hex(), salt_hex


def verify_password(password: str, expected_hash: str, salt_hex: str) -> bool:
    """Verify a plaintext password against its stored PBKDF2 hash safely."""
    candidate_hash, _ = hash_password(password, salt=salt_hex)
    return hmac.compare_digest(candidate_hash, expected_hash)


def _b64url_encode(raw: bytes) -> str:
    """Encode bytes using URL-safe Base64 without padding (`=`), per RFC 7515."""
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    """Decode unpadded URL-safe Base64 string back into raw bytes."""
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def create_access_token(username: str, role: str, ttl_seconds: int = TOKEN_TTL_SECONDS) -> str:
    """
    Construct a stateless HS256 JWT-compatible token using stdlib `hmac` + `json`.
    Format: `<header_b64>.<payload_b64>.<signature_b64>`
    """
    now = int(time.time())
    header = {"alg": "HS256", "typ": "JWT"}
    payload = {
        "sub": username,
        "role": role,
        "iat": now,
        "exp": now + ttl_seconds,
        "iss": "netpulse-master",
    }
    header_b64 = _b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{header_b64}.{payload_b64}".encode("ascii")

    sig = hmac.new(TOKEN_SECRET.encode("utf-8"), signing_input, hashlib.sha256).digest()
    sig_b64 = _b64url_encode(sig)
    return f"{header_b64}.{payload_b64}.{sig_b64}"


def verify_access_token(token: str) -> Optional[Dict[str, Any]]:
    """
    Verify token signature and expiration in constant time.
    Returns decoded claims dict if valid, otherwise None.
    """
    if not token or token.count(".") != 2:
        return None
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        signing_input = f"{header_b64}.{payload_b64}".encode("ascii")
        expected_sig = hmac.new(
            TOKEN_SECRET.encode("utf-8"), signing_input, hashlib.sha256
        ).digest()
        expected_sig_b64 = _b64url_encode(expected_sig)

        # Constant-time comparison prevents byte-by-byte timing side-channels.
        if not hmac.compare_digest(sig_b64, expected_sig_b64):
            return None

        payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
        if int(payload.get("exp", 0)) < int(time.time()):
            return None
        return payload
    except Exception:
        return None


# ---------------------------------------------------------------------------
# SQLite Database Initialization & Seeding
# ---------------------------------------------------------------------------

def _utc_now() -> str:
    """Return ISO-8601 UTC timestamp string."""
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def get_db_connection(db_path: str = DB_PATH) -> sqlite3.Connection:
    """
    Create a SQLite connection configured with:
    - `sqlite3.Row` so rows behave like dictionaries
    - `PRAGMA foreign_keys = ON` so ON DELETE CASCADE works cleanly
    - `timeout=10.0` to gracefully wait if another thread holds a write lock
    """
    conn = sqlite3.connect(db_path, timeout=10.0, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON;")
    return conn


def init_db(db_path: str = DB_PATH) -> None:
    """Create the `users`, `devices`, and `alerts` tables if they do not exist."""
    with DB_WRITE_LOCK:
        conn = get_db_connection(db_path)
        try:
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS users (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    username TEXT NOT NULL UNIQUE,
                    password_hash TEXT NOT NULL,
                    salt TEXT NOT NULL,
                    role TEXT NOT NULL DEFAULT 'admin',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS devices (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    hostname TEXT NOT NULL UNIQUE,
                    ip_address TEXT NOT NULL,
                    port INTEGER NOT NULL DEFAULT 80,
                    device_type TEXT NOT NULL,
                    probe_mode TEXT NOT NULL DEFAULT 'tcp',
                    environment TEXT NOT NULL DEFAULT 'prod',
                    location TEXT NOT NULL DEFAULT 'Casablanca-DC1',
                    status TEXT NOT NULL DEFAULT 'unknown',
                    latency_ms REAL,
                    last_checked TEXT,
                    notes TEXT DEFAULT '',
                    created_at TEXT NOT NULL
                );

                CREATE TABLE IF NOT EXISTS alerts (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    device_id INTEGER,
                    hostname TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    message TEXT NOT NULL,
                    acknowledged INTEGER NOT NULL DEFAULT 0,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (device_id) REFERENCES devices(id) ON DELETE CASCADE
                );
                """
            )
            conn.commit()
        finally:
            conn.close()


def seed_data(db_path: str = DB_PATH) -> None:
    """
    Seed initial demo users, 6 realistic infrastructure devices, and 2 sample
    alerts if the database tables are empty. Idempotent across restarts.
    """
    now = _utc_now()
    with DB_WRITE_LOCK:
        conn = get_db_connection(db_path)
        try:
            user_count = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            if user_count == 0:
                admin_hash, admin_salt = hash_password("NetPulse2026!")
                viewer_hash, viewer_salt = hash_password("Viewer2026!")
                conn.executemany(
                    "INSERT INTO users (username, password_hash, salt, role, created_at) VALUES (?, ?, ?, ?, ?)",
                    [
                        ("admin", admin_hash, admin_salt, "admin", now),
                        ("viewer", viewer_hash, viewer_salt, "viewer", now),
                    ],
                )

            device_count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            if device_count == 0:
                sample_devices = [
                    (
                        "R1-EDGE-CASA",
                        "192.0.2.10",
                        22,
                        "router",
                        "tcp",
                        "prod",
                        "Casablanca-DC1",
                        "offline",
                        None,
                        None,
                        "Cisco IOS-XE WAN edge router (eBGP AS 65010 / OSPFv2 Area 0)",
                        now,
                    ),
                    (
                        "SW1-CORE-RABAT",
                        "198.51.100.20",
                        22,
                        "switch",
                        "tcp",
                        "prod",
                        "Rabat-Core",
                        "unknown",
                        None,
                        None,
                        "L3 Core Switch (802.1Q Trunks, HSRP VIP 10.10.10.1, RSTP)",
                        now,
                    ),
                    (
                        "SRV-LINUX-APP01",
                        "127.0.0.1",
                        8080,
                        "linux-server",
                        "http",
                        "prod",
                        "Casablanca-DC1",
                        "online",
                        1.2,
                        now,
                        "Ubuntu 24.04 LTS app node behind Nginx reverse proxy",
                        now,
                    ),
                    (
                        "SRV-DB-PROD01",
                        "203.0.113.50",
                        5432,
                        "database",
                        "tcp",
                        "prod",
                        "Casablanca-DC1",
                        "unknown",
                        None,
                        None,
                        "Primary relational DB node (port 5432)",
                        now,
                    ),
                    (
                        "API-GATEWAY-01",
                        "127.0.0.1",
                        8080,
                        "api-gateway",
                        "http",
                        "staging",
                        "Marrakech-POP",
                        "online",
                        1.5,
                        now,
                        "Spring Boot 3 / REST API Gateway health endpoint",
                        now,
                    ),
                    (
                        "LOCALHOST-NODE",
                        "127.0.0.1",
                        8080,
                        "local",
                        "local",
                        "lab",
                        "Local-Workstation",
                        "online",
                        0.4,
                        now,
                        "Local OS telemetry collector (CPU, RAM, Disk via stdlib)",
                        now,
                    ),
                ]
                conn.executemany(
                    """
                    INSERT INTO devices (
                        hostname, ip_address, port, device_type, probe_mode,
                        environment, location, status, latency_ms, last_checked,
                        notes, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    sample_devices,
                )

            alert_count = conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            if alert_count == 0:
                r1 = conn.execute(
                    "SELECT id FROM devices WHERE hostname = ?", ("R1-EDGE-CASA",)
                ).fetchone()
                r1_id = r1["id"] if r1 else None
                conn.executemany(
                    """
                    INSERT INTO alerts (device_id, hostname, severity, message, acknowledged, created_at)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    [
                        (
                            r1_id,
                            "R1-EDGE-CASA",
                            "WARNING",
                            "Initial seed check: RFC 5737 test IP 192.0.2.10:22 expected unreachable until lab tunnel is up.",
                            0,
                            now,
                        ),
                        (
                            None,
                            "SYSTEM",
                            "INFO",
                            "NetPulse Master zero-dependency SQLite store initialized and ready.",
                            1,
                            now,
                        ),
                    ],
                )
            conn.commit()
        finally:
            conn.close()


# ---------------------------------------------------------------------------
# Reference Pack Safe File Explorer Helper
# ---------------------------------------------------------------------------

def list_reference_files() -> List[Dict[str, Any]]:
    """
    Walk `reference-pack/` safely and return metadata + contents for each file.
    Used by `GET /api/reference-files` so the web UI can display Java, Linux,
    and Cisco CCNP configs side-by-side with live infrastructure monitoring.
    """
    results: List[Dict[str, Any]] = []
    if not os.path.isdir(REF_DIR):
        return results

    real_base = os.path.realpath(REF_DIR)
    for root, dirs, files in os.walk(real_base):
        dirs.sort()
        for fname in sorted(files):
            full_path = os.path.realpath(os.path.join(root, fname))
            # Guard against symlink escapes outside REF_DIR.
            if not full_path.startswith(real_base + os.sep):
                continue
            rel_path = os.path.relpath(full_path, real_base).replace("\\", "/")
            category = rel_path.split("/")[0] if "/" in rel_path else "general"
            ext = os.path.splitext(fname)[1].lstrip(".").lower()
            try:
                with open(full_path, "r", encoding="utf-8") as fh:
                    content = fh.read()
            except OSError:
                content = ""
            results.append(
                {
                    "path": rel_path,
                    "name": fname,
                    "category": category,
                    "extension": ext,
                    "size_bytes": len(content.encode("utf-8")),
                    "content": content,
                }
            )
    return results


# ---------------------------------------------------------------------------
# HTTP Request Handler (REST API + Static Web Dashboard)
# ---------------------------------------------------------------------------

class NetPulseHandler(BaseHTTPRequestHandler):
    """Handles static web assets and JSON REST API routes."""

    server_version = "NetPulseMaster/1.0"

    def log_message(self, format: str, *args: Any) -> None:
        """Compact timestamped server access log."""
        ts = time.strftime("%H:%M:%S")
        print(f"[{ts}] {self.address_string()} - {format % args}")

    # --- Response helpers ---

    def _send_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload, indent=2).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _send_error_json(self, status: int, message: str) -> None:
        self._send_json(status, {"error": message, "status": status})

    def _read_json_body(self) -> Optional[Dict[str, Any]]:
        """Parse request body as JSON with a 1 MiB safety limit."""
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None
        if length <= 0:
            return {}
        if length > 1024 * 1024:
            return None
        raw = self.rfile.read(length)
        try:
            data = json.loads(raw.decode("utf-8"))
            return data if isinstance(data, dict) else None
        except Exception:
            return None

    def _require_auth(self) -> Optional[Dict[str, Any]]:
        """
        Extract and validate `Authorization: Bearer <token>`.
        Returns claims dict or sends HTTP 401 and returns None.
        """
        auth_header = self.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            self._send_error_json(
                HTTPStatus.UNAUTHORIZED,
                "Missing or invalid Authorization header. Sign in via POST /api/login.",
            )
            return None
        token = auth_header[len("Bearer "):].strip()
        claims = verify_access_token(token)
        if not claims:
            self._send_error_json(
                HTTPStatus.UNAUTHORIZED,
                "Token expired or signature verification failed. Please sign in again.",
            )
            return None
        return claims

    # --- Static file serving ---

    def _serve_static(self, req_path: str) -> None:
        clean_path = "/" if req_path in ("", "/") else req_path
        rel_path = "index.html" if clean_path == "/" else clean_path.lstrip("/")

        real_web_dir = os.path.realpath(WEB_DIR)
        candidate = os.path.realpath(os.path.join(real_web_dir, rel_path))

        # Prevent directory traversal (`GET /../../etc/passwd`).
        if not (candidate == real_web_dir or candidate.startswith(real_web_dir + os.sep)):
            self._send_error_json(HTTPStatus.FORBIDDEN, "Access denied")
            return

        if not os.path.isfile(candidate):
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Static file not found: {clean_path}")
            return

        mime_type, _ = mimetypes.guess_type(candidate)
        if candidate.endswith(".js"):
            mime_type = "application/javascript; charset=utf-8"
        elif candidate.endswith(".css"):
            mime_type = "text/css; charset=utf-8"
        elif candidate.endswith(".html"):
            mime_type = "text/html; charset=utf-8"
        else:
            mime_type = mime_type or "application/octet-stream"

        with open(candidate, "rb") as fh:
            data = fh.read()

        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", mime_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(data)

    # --- HTTP Method Dispatchers ---

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path
        query = parse_qs(parsed.query)

        if path == "/api/health":
            self._handle_health()
        elif path == "/api/devices":
            self._handle_list_devices(query)
        elif path == "/api/alerts":
            self._handle_list_alerts(query)
        elif path == "/api/reference-files":
            self._handle_reference_files(query)
        elif path == "/api/system-metrics":
            self._send_json(HTTPStatus.OK, net_probe.get_local_system_metrics())
        elif not path.startswith("/api/"):
            self._serve_static(path)
        else:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown endpoint: GET {path}")

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        if path == "/api/login":
            self._handle_login()
            return

        if path == "/api/devices":
            claims = self._require_auth()
            if claims:
                self._handle_create_device()
            return

        probe_match = re.fullmatch(r"/api/devices/(\d+)/probe", path)
        if probe_match:
            claims = self._require_auth()
            if claims:
                self._handle_probe_device(int(probe_match.group(1)))
            return

        ack_match = re.fullmatch(r"/api/alerts/(\d+)/ack", path)
        if ack_match:
            claims = self._require_auth()
            if claims:
                self._handle_ack_alert(int(ack_match.group(1)))
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown endpoint: POST {path}")

    def do_DELETE(self) -> None:
        parsed = urlparse(self.path)
        path = parsed.path

        del_match = re.fullmatch(r"/api/devices/(\d+)", path)
        if del_match:
            claims = self._require_auth()
            if claims:
                self._handle_delete_device(int(del_match.group(1)))
            return

        self._send_error_json(HTTPStatus.NOT_FOUND, f"Unknown endpoint: DELETE {path}")

    # --- API Endpoint Handlers ---

    def _handle_health(self) -> None:
        import platform

        conn = get_db_connection()
        try:
            dev_count = conn.execute("SELECT COUNT(*) FROM devices").fetchone()[0]
            alert_count = conn.execute(
                "SELECT COUNT(*) FROM alerts WHERE acknowledged = 0"
            ).fetchone()[0]
            db_status = "connected"
        except Exception as exc:
            dev_count = 0
            alert_count = 0
            db_status = f"error: {exc}"
        finally:
            conn.close()

        self._send_json(
            HTTPStatus.OK,
            {
                "status": "healthy" if db_status == "connected" else "degraded",
                "service": "NetPulse Master API",
                "uptime_seconds": round(time.time() - SERVER_START_TIME, 1),
                "python_version": platform.python_version(),
                "database": {
                    "status": db_status,
                    "engine": "sqlite3",
                    "device_count": dev_count,
                    "unacknowledged_alerts": alert_count,
                },
                "timestamp": _utc_now(),
            },
        )

    def _handle_login(self) -> None:
        body = self._read_json_body()
        if body is None:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid JSON request body")
            return

        username = str(body.get("username", "")).strip()
        password = str(body.get("password", ""))

        if not username or not password:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Username and password are required")
            return

        conn = get_db_connection()
        try:
            user = conn.execute(
                "SELECT id, username, password_hash, salt, role FROM users WHERE username = ?",
                (username,),
            ).fetchone()
        finally:
            conn.close()

        if not user or not verify_password(password, user["password_hash"], user["salt"]):
            self._send_error_json(HTTPStatus.UNAUTHORIZED, "Invalid username or password")
            return

        token = create_access_token(user["username"], user["role"])
        self._send_json(
            HTTPStatus.OK,
            {
                "token": token,
                "token_type": "Bearer",
                "expires_in": TOKEN_TTL_SECONDS,
                "user": {
                    "id": user["id"],
                    "username": user["username"],
                    "role": user["role"],
                },
            },
        )

    def _handle_list_devices(self, query: Dict[str, List[str]]) -> None:
        device_type = query.get("type", [""])[0].strip().lower()
        status_filter = query.get("status", [""])[0].strip().lower()
        search_q = query.get("q", [""])[0].strip().lower()

        sql = "SELECT * FROM devices WHERE 1=1"
        params: List[Any] = []

        if device_type and device_type != "all":
            sql += " AND LOWER(device_type) = ?"
            params.append(device_type)
        if status_filter and status_filter != "all":
            sql += " AND LOWER(status) = ?"
            params.append(status_filter)
        if search_q:
            sql += " AND (LOWER(hostname) LIKE ? OR LOWER(ip_address) LIKE ? OR LOWER(location) LIKE ? OR LOWER(notes) LIKE ?)"
            like_term = f"%{search_q}%"
            params.extend([like_term, like_term, like_term, like_term])

        sql += " ORDER BY id ASC"

        conn = get_db_connection()
        try:
            rows = [dict(r) for r in conn.execute(sql, params).fetchall()]
            all_rows = [dict(r) for r in conn.execute("SELECT status, latency_ms FROM devices").fetchall()]
        finally:
            conn.close()

        latencies = [r["latency_ms"] for r in all_rows if r["latency_ms"] is not None]
        summary = {
            "total": len(all_rows),
            "online": sum(1 for r in all_rows if r["status"] == "online"),
            "degraded": sum(1 for r in all_rows if r["status"] == "degraded"),
            "offline": sum(1 for r in all_rows if r["status"] == "offline"),
            "unknown": sum(1 for r in all_rows if r["status"] == "unknown"),
            "avg_latency_ms": round(sum(latencies) / len(latencies), 2) if latencies else None,
        }

        self._send_json(HTTPStatus.OK, {"devices": rows, "summary": summary})

    def _handle_create_device(self) -> None:
        body = self._read_json_body()
        if body is None:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Invalid JSON request body")
            return

        hostname = str(body.get("hostname", "")).strip()
        ip_address = str(body.get("ip_address", "")).strip()
        device_type = str(body.get("device_type", "linux-server")).strip().lower()
        probe_mode = str(body.get("probe_mode", "tcp")).strip().lower()
        environment = str(body.get("environment", "prod")).strip().lower()
        location = str(body.get("location", "Casablanca-DC1")).strip()
        notes = str(body.get("notes", "")).strip()

        try:
            port = int(body.get("port", 80))
        except (TypeError, ValueError):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Port must be an integer between 1 and 65535")
            return

        # Strict domain validation before hitting SQLite.
        if not hostname or len(hostname) > 64 or not re.fullmatch(r"[A-Za-z0-9._-]+", hostname):
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                "Invalid hostname (1-64 chars, alphanumeric, '.', '_', '-' only)",
            )
            return
        if not ip_address or len(ip_address) > 255:
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Valid IP address or FQDN is required")
            return
        if not (1 <= port <= 65535):
            self._send_error_json(HTTPStatus.BAD_REQUEST, "Port must be between 1 and 65535")
            return
        if device_type not in ALLOWED_DEVICE_TYPES:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                f"device_type must be one of: {', '.join(sorted(ALLOWED_DEVICE_TYPES))}",
            )
            return
        if probe_mode not in ALLOWED_PROBE_MODES:
            self._send_error_json(
                HTTPStatus.BAD_REQUEST,
                f"probe_mode must be one of: {', '.join(sorted(ALLOWED_PROBE_MODES))}",
            )
            return
        if environment not in ALLOWED_ENVIRONMENTS:
            environment = "lab"

        now = _utc_now()
        with DB_WRITE_LOCK:
            conn = get_db_connection()
            try:
                cur = conn.execute(
                    """
                    INSERT INTO devices (
                        hostname, ip_address, port, device_type, probe_mode,
                        environment, location, status, notes, created_at
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 'unknown', ?, ?)
                    """,
                    (hostname, ip_address, port, device_type, probe_mode, environment, location, notes, now),
                )
                device_id = cur.lastrowid
                conn.commit()
                created = dict(
                    conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
                )
            except sqlite3.IntegrityError:
                self._send_error_json(
                    HTTPStatus.CONFLICT, f"A device with hostname '{hostname}' already exists"
                )
                return
            finally:
                conn.close()

        self._send_json(HTTPStatus.CREATED, {"device": created, "message": "Device added to inventory"})

    def _handle_probe_device(self, device_id: int) -> None:
        body = self._read_json_body() or {}
        try:
            timeout = min(max(float(body.get("timeout", 1.8)), 0.3), 10.0)
        except (TypeError, ValueError):
            timeout = 1.8

        conn = get_db_connection()
        try:
            row = conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
        finally:
            conn.close()

        if not row:
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Device id={device_id} not found")
            return

        device = dict(row)
        # Execute live probe OUTSIDE the DB write lock so other threads stay responsive.
        probe_result = net_probe.probe_device(
            device["ip_address"],
            device["port"],
            probe_mode=device["probe_mode"],
            timeout=timeout,
        )

        now = _utc_now()
        new_status = probe_result["status"]
        latency_ms = probe_result["latency_ms"]
        alert_created: Optional[Dict[str, Any]] = None

        with DB_WRITE_LOCK:
            conn = get_db_connection()
            try:
                conn.execute(
                    """
                    UPDATE devices
                    SET status = ?, latency_ms = ?, last_checked = ?
                    WHERE id = ?
                    """,
                    (new_status, latency_ms, now, device_id),
                )
                if not probe_result["reachable"] or new_status in ("offline", "degraded"):
                    severity = "CRITICAL" if new_status == "offline" else "WARNING"
                    cur = conn.execute(
                        """
                        INSERT INTO alerts (device_id, hostname, severity, message, acknowledged, created_at)
                        VALUES (?, ?, ?, ?, 0, ?)
                        """,
                        (device_id, device["hostname"], severity, probe_result["detail"], now),
                    )
                    alert_created = dict(
                        conn.execute("SELECT * FROM alerts WHERE id = ?", (cur.lastrowid,)).fetchone()
                    )
                conn.commit()
                updated_device = dict(
                    conn.execute("SELECT * FROM devices WHERE id = ?", (device_id,)).fetchone()
                )
            finally:
                conn.close()

        self._send_json(
            HTTPStatus.OK,
            {
                "device": updated_device,
                "probe_result": probe_result,
                "alert_created": alert_created,
            },
        )

    def _handle_delete_device(self, device_id: int) -> None:
        with DB_WRITE_LOCK:
            conn = get_db_connection()
            try:
                existing = conn.execute(
                    "SELECT id, hostname FROM devices WHERE id = ?", (device_id,)
                ).fetchone()
                if not existing:
                    self._send_error_json(HTTPStatus.NOT_FOUND, f"Device id={device_id} not found")
                    return
                conn.execute("DELETE FROM devices WHERE id = ?", (device_id,))
                conn.commit()
            finally:
                conn.close()

        self._send_json(
            HTTPStatus.OK,
            {"deleted_id": device_id, "hostname": existing["hostname"], "message": "Device deleted"},
        )

    def _handle_list_alerts(self, query: Dict[str, List[str]]) -> None:
        try:
            limit = min(max(int(query.get("limit", ["50"])[0]), 1), 200)
        except ValueError:
            limit = 50

        conn = get_db_connection()
        try:
            rows = [
                dict(r)
                for r in conn.execute(
                    "SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,)
                ).fetchall()
            ]
        finally:
            conn.close()

        self._send_json(HTTPStatus.OK, {"alerts": rows})

    def _handle_ack_alert(self, alert_id: int) -> None:
        with DB_WRITE_LOCK:
            conn = get_db_connection()
            try:
                row = conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                if not row:
                    self._send_error_json(HTTPStatus.NOT_FOUND, f"Alert id={alert_id} not found")
                    return
                conn.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
                conn.commit()
                updated = dict(
                    conn.execute("SELECT * FROM alerts WHERE id = ?", (alert_id,)).fetchone()
                )
            finally:
                conn.close()

        self._send_json(HTTPStatus.OK, {"alert": updated, "message": "Alert acknowledged"})

    def _handle_reference_files(self, query: Dict[str, List[str]]) -> None:
        files = list_reference_files()
        target_path = query.get("path", [""])[0].strip()
        if target_path:
            for item in files:
                if item["path"] == target_path:
                    self._send_json(HTTPStatus.OK, {"file": item})
                    return
            self._send_error_json(HTTPStatus.NOT_FOUND, f"Reference file not found: {target_path}")
            return

        self._send_json(HTTPStatus.OK, {"files": files, "count": len(files)})


def run_server(host: str = "127.0.0.1", port: int = 8080) -> None:
    """Initialize DB/seed data and start the multi-threaded HTTP server."""
    init_db()
    seed_data()
    server = ThreadingHTTPServer((host, port), NetPulseHandler)
    print(f"[NetPulse Master] Listening on http://{host}:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\n[NetPulse Master] Shutting down cleanly...")
    finally:
        server.server_close()


if __name__ == "__main__":
    run_server()
