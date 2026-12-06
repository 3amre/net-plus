# NetPulse Master — Zero-Dependency Full-Stack & Infrastructure Ops Lab

**NetPulse Master** is a complete, runnable, **zero-dependency** infrastructure monitoring dashboard, network telemetry probe, and technical interview simulator built exclusively with the **Python 3 standard library** and **vanilla HTML5 / CSS3 / ES6+ JavaScript**—paired with a full enterprise **Reference Pack** covering **Java 17 (Spring Boot 3 + JWT + JPA)**, **Linux Server Hardening (Nginx + systemd + UFW + sysctl)**, and **Cisco CCNP ENCOR 350-401 (OSPF, eBGP, VLANs, RSTP, HSRP, RESTCONF/YANG)**.

> **Zero External Installs:** No `pip install`, no `npm install`, no `mvn`, and no Docker images are required to run the live platform.

---

## Architecture Diagram

```mermaid
flowchart LR
    Browser["Vanilla ES6+ Web UI\n(web/index.html, style.css, app.js)"]
    Server["Multi-Threaded Python HTTP Server\n(server.py: ThreadingHTTPServer)"]
    Auth["Stateless HMAC-SHA256 Auth\n(hmac + hashlib + base64)"]
    DB[("SQLite 3 Database\nnetpulse.db\nusers / devices / alerts")]
    Probe["Zero-Dep Probe Engine\n(net_probe.py: socket, urllib, ctypes)"]
    Ref["Enterprise Reference Pack\n(Java 17 / Linux / Cisco CCNP)"]
    CLI["CLI Study Simulator\n(drill_cli.py: 24 Scenarios)"]

    Browser -- "HTTP/JSON (Fetch API + Bearer Token)" --> Server
    Server --> Auth
    Server -- "Parameterized SQL" --> DB
    Server -- "TCP / HTTP / Local OS" --> Probe
    Server -- "Safe Read (realpath)" --> Ref
    CLI -. "Self-Test & Interactive Drills" .- Ref
```

---

## Quick Start

### 1. Launch the Web Dashboard & REST API
```bash
python3 run_app.py
```
*(On Windows if `python` is used instead of `python3`, run `python run_app.py`.)*

Open your browser at **http://127.0.0.1:8080**.
- **Demo Admin Credentials:** `admin` / `NetPulse2026!` (also available via the **Fill Demo Admin** button inside the UI Sign In modal)
- **Read-Only Viewer Credentials:** `viewer` / `Viewer2026!`

### 2. Run the Interactive CCNP / Linux / Web CLI Simulator
```bash
python3 drill_cli.py
python3 drill_cli.py --track cisco --count 8
python3 drill_cli.py --self-test
```

### 3. Run Standalone Network & Local OS Probes
```bash
python3 net_probe.py --mode local
python3 net_probe.py --mode tcp --host 127.0.0.1 --port 8080
python3 net_probe.py --mode http --host 127.0.0.1 --port 8080 --path /api/health
```

---

## Project Structure

```text
├── README.md                              # English technical documentation
├── README_FR.md                           # French documentation (recruiter-ready)
├── STUDY_AND_INTERVIEW_GUIDE_EN_FR.md     # 30-day review plan + EN/FR 3-min pitch
├── run_app.py                             # 1-command launcher (DB init, seed, HTTP server)
├── server.py                              # Multi-threaded REST API, SQLite CRUD, HMAC auth
├── net_probe.py                           # TCP socket, HTTP status, & OS CPU/RAM/Disk probe
├── drill_cli.py                           # 24-question interactive CCNP/Linux/Web CLI trainer
├── web/                                   # Dark-mode single-page operations dashboard
│   ├── index.html
│   ├── css/style.css
│   └── js/app.js
└── reference-pack/                        # Annotated enterprise code & configs
    ├── java-springboot/                   # DeviceEntity, DeviceRepository, SecurityConfigJwt, DeviceController
    ├── linux-admin/                       # netpulse-nginx.conf, netpulse.service, harden_server.sh
    └── cisco-ccnp/                        # topology.md, R1-WAN-BGP-OSPF.cfg, SW1-CORE-VLAN-HSRP.cfg, restconf_yang_demo.json
```

---

## REST API Endpoints

| Method | Endpoint | Auth | Description |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | Server uptime, Python version, SQLite status & counts |
| `POST` | `/api/login` | Public | Validates PBKDF2 password & issues HMAC-SHA256 Bearer token |
| `GET` | `/api/devices` | Public | Lists devices with `?type=`, `?status=`, `?q=` filters + KPI summary |
| `POST` | `/api/devices` | Bearer | Validates payload and inserts a new monitored node |
| `POST` | `/api/devices/<id>/probe` | Bearer | Runs `net_probe.py`, updates status/latency, creates alert if down |
| `DELETE` | `/api/devices/<id>` | Bearer | Removes device and cascades related alerts |
| `GET` | `/api/alerts` | Public | Returns recent incident alerts ordered newest-first |
| `POST` | `/api/alerts/<id>/ack` | Bearer | Marks an alert as acknowledged |
| `GET` | `/api/reference-files` | Public | Safely reads & returns all `reference-pack/` files for UI inspection |
| `GET` | `/api/system-metrics` | Public | Live local OS, CPU cores, RAM, and disk utilization |

---

## Security & Engineering Highlights

1. **Zero-Dependency Stateless Auth:** Passwords are salted and hashed with `hashlib.pbkdf2_hmac('sha256', ..., 120_000)`. Bearer tokens follow RFC 7515 (`header.payload.signature`) using `hmac` + `base64` and constant-time `hmac.compare_digest()`.
2. **SQL Injection Prevention:** Every SQLite query uses parameterized `?` placeholders.
3. **XSS & Path Traversal Defense:** Frontend DOM rendering escapes untrusted fields via `escapeHtml()`, and backend file serving validates canonical paths using `os.path.realpath()`.

---

## Technical Vocabulary Mapping (EN ↔ FR)

| English | Français |
| :--- | :--- |
| Reverse Proxy / Load Balancer | Proxy inverse / Répartiteur de charge |
| Stateless Authentication (JWT) | Authentification sans état (Jeton JWT) |
| Parameterized Query (SQLi defense) | Requête préparée / paramétrée |
| Three-Way Handshake (TCP) | Poignée de main en 3 étapes (SYN, SYN-ACK, ACK) |
| Default Gateway Redundancy (HSRP) | Redondance de passerelle par défaut |
| Trunk Port (802.1Q Tagging) | Port Trunk (étiquetage VLAN 802.1Q) |
| Kernel Sandboxing (`systemd`) | Isolation / cloisonnement noyau (`systemd`) |
| Latency / Round-Trip Time (RTT) | Latence / Temps d'aller-retour |
| High Availability (HA) | Haute Disponibilité (HA) |
| Principle of Least Privilege | Principe du moindre privilège |
