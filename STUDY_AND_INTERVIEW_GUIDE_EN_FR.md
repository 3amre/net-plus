# NetPulse Master — 30-Day Study, Code Walkthrough & Interview Guide (EN / FR)

This guide transforms **NetPulse Master** into an actionable 30-day technical reactivation program covering **Python/REST APIs, Java 17 Spring Boot, Linux Administration, and Cisco CCNP ENCOR (350-401)**, complete with line-by-line architecture explanations and a **3-minute bilingual interview pitch**.

---

## Part 1: 30-Day Reactivation & Mastery Plan

### Week 1 — Python Core, HTTP/REST & Security Fundamentals
- **Day 1:** Run `python3 run_app.py` and explore every API route using `curl` or the dashboard Network DevTools tab.
- **Day 2:** Read `server.py` lines 1–135 (`hash_password`, `create_access_token`, `verify_access_token`). Explain why `hmac.compare_digest()` prevents timing attacks.
- **Day 3:** Read `server.py` lines 140–290 (`init_db`, `seed_data`, `PRAGMA foreign_keys = ON`). Write 5 SQLite queries (`JOIN`, `GROUP BY`, `INDEX`) against `netpulse.db`.
- **Day 4:** Trace `server.py` `NetPulseHandler` (`do_GET`, `do_POST`, `do_DELETE`) and `_serve_static()` path-traversal defense (`os.path.realpath`).
- **Day 5:** Study `net_probe.py`: trace `probe_tcp()` (Layer 4 SYN/SYN-ACK timing) vs `probe_http()` (Layer 7 status code verification) vs `get_local_system_metrics()`.
- **Day 6:** Read `web/js/app.js` completely. Focus on `apiFetch()`, `escapeHtml()` XSS defense, and event delegation (`#devices-tbody`).
- **Day 7:** Run `python3 drill_cli.py --track web --count 8` and review every explanation until 100% score.

### Week 2 — Java 17, Spring Boot 3, JPA & Stateless JWT
- **Day 8:** Inspect `reference-pack/java-springboot/DeviceEntity.java`. Compare its `@Entity`, `@Table(indexes=...)`, and `@PrePersist` to `server.py`'s SQLite `CREATE TABLE`.
- **Day 9:** Study `DeviceRepository.java`: contrast Derived Query Methods (`findByStatusOrderByIdAsc`) with custom `@Query` JPQL (`@Param("term")`).
- **Day 10:** Study `SecurityConfigJwt.java`: trace how `OncePerRequestFilter` extracts `Bearer <token>`, populates `SecurityContextHolder`, and why `SessionCreationPolicy.STATELESS` is used.
- **Day 11:** Study `DeviceController.java`: Constructor Injection vs `@Autowired`, `@Valid @RequestBody`, `ResponseEntity.created(URI)`, and `409 Conflict`.
- **Day 12:** Practice explaining the **N+1 Select problem** (`JOIN FETCH` / `@EntityGraph`) and `@Transactional` rollback semantics.
- **Day 13:** Map every endpoint in `server.py` to its equivalent Spring Boot annotation (`@GetMapping`, `@PostMapping`, `@DeleteMapping`).
- **Day 14:** Re-take `drill_cli.py --track web` and orally explain Spring Security filter ordering.

### Week 3 — Linux Server Administration, Nginx & Hardening
- **Day 15:** Read `reference-pack/linux-admin/netpulse-nginx.conf`. Explain `upstream`, `limit_req_zone`, TLS 1.2/1.3 ciphers, HSTS, and `X-Forwarded-For`.
- **Day 16:** Read `netpulse.service`. Explain `Restart=on-failure`, `User=netpulse`, `ProtectSystem=strict`, `NoNewPrivileges=true`, and `ReadWritePaths`.
- **Day 17:** Read `harden_server.sh` line by line: `set -euo pipefail`, `sshd -t`, `ufw` rule ordering, `fail2ban` jail, and `sysctl` (`tcp_syncookies`, `rp_filter`).
- **Day 18:** Practice live Linux troubleshooting commands: `ss -tulpn`, `journalctl -u netpulse -f`, `df -h` vs `df -i`, `chmod 600` vs `755`.
- **Day 19:** Trace packet flow: Client HTTPS -> Nginx `:443` -> Loopback HTTP `:8080` -> Python `ThreadingHTTPServer` -> SQLite.
- **Day 20:** Run `python3 drill_cli.py --track linux --count 8` until 8/8.
- **Day 21:** Review security headers (`X-Content-Type-Options`, `X-Frame-Options`, `Strict-Transport-Security`) and why defense-in-depth matters.

### Week 4 — Cisco CCNP ENCOR (350-401) & Mock Interviews
- **Day 22:** Study `reference-pack/cisco-ccnp/topology.md`. Trace North-South (ISP -> R1 -> SW1 -> Server) and East-West traffic.
- **Day 23:** Read `R1-WAN-BGP-OSPF.cfg`: Multi-Area OSPFv2 (`passive-interface default`, `default-information originate`) and eBGP (`LOCAL_PREF` route-maps + `ip prefix-list`).
- **Day 24:** Read `R1-WAN-BGP-OSPF.cfg` NAT/PAT (`overload`) and Extended ACLs (`established`, anti-spoofing RFC 1918 ingress filter, VTY SSH restriction).
- **Day 25:** Read `SW1-CORE-VLAN-HSRP.cfg`: 802.1Q trunking, Native VLAN `999`, LACP `channel-group 10 mode active`, Rapid PVST+, PortFast + BPDU Guard.
- **Day 26:** Study HSRP v2 (`standby 10 preempt`, `track 10 decrement 20`, MD5 auth) and OSPF ABR `area 10 stub no-summary`.
- **Day 27:** Read `restconf_yang_demo.json`: explain NETCONF vs RESTCONF, `application/yang-data+json`, and `PUT` vs `PATCH`.
- **Day 28:** Run `python3 drill_cli.py --track all --count 24` for a full simulated exam.
- **Day 29:** Practice the **3-minute English and French interview pitches** below out loud with the dashboard open.
- **Day 30:** Do a mock live demo: start `run_app.py`, sign in as `admin`, add a device, probe `LOCALHOST-NODE`, trigger an alert on `R1-EDGE-CASA`, inspect `SecurityConfigJwt.java` in the UI, and answer follow-up questions.

---

## Part 2: Line-by-Line Code Walkthrough Highlights

### 1. How `server.py` Implements Zero-Dependency JWT-Style Auth
- `hash_password(password, salt)`: Generates a 16-byte cryptographic salt (`secrets.token_hex(16)`) and stretches the password through `120,000` iterations of `PBKDF2-HMAC-SHA256`. Even if `netpulse.db` leaks, offline cracking is computationally expensive.
- `create_access_token(username, role)`: Serializes `{"alg": "HS256", "typ": "JWT"}` and claims `{"sub": username, "role": role, "iat": ..., "exp": ...}` into URL-safe Base64 without padding, then signs `header.payload` with `hmac.new(TOKEN_SECRET, ..., hashlib.sha256)`.
- `verify_access_token(token)`: Recomputes the expected HMAC signature and compares using `hmac.compare_digest()` (constant time) before checking `exp`.

### 2. How `net_probe.py` Measures Real L4/L7 & OS Telemetry
- **TCP Mode (`probe_tcp`):** Calls `socket.create_connection((host, port), timeout=timeout)` wrapped around `time.perf_counter()` to measure true TCP 3-way handshake RTT in milliseconds.
- **HTTP Mode (`probe_http`):** Sends an HTTP `GET` via `urllib.request.urlopen()` and distinguishes `2xx/3xx` (`online`), `4xx` (`degraded`), and `5xx`/timeouts (`offline`).
- **Local Mode (`get_local_system_metrics`):** Combines `platform.uname()`, `os.cpu_count()`, `shutil.disk_usage()`, and OS-native RAM inspection (`/proc/meminfo` on Linux, `kernel32.GlobalMemoryStatusEx` via `ctypes` on Windows).

### 3. How `web/js/app.js` Keeps the Frontend Clean & Safe
- Every API call flows through `apiFetch()`, which injects `Authorization: Bearer <token>` from `sessionStorage` and automatically opens the login modal if the server responds with `401 Unauthorized`.
- All dynamic values rendered into HTML templates pass through `escapeHtml()` to neutralize `<script>` or attribute injection.

---

## Part 3: Ready-to-Memorize 3-Minute Interview Pitch

### English Version (3 Minutes)
> "I built **NetPulse Master**, a full-stack infrastructure monitoring and training platform designed to demonstrate how network engineering, Linux systems administration, and backend APIs fit together—without relying on heavy external frameworks.
>
> **First, on the backend and security side**, I wrote a multi-threaded REST API in Python's standard library (`ThreadingHTTPServer`) backed by SQLite (`netpulse.db`). Rather than treating authentication as a black box, I implemented salted PBKDF2 password hashing and stateless HMAC-SHA256 Bearer tokens (`header.payload.signature`) verified in constant time with `hmac.compare_digest`. All database access uses parameterized SQL queries, and static/reference file serving enforces canonical path checks via `os.path.realpath` to prevent directory traversal.
>
> **Second, for live observability**, I built `net_probe.py` to execute real Layer-4 TCP socket handshakes, Layer-7 HTTP health probes, and cross-platform OS telemetry (CPU cores, disk usage, and RAM via `/proc/meminfo` on Linux or Win32 `ctypes` on Windows). When a probe fails or degrades, the backend updates device latency and status in SQLite and automatically raises an incident alert.
>
> **Third, on the frontend and enterprise architecture side**, I built a dark-mode single-page operations dashboard in vanilla ES6+ JavaScript with XSS-safe rendering, live filtering, and an integrated **Reference Pack Inspector**. Inside that pack, I included production-grade annotated templates for **Java 17 Spring Boot 3** (JPA entities, `SecurityFilterChain` JWT config, REST controllers), **Linux hardening** (Nginx TLS reverse proxy with rate limiting, a sandboxed `systemd` unit, and an SSH/UFW/Fail2ban/sysctl hardening script), and **Cisco CCNP ENCOR 350-401** (Multi-Area OSPF, dual-ISP eBGP with `LOCAL_PREF`, HSRP v2 with interface tracking, LACP EtherChannel, and RESTCONF/YANG automation), plus a 24-scenario CLI troubleshooting simulator (`drill_cli.py`).
>
> Overall, this project proves I don't just use frameworks—I understand the underlying TCP sockets, SQL queries, HTTP security headers, Linux kernel controls, and routing protocols powering production systems."

---

### Version Française (3 Minutes — Pour Recruteurs Maroc / Francophones)
> « J'ai conçu **NetPulse Master**, une plateforme complète de supervision réseau et système ainsi qu'un laboratoire d'entraînement technique, développée **sans aucune dépendance externe**, uniquement avec la bibliothèque standard Python 3 et JavaScript ES6+ natif. Mon objectif était de démontrer la maîtrise complète de la chaîne : réseau, système Linux, backend sécurisé et frontend.
>
> **Sur le plan Backend & Sécurité**, j'ai développé une API REST multi-thread (`ThreadingHTTPServer`) adossée à une base SQLite (`netpulse.db`). Au lieu d'utiliser des bibliothèques toutes faites, j'ai implémenté le hachage salé PBKDF2-HMAC-SHA256 pour les mots de passe et une authentification sans état par jetons HMAC-SHA256 (`header.payload.signature`) vérifiés en temps constant via `hmac.compare_digest`. Toutes les requêtes SQL sont paramétrées contre les injections SQL, et l'accès aux fichiers statiques est protégé contre le *path traversal* via `os.path.realpath`.
>
> **Sur le plan Supervision & Télémétrie**, le module `net_probe.py` réalise de véritables tests de connexion TCP niveau 4 (mesure du RTT du handshake), des sondes HTTP niveau 7, ainsi qu'une inspection locale des ressources OS (CPU, disque via `shutil.disk_usage`, RAM via `/proc/meminfo` sous Linux ou l'API Win32 sous Windows). Lorsqu'un équipement devient injoignable, l'API met à jour son statut en base et génère automatiquement une alerte.
>
> **Enfin, côté Frontend & Architecture Entreprise**, le tableau de bord *dark-mode* en JavaScript natif intègre un **Inspecteur de Pack de Référence** qui regroupe mes modèles annotés pour : **Java 17 / Spring Boot 3** (entités JPA, `SecurityFilterChain` JWT stateless, contrôleur REST), **Administration & Durcissement Linux** (reverse proxy Nginx TLS 1.3 avec limitation de débit, service `systemd` cloisonné, script Bash SSH/UFW/Fail2ban/`sysctl`), et **Cisco CCNP ENCOR 350-401** (OSPF multi-aire, eBGP double opérateur avec `LOCAL_PREF`, HSRP v2 avec *tracking*, EtherChannel LACP et automatisation RESTCONF/YANG), complétés par un simulateur d'entretien en ligne de commande de 24 scénarios (`drill_cli.py`).
>
> Ce projet démontre ma capacité à concevoir, sécuriser et dépanner une infrastructure de bout en bout, en comprenant précisément ce qui se passe sous le capot. »
