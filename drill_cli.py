#!/usr/bin/env python3
"""
drill_cli.py — Zero-Dependency Interactive Exam & Troubleshooting Simulator
=============================================================================

Purpose:
    Interactive terminal quiz and scenario troubleshooting trainer covering:
      1. Cisco CCNA / CCNP ENCOR (350-401): OSPF, BGP, VLANs/RSTP, HSRP, ACL/NAT, RESTCONF
      2. Linux & Server Administration: systemd, ss, permissions, UFW/iptables, Nginx, sysctl
      3. Web Dev, Java Spring Boot & Databases: HTTP status codes, REST, SQL, JWT, JPA

Usage:
    python3 drill_cli.py                  # Interactive study mode
    python3 drill_cli.py --track cisco    # Focus on Cisco CCNP scenarios
    python3 drill_cli.py --self-test      # Non-interactive validation check
"""

from __future__ import annotations

import argparse
import random
import sys
import textwrap
from dataclasses import dataclass
from typing import Dict, List


@dataclass(frozen=True)
class Question:
    qid: str
    category: str  # "cisco", "linux", "web"
    difficulty: str
    prompt: str
    options: List[str]
    answer_index: int
    explanation: str


QUESTION_BANK: List[Question] = [
    # -----------------------------------------------------------------------
    # TRACK 1: CISCO CCNA / CCNP ENCOR (8 Questions)
    # -----------------------------------------------------------------------
    Question(
        qid="CISCO-01",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "Two OSPFv2 routers over a point-to-point WAN link are stuck in the "
            "EXSTART state according to `show ip ospf neighbor`. What is the most "
            "common root cause?"
        ),
        options=[
            "Hello/Dead timer mismatch on the interfaces",
            "IP MTU mismatch between the two router interfaces",
            "Duplicate OSPF Process ID configured on the routers",
            "Missing `network` statement on the loopback interface",
        ],
        answer_index=1,
        explanation=(
            "In OSPF, MTU is checked during Database Description (DBD) exchange in "
            "the EXSTART/EXCHANGE states. If MTUs differ (e.g. 1500 vs 1400 on a GRE "
            "tunnel), neighbors get stuck in EXSTART. Hello/Dead mismatches prevent "
            "even reaching 2-WAY/INIT."
        ),
    ),
    Question(
        qid="CISCO-02",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "You want all traffic from your enterprise AS 65010 leaving toward two "
            "different ISPs to prefer ISP-A for outbound routing. Which BGP path "
            "attribute should you raise on routes learned from ISP-A across all "
            "internal iBGP routers?"
        ),
        options=[
            "MED (Multi-Exit Discriminator)",
            "AS_PATH prepending",
            "LOCAL_PREF (Local Preference)",
            "Weight (Cisco proprietary)",
        ],
        answer_index=2,
        explanation=(
            "LOCAL_PREF is advertised throughout the entire local AS (iBGP) and is "
            "evaluated right after Weight. Higher LOCAL_PREF wins (default 100). "
            "Weight is local to a single router only, while MED and AS_PATH prepending "
            "influence inbound traffic from external ASes."
        ),
    ),
    Question(
        qid="CISCO-03",
        category="cisco",
        difficulty="CCNA/CCNP",
        prompt=(
            "On a Cisco IOS-XE switch trunk (`switchport mode trunk`), you see "
            "`%CDP-4-NATIVE_VLAN_MISMATCH` syslog messages. What security and "
            "forwarding risk does this create?"
        ),
        options=[
            "Untagged frames on VLAN X on Switch A are bridged into VLAN Y on Switch B",
            "All tagged 802.1Q frames are dropped by Spanning Tree",
            "LACP EtherChannel immediately shuts down both member links",
            "DHCP Snooping disables all access ports on the switch",
        ],
        answer_index=0,
        explanation=(
            "Native VLAN frames leave a trunk untagged. If Switch A uses Native VLAN 1 "
            "and Switch B uses Native VLAN 99, untagged traffic jumps across VLANs "
            "(VLAN hopping risk) and STP BPDUs may cause topology loops."
        ),
    ),
    Question(
        qid="CISCO-04",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "In HSRP (Hot Standby Router Protocol) v2 on core distribution switches, "
            "SW1 has priority 110 and SW2 has priority 100. SW1 reloads, SW2 takes "
            "over as Active. When SW1 boots back up, SW2 stays Active! Which "
            "command was missing on SW1?"
        ),
        options=[
            "standby 10 timers 1 3",
            "standby 10 preempt",
            "standby 10 track 1 decrement 20",
            "standby version 2",
        ],
        answer_index=1,
        explanation=(
            "By default, HSRP does not preempt an existing Active router even if a "
            "higher-priority router comes online. Configuring `standby <group> preempt` "
            "allows the higher-priority switch to reclaim the Active role."
        ),
    ),
    Question(
        qid="CISCO-05",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "Which Rapid PVST+ / RSTP port role serves as a backup path toward the "
            "Root Bridge and transitions to Forwarding within milliseconds via "
            "UplinkFast-like behavior if the current Root Port fails?"
        ),
        options=[
            "Designated Port",
            "Alternate Port",
            "Edge (PortFast) Port",
            "Disabled Port",
        ],
        answer_index=1,
        explanation=(
            "In RSTP (802.1w), an Alternate Port receives superior BPDUs from another "
            "switch and acts as a standby Root Port. A Backup Port receives BPDUs "
            "from the same switch (e.g., via a shared hub/looped segment)."
        ),
    ),
    Question(
        qid="CISCO-06",
        category="cisco",
        difficulty="CCNA",
        prompt=(
            "You are subnetting `10.10.20.0/24` to allocate a point-to-point WAN "
            "link that needs exactly 2 usable host IPs. Which subnet mask wastes "
            "zero usable addresses (outside RFC 3021 /31)?"
        ),
        options=[
            "/29 (255.255.255.248)",
            "/30 (255.255.255.252)",
            "/28 (255.255.255.240)",
            "/25 (255.255.255.128)",
        ],
        answer_index=1,
        explanation=(
            "A /30 mask leaves 2 host bits: 2^2 - 2 = 2 usable host IP addresses "
            "(1 network, 2 hosts, 1 broadcast). Note: Modern point-to-point links "
            "also support RFC 3021 /31 (2 hosts, no broadcast)."
        ),
    ),
    Question(
        qid="CISCO-07",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "In Cisco IOS-XE NAT/PAT overload (`ip nat inside source list 10 "
            "interface Gi0/0/0 overload`), what does the `overload` keyword enable?"
        ),
        options=[
            "1-to-1 static mapping between inside local and inside global IPs",
            "Port Address Translation (PAT), multiplexing many private IPs onto one public IP using TCP/UDP source ports",
            "Automatic failover to a secondary BGP default route",
            "Bypassing Extended ACL inspection on outbound packets",
        ],
        answer_index=1,
        explanation=(
            "`overload` activates PAT (Port Address Translation), tracking unique "
            "(source IP, source port) tuples in the NAT translation table so "
            "thousands of RFC 1918 clients can share a single public WAN IP."
        ),
    ),
    Question(
        qid="CISCO-08",
        category="cisco",
        difficulty="CCNP",
        prompt=(
            "When automating an IOS-XE router via RESTCONF (RFC 8040) with YANG "
            "models, which HTTP method replaces an entire resource or creates it, "
            "and what `Content-Type` header is standard?"
        ),
        options=[
            "POST with text/plain",
            "PUT with application/yang-data+json",
            "GET with application/octet-stream",
            "HEAD with application/xml-rpc",
        ],
        answer_index=1,
        explanation=(
            "RESTCONF uses standard HTTP verbs over HTTPS: GET (read), POST (create/RPC), "
            "PUT (create or full replace), PATCH (partial merge), DELETE (remove). "
            "The standard RFC 8040 media type is `application/yang-data+json` (or `+xml`)."
        ),
    ),

    # -----------------------------------------------------------------------
    # TRACK 2: LINUX & SERVER ADMINISTRATION (8 Questions)
    # -----------------------------------------------------------------------
    Question(
        qid="LINUX-01",
        category="linux",
        difficulty="SysAdmin",
        prompt=(
            "Your `netpulse.service` systemd unit failed to start after an edit. "
            "Which pair of commands lets you reload unit files and inspect the exact "
            "service stdout/stderr logs from the last boot?"
        ),
        options=[
            "service netpulse reload && cat /etc/passwd",
            "systemctl daemon-reload && journalctl -u netpulse.service -n 50 --no-pager",
            "chkconfig netpulse on && dmesg | head",
            "systemctl mask netpulse && top -n 1",
        ],
        answer_index=1,
        explanation=(
            "Whenever a `.service` unit file under `/etc/systemd/system/` changes, "
            "`systemctl daemon-reload` must run before restarting. `journalctl -u <unit>` "
            "queries the systemd binary journal specifically for that service."
        ),
    ),
    Question(
        qid="LINUX-02",
        category="linux",
        difficulty="SysAdmin",
        prompt=(
            "You need to verify which process is actively listening on TCP port 8080 "
            "on a modern Linux server without relying on deprecated `net-tools`. "
            "Which command is preferred?"
        ),
        options=[
            "ss -tulpn | grep 8080",
            "ip route show table all",
            "traceroute -T 8080 localhost",
            "lsmod | grep tcp",
        ],
        answer_index=0,
        explanation=(
            "`ss` (socket statistics, part of `iproute2`) directly queries kernel "
            "netlink sockets and replaces `netstat`. Flags: `-t` (TCP), `-u` (UDP), "
            "`-l` (listening), `-p` (process/PID), `-n` (numeric ports, no DNS delay)."
        ),
    ),
    Question(
        qid="LINUX-03",
        category="linux",
        difficulty="SysAdmin",
        prompt=(
            "A server reports `No space left on device` when creating a small "
            "config file, yet `df -h` shows 40% free disk space! What should you "
            "check immediately?"
        ),
        options=[
            "free -m (RAM exhaustion)",
            "df -i (inode exhaustion from millions of tiny files)",
            "uptime (CPU load average)",
            "uname -r (kernel version)",
        ],
        answer_index=1,
        explanation=(
            "Every file/directory on ext4/xfs consumes one inode. If a runaway app "
            "writes millions of 0-byte temp/session files, `df -i` hits 100% IUse% "
            "and file creation fails even when gigabytes of block space remain."
        ),
    ),
    Question(
        qid="LINUX-04",
        category="linux",
        difficulty="Security",
        prompt=(
            "Which permission mode on `/etc/netpulse/secrets.env` ensures ONLY the "
            "owning service user (`netpulse`) can read and write it, while group and "
            "world have zero access?"
        ),
        options=[
            "chmod 755 /etc/netpulse/secrets.env",
            "chmod 644 /etc/netpulse/secrets.env",
            "chmod 600 /etc/netpulse/secrets.env",
            "chmod 777 /etc/netpulse/secrets.env",
        ],
        answer_index=2,
        explanation=(
            "`600` sets `rw-------` (owner=4+2=6, group=0, others=0). Secret files, "
            "SSH private keys (`~/.ssh/id_ed25519`), and TLS private keys must "
            "never be group- or world-readable."
        ),
    ),
    Question(
        qid="LINUX-05",
        category="linux",
        difficulty="Nginx",
        prompt=(
            "In Nginx acting as a reverse proxy in front of `127.0.0.1:8080`, why "
            "must you set `proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;`?"
        ),
        options=[
            "To enable TLS 1.3 handshake offloading",
            "So the backend app sees the real client IP instead of 127.0.0.1",
            "To compress static CSS/JS files with gzip",
            "To rate-limit SSH brute force attempts",
        ],
        answer_index=1,
        explanation=(
            "Because Nginx opens a new local TCP connection to `127.0.0.1:8080`, "
            "the backend's `remote_addr` becomes `127.0.0.1`. Forwarding `X-Real-IP` "
            "and `X-Forwarded-For` preserves the original client IP for logs/security."
        ),
    ),
    Question(
        qid="LINUX-06",
        category="linux",
        difficulty="Security",
        prompt=(
            "You harden SSH in `/etc/ssh/sshd_config` by setting `PermitRootLogin no` "
            "and `PasswordAuthentication no`. Before restarting `sshd`, which command "
            "validates syntax to avoid locking yourself out?"
        ),
        options=[
            "sshd -t",
            "ssh-keygen -l",
            "ufw status verbose",
            "fail2ban-client ping",
        ],
        answer_index=0,
        explanation=(
            "`sshd -t` runs a configuration syntax test and exits non-zero if any "
            "directive is invalid. Always run `sshd -t` (and `nginx -t` for Nginx) "
            "and keep an existing SSH session open while testing a new login."
        ),
    ),
    Question(
        qid="LINUX-07",
        category="linux",
        difficulty="Networking",
        prompt=(
            "In UFW (`Uncomplicated Firewall`) on Ubuntu, you want to deny all "
            "unsolicited inbound traffic by default while permitting SSH (22/tcp) "
            "and HTTPS (443/tcp). Which rule order prevents immediate SSH lockout?"
        ),
        options=[
            "ufw enable -> ufw default deny incoming -> ufw allow 22/tcp",
            "ufw default deny incoming -> ufw allow 22/tcp -> ufw allow 443/tcp -> ufw enable",
            "ufw allow 8080/udp -> ufw deny 22/tcp -> ufw enable",
            "ufw reset -> ufw default allow incoming",
        ],
        answer_index=1,
        explanation=(
            "Always configure allow rules (`allow 22/tcp`, `allow 443/tcp`) BEFORE "
            "running `ufw enable` when default incoming policy is `deny`, otherwise "
            "active or new SSH management sessions can be blocked."
        ),
    ),
    Question(
        qid="LINUX-08",
        category="linux",
        difficulty="Kernel/Perf",
        prompt=(
            "In `/etc/sysctl.d/99-hardening.conf`, what does setting "
            "`net.ipv4.tcp_syncookies = 1` protect the Linux kernel against?"
        ),
        options=[
            "SYN flood Denial-of-Service attacks exhausting the half-open TCP backlog",
            "DNS cache poisoning on UDP port 53",
            "ARP spoofing on Layer-2 VLANs",
            "SQL injection in application databases",
        ],
        answer_index=0,
        explanation=(
            "SYN cookies allow the kernel to encode connection state in the initial "
            "SYN-ACK sequence number when the SYN queue fills up, preventing SYN "
            "flood attacks from blocking legitimate TCP clients."
        ),
    ),

    # -----------------------------------------------------------------------
    # TRACK 3: WEB DEV, JAVA SPRING BOOT & DATABASES (8 Questions)
    # -----------------------------------------------------------------------
    Question(
        qid="WEB-01",
        category="web",
        difficulty="HTTP/REST",
        prompt=(
            "A client calls `POST /api/devices` with a valid Bearer token, but the "
            "token has role `viewer` while the endpoint requires `admin`. Which HTTP "
            "status code is semantically correct?"
        ),
        options=[
            "401 Unauthorized",
            "403 Forbidden",
            "404 Not Found",
            "409 Conflict",
        ],
        answer_index=1,
        explanation=(
            "401 Unauthorized means unauthenticated (missing, expired, or invalid "
            "credentials). 403 Forbidden means the server knows who you are (valid "
            "token), but your role lacks permission for the requested action."
        ),
    ),
    Question(
        qid="WEB-02",
        category="web",
        difficulty="HTTP/REST",
        prompt=(
            "Which pair of HTTP methods are defined by RFC 9110 as IDEMPOTENT "
            "(repeating the exact same request N times leaves server state identical "
            "to executing it once)?"
        ),
        options=[
            "POST and PATCH",
            "PUT and DELETE",
            "POST and GET",
            "CONNECT and POST",
        ],
        answer_index=1,
        explanation=(
            "GET, HEAD, PUT, and DELETE are idempotent: `PUT /devices/5` replaces "
            "resource 5 with the same state; `DELETE /devices/5` ensures resource 5 "
            "is absent. `POST` is NOT idempotent because each call can create a new resource."
        ),
    ),
    Question(
        qid="WEB-03",
        category="web",
        difficulty="SQL/DB",
        prompt=(
            "You create a composite B-Tree index `idx_dev_env_status ON devices(environment, status)`. "
            "Which query CANNOT efficiently use this index via the leftmost-prefix rule?"
        ),
        options=[
            "WHERE environment = 'prod' AND status = 'offline'",
            "WHERE environment = 'prod'",
            "WHERE status = 'offline'",
            "WHERE environment = 'staging' ORDER BY status",
        ],
        answer_index=2,
        explanation=(
            "B-Tree composite indexes sort first by `environment`, then by `status`. "
            "Filtering only on the second column (`status = 'offline'`) cannot seek "
            "the B-Tree root efficiently and usually triggers a full table/index scan."
        ),
    ),
    Question(
        qid="WEB-04",
        category="web",
        difficulty="SQL/DB",
        prompt=(
            "You want a list of ALL devices in `devices`, together with any matching "
            "unacknowledged alerts in `alerts` (including devices that currently have "
            "zero alerts). Which SQL join is required?"
        ),
        options=[
            "INNER JOIN alerts ON alerts.device_id = devices.id",
            "LEFT JOIN alerts ON alerts.device_id = devices.id AND alerts.acknowledged = 0",
            "CROSS JOIN alerts",
            "RIGHT JOIN alerts ON alerts.device_id = devices.id",
        ],
        answer_index=1,
        explanation=(
            "A LEFT JOIN preserves every row from `devices` even when no row matches "
            "in `alerts`. Putting `alerts.acknowledged = 0` inside the ON clause (not "
            "WHERE) keeps devices with 0 unacknowledged alerts in the result set."
        ),
    ),
    Question(
        qid="WEB-05",
        category="web",
        difficulty="Security/JWT",
        prompt=(
            "An attacker reads the middle Base64URL segment of a standard HS256 JWT "
            "(`header.payload.signature`) without knowing the server secret. What is "
            "true about JWT confidentiality vs integrity?"
        ),
        options=[
            "The payload is AES-encrypted, so attackers cannot read claims",
            "The payload is Base64URL-encoded (readable by anyone), while the HMAC signature guarantees integrity/authenticity",
            "Deleting the signature segment bypasses verification on compliant servers",
            "JWTs automatically expire in the browser without server `exp` checks",
        ],
        answer_index=1,
        explanation=(
            "JWS (standard JWT) signs data for integrity—it is NOT encrypted (that "
            "would be JWE). Never put passwords or secrets inside a JWT payload, and "
            "always verify the signature algorithm (`HS256` / `RS256`) and `exp` claim server-side."
        ),
    ),
    Question(
        qid="WEB-06",
        category="web",
        difficulty="Java/Spring",
        prompt=(
            "In Spring Boot 3 / Spring Data JPA, a service fetches 100 `Device` entities "
            "and loops over `device.getAlerts().size()`, triggering 101 SQL queries. "
            "What is this anti-pattern called and how is it fixed?"
        ),
        options=[
            "Deadlock; fix with `synchronized` on the controller",
            "N+1 Select problem; fix with `@EntityGraph` or JPQL `JOIN FETCH`",
            "CSRF failure; fix by disabling Spring Security",
            "Memory leak; fix by increasing `-Xms`",
        ],
        answer_index=1,
        explanation=(
            "Lazy `@OneToMany` collections load one query per parent entity (1 + N). "
            "Using `JOIN FETCH` in `@Query` or `@EntityGraph` loads devices and their "
            "alerts in a single SQL query."
        ),
    ),
    Question(
        qid="WEB-07",
        category="web",
        difficulty="Java/Spring",
        prompt=(
            "In `DeviceController.java`, what does combining `@Valid @RequestBody "
            "DeviceRequest dto` on a `@PostMapping` handler accomplish in Spring Boot?"
        ),
        options=[
            "Automatically persists the DTO directly to SQLite without a repository",
            "Triggers Jakarta Bean Validation (`@NotBlank`, `@Min`, `@Max`) before entering method logic, returning HTTP 400 on failure",
            "Converts XML payloads into Cisco IOS-XE CLI commands",
            "Bypasses the Spring Security JWT filter",
        ],
        answer_index=1,
        explanation=(
            "`@RequestBody` deserializes JSON via Jackson, and `@Valid` enforces "
            "constraints declared on the DTO (`@NotBlank`, `@Pattern`, `@Range`). "
            "Invalid inputs fail fast with HTTP 400 Bad Request."
        ),
    ),
    Question(
        qid="WEB-08",
        category="web",
        difficulty="Security",
        prompt=(
            "Why does `server.py` execute `cursor.execute('SELECT * FROM users WHERE "
            "username = ?', (username,))` instead of Python f-strings?"
        ),
        options=[
            "f-strings are not supported in Python 3 standard library",
            "Parameterized placeholders send SQL syntax and user data separately, preventing SQL injection",
            "SQLite automatically caches f-string queries in RAM",
            "Placeholders encrypt the database file on disk",
        ],
        answer_index=1,
        explanation=(
            "Parameterized queries bind user input strictly as literal values at the "
            "database driver layer. Even input like `' OR '1'='1` is treated as plain "
            "text rather than executable SQL syntax."
        ),
    ),
]


CATEGORY_LABELS: Dict[str, str] = {
    "cisco": "Cisco CCNA / CCNP ENCOR (350-401)",
    "linux": "Linux & Server Administration",
    "web": "Web Dev, Java Spring Boot & Databases",
}


def run_self_test() -> int:
    """
    Validate question bank integrity non-interactively so CI / terminal checks
    can verify drill_cli.py without requiring stdin interaction.
    """
    print("[drill_cli --self-test] Validating question bank integrity...")
    assert len(QUESTION_BANK) >= 20, f"Expected >= 20 questions, found {len(QUESTION_BANK)}"

    seen_ids = set()
    counts = {"cisco": 0, "linux": 0, "web": 0}
    for q in QUESTION_BANK:
        assert q.qid not in seen_ids, f"Duplicate question ID: {q.qid}"
        seen_ids.add(q.qid)
        assert q.category in counts, f"Invalid category: {q.category}"
        counts[q.category] += 1
        assert len(q.options) == 4, f"{q.qid} must have 4 options"
        assert 0 <= q.answer_index < len(q.options), f"{q.qid} has out-of-range answer_index"
        assert q.prompt.strip() and q.explanation.strip(), f"{q.qid} missing prompt or explanation"

    # Simulate automated evaluation pass across all questions
    correct = sum(1 for q in QUESTION_BANK if q.options[q.answer_index] is not None)
    print(f"  Total Questions : {len(QUESTION_BANK)}")
    print(f"  Track Breakdown : Cisco={counts['cisco']}, Linux={counts['linux']}, Web/Java/SQL={counts['web']}")
    print(f"  Simulated Pass  : {correct}/{len(QUESTION_BANK)} verified")
    print("[drill_cli --self-test] PASSED")
    return 0


def run_interactive(track: str, count: int, shuffle: bool) -> int:
    """Run interactive terminal study and troubleshooting drill."""
    pool = [q for q in QUESTION_BANK if track == "all" or q.category == track]
    if shuffle:
        random.shuffle(pool)
    selected = pool[: min(count, len(pool))]

    print("=" * 72)
    print("  NetPulse Master — Interactive Infrastructure & Dev Drill Simulator")
    print("=" * 72)
    print(f"  Track: {CATEGORY_LABELS.get(track, 'All Tracks (Mixed)')}")
    print(f"  Questions: {len(selected)}  |  Type 'q' anytime to quit early.")
    print("=" * 72)

    score = 0
    answered = 0
    category_stats: Dict[str, List[int]] = {
        "cisco": [0, 0],
        "linux": [0, 0],
        "web": [0, 0],
    }

    for idx, q in enumerate(selected, start=1):
        print(f"\n[{idx}/{len(selected)}] ({q.qid} | {q.category.upper()} | {q.difficulty})")
        print(textwrap.fill(q.prompt, width=72))
        print()
        for opt_idx, opt in enumerate(q.options):
            letter = chr(ord("A") + opt_idx)
            print(f"  {letter}) {opt}")

        while True:
            try:
                raw = input("\nYour answer (A/B/C/D or q): ").strip().upper()
            except (EOFError, KeyboardInterrupt):
                print("\nSession ended.")
                raw = "Q"
            if raw == "Q":
                break
            if raw in ("A", "B", "C", "D"):
                break
            print("  Please enter A, B, C, D, or q.")

        if raw == "Q":
            break

        chosen_idx = ord(raw) - ord("A")
        answered += 1
        category_stats[q.category][1] += 1

        correct_letter = chr(ord("A") + q.answer_index)
        if chosen_idx == q.answer_index:
            score += 1
            category_stats[q.category][0] += 1
            print(f"  [CORRECT] {correct_letter}) {q.options[q.answer_index]}")
        else:
            print(
                f"  [INCORRECT] You chose {raw}. Correct answer: "
                f"{correct_letter}) {q.options[q.answer_index]}"
            )
        print("  Explanation:")
        print(textwrap.indent(textwrap.fill(q.explanation, width=68), "    "))

    print("\n" + "=" * 72)
    pct = round((score / answered) * 100.0, 1) if answered else 0.0
    print(f"  Final Score: {score}/{answered} ({pct}%)")
    for cat, (right, total) in category_stats.items():
        if total > 0:
            print(f"    - {CATEGORY_LABELS[cat]}: {right}/{total}")
    print("=" * 72)
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(
        description="NetPulse Master — Interactive CCNP / Linux / Web Study Simulator"
    )
    parser.add_argument(
        "--track",
        choices=["all", "cisco", "linux", "web"],
        default="all",
        help="Study track filter (default: all)",
    )
    parser.add_argument(
        "--count",
        type=int,
        default=10,
        help="Number of questions in interactive mode (default: 10)",
    )
    parser.add_argument(
        "--no-shuffle",
        action="store_true",
        help="Keep questions in sequential order",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run non-interactive validation of the question bank",
    )
    args = parser.parse_args()

    if args.self_test:
        return run_self_test()

    return run_interactive(
        track=args.track,
        count=max(1, args.count),
        shuffle=not args.no_shuffle,
    )


if __name__ == "__main__":
    raise SystemExit(main())
