# Enterprise Campus & WAN Reference Topology (CCNP ENCOR 350-401)

This topology models a redundant multi-site enterprise architecture matching the monitored devices seeded in **NetPulse Master** (`R1-EDGE-CASA`, `SW1-CORE-RABAT`, `SRV-LINUX-APP01`, `SRV-DB-PROD01`).

## Architecture Diagram (Mermaid)

```mermaid
flowchart TB
    ISP_A["ISP-A (AS 65100)\nPrimary Transit\n198.51.100.1/30"]
    ISP_B["ISP-B (AS 65200)\nBackup Transit\n203.0.113.1/30"]

    subgraph WAN_EDGE["WAN Edge Layer (OSPF Area 0 + eBGP)"]
        R1["R1-EDGE-CASA\nIOS-XE Edge Router\nAS 65010 | Lo0: 10.255.0.1/32"]
    end

    subgraph CORE_DIST["Core / Distribution Layer (HSRP + RSTP + LACP)"]
        SW1["SW1-CORE-RABAT\nHSRP Active (Pri 110)\nVIP: 10.10.10.1 / 10.10.20.1"]
        SW2["SW2-CORE-CASA\nHSRP Standby (Pri 100)\nPo10 LACP Trunk"]
    end

    subgraph ACCESS_DC["Data Center & Server Access (OSPF Area 10)"]
        APP["SRV-LINUX-APP01\nVLAN 10 (App Tier)\n10.10.10.11/24"]
        DB["SRV-DB-PROD01\nVLAN 20 (DB Tier)\n10.10.20.50/24"]
        MGMT["NetPulse Monitor\nVLAN 99 (Mgmt)\n10.10.99.10/24"]
    end

    ISP_A -- "eBGP + NAT/PAT\nGi0/0/0" --> R1
    ISP_B -- "eBGP Backup\nGi0/0/1" --> R1
    R1 -- "OSPF Area 0\n10.0.12.0/30" --> SW1
    R1 -- "OSPF Area 0\n10.0.13.0/30" --> SW2
    SW1 <-- "Po10 (2x10G LACP)\n802.1Q Trunks" --> SW2
    SW1 --> APP
    SW1 --> DB
    SW2 --> MGMT
```

## Key CCNP ENCOR Design Decisions
1. **IGP vs EGP Separation:** Multi-Area **OSPFv2** handles internal campus/DC reachability (`Area 0` backbone + `Area 10` server stub), while **eBGP** handles external ISP peering without redistributing full Internet tables into OSPF.
2. **Gateway Redundancy (FHRP):** **HSRP v2** provides active/standby default gateways (`10.10.10.1`, `10.10.20.1`) with `preempt` and uplink interface tracking (`track 10 decrement 20`).
3. **Loop-Free Layer 2:** **Rapid PVST+ (802.1w)** + **LACP (802.3ad)** Port-Channel `Po10` eliminate STP blocking delays and double link bandwidth.
4. **Security & Programmability:** Extended ACLs restrict management SSH (`22`) and RESTCONF (`443`) to `VLAN 99` (`10.10.99.0/24`), and **RESTCONF/YANG** enables automated telemetry & config pushes.
