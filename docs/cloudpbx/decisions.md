# DishNet Cloud PBX — Architecture decision record

Each decision is **Proposed** until DishNet approves it; then it is binding and
changes only by editing this file first. Context: [`phase1-architecture.md`](phase1-architecture.md).

| # | Decision | Status | Why / section |
|---|---|---|---|
| D-CP1 | Voice engine: FreeSWITCH 1.10.x from SignalWire packages on Debian 12. | Proposed | §2, §3 |
| D-CP2 | PBX management and multi-tenancy: stock FusionPBX, one domain per customer, no local code modifications. | Proposed | §2.3, §4 |
| D-CP3 | FS PBX gets a one-week bake-off in the Phase 2 lab; D-CP2 is revisited only if FS PBX wins clearly. | Proposed | §2.4 |
| D-CP4 | FreePBX/Asterisk not used (no open-source multi-tenancy; per-tenant instances do not scale operationally). | Proposed | §2.2 |
| D-CP5 | CloudBSS is the commercial system of record; a separate Laravel "PBX Integration Service" (PIS) owns PBX provisioning, CDR rating, fraud controls and the customer portal. No shared database with CloudBSS. | Proposed | §5 |
| D-CP6 | PIS changes the PBX only via FreeSWITCH ESL and FusionPBX's own PostgreSQL tables (version-pinned, contract-tested on every upgrade); CDRs read-only. | Proposed | §5.4 |
| D-CP7 | FusionPBX UI, SSH, databases, ESL, Redis and monitoring are never exposed publicly; staff reach them via the DishNet Secure Connect VPN / DO VPC. | Proposed | §7.2 |
| D-CP8 | Docker for PIS, Redis and monitoring only; FreeSWITCH, FusionPBX and its PostgreSQL run directly on the host. | Proposed | §3.3 |
| D-CP9 | International and premium destinations disabled by default per tenant; per-tenant concurrency and spend limits mandatory. | Proposed | §7.1 |
| D-CP10 | SIP passwords are system-generated (24+ chars), shown once in the portal, never emailed, logged or sent to CloudBSS. | Proposed | §7.1 |
| D-CP11 | PSTN access only through licensed operators' SIP trunks; no PSTN launch in a country until the licence position is confirmed in writing. Uganda first. | Proposed | §6 |
| D-CP12 | Pilot on DigitalOcean; region chosen from measured latency; local edge node reconsidered at the Growth stage. | Proposed | §3.5 |
| D-CP13 | PIS and PBX deployment code live in a new private repository `dishnetafrica/cloudpbx`, separate from Secure Connect. | Proposed | §10 |
