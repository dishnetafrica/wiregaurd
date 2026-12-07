# DishNet Cloud PBX — Phase 1: Architecture and Technology Evaluation

Status: **proposal for review. Nothing has been built, installed or deployed.**
Date: 2026-12-07 · Decision record: [`decisions.md`](decisions.md)

---

## 0. Findings before design

### 0.1 Repositories

* This repository (`dishnetafrica/wiregaurd`) is **DishNet Secure Connect**, the
  WireGuard remote-access service (Go + SQLite, Caddy, nftables, live on
  165.227.89.92). It is **not** CloudBSS and contains no Laravel code.
* **The CloudBSS repository has not been inspected.** It is not attached to
  this session, and none of the organisation's repository names says
  "CloudBSS" (candidates: `isp-portal`, `dishnetportal`, `dishnetuganda`,
  `dishnetug`, `dishnetsudan`, `OperationsHub`, `erp`). The integration design
  in §5 is therefore written as a **contract at the boundary** that does not
  depend on CloudBSS internals. It must be checked against the real code before
  Phase 4. **Needed from DishNet: which repository is CloudBSS.**
* Reusable from Secure Connect: the deployment discipline (dry-run installer,
  preflight backup, rollback script, runbook), the decision log, Caddy TLS
  pattern, and — importantly — **the WireGuard hub itself, as the private
  management network** through which DishNet staff reach PBX admin interfaces
  (§7.2).

### 0.2 Assumptions I have not been able to verify

| # | Assumption | How to verify |
|---|---|---|
| U1 | DigitalOcean prices in §8 are list prices from memory; the pricing pages could not be fetched from this session. | Check https://www.digitalocean.com/pricing before ordering. |
| U2 | DishNet holds an ISP-class licence in Uganda and South Sudan but **no voice/numbering authorisation**. | DishNet compliance. |
| U3 | D-Link DPH-150GE capabilities (TLS, SRTP, auto-provisioning format) are unknown to me. | Bench test in Phase 2 with its admin guide. |
| U4 | Single-server FreeSWITCH capacity figures in §3.4 are typical community figures, not measurements. | SIPp load test in Phase 7 (and a first one in Phase 2). |
| U5 | FS PBX's database layout and its relationship to the FusionPBX schema. | Lab install in Phase 2 bake-off (§2.4). |

---

## 1. Recommendation in one page

1. **Voice engine: FreeSWITCH 1.10.x** (MPL 1.1), installed from packages on
   **Debian 12** VMs — not in Docker.
2. **PBX management and multi-tenancy: FusionPBX** (MPL 1.1), stock, upgraded
   from upstream, with **no local modifications** to its code. Each customer is
   one FusionPBX *domain* (tenant).
3. **FS PBX** (Apache 2.0, Laravel 11 + Vue on FreeSWITCH) is the strongest
   alternative and gets a **time-boxed bake-off in the Phase 2 lab** before we
   lock in. **FreePBX/Asterisk is rejected** for a multi-tenant service (§2).
4. **A separate Laravel service, "PBX Integration Service" (PIS)**, sits
   between CloudBSS and the PBX. CloudBSS stays the commercial system of
   record; PIS owns provisioning, CDR collection, rating, fraud controls and the
   customer portal's PBX features. CloudBSS talks only to PIS's REST API; PIS
   talks to the PBX through FreeSWITCH's documented Event Socket and through
   FusionPBX's PostgreSQL tables (version-pinned, contract-tested — §5.4).
5. **FusionPBX's web UI is never exposed to the internet.** DishNet staff
   reach it over the existing DishNet Secure Connect VPN. Customers use a
   DishNet-branded **customer portal** served by PIS.
6. **Docker:** yes for PIS, Redis and monitoring; **no** for FreeSWITCH,
   FusionPBX and their PostgreSQL (§3.3).
7. **Biggest non-software risks:** (a) **no voice licence or numbers yet**
   (§6) — launch on-net/internal calling only, with PSTN via a licensed
   operator's SIP trunk once contracted; (b) **media latency** — DigitalOcean
   has no African region, so a Kampala-to-Kampala PSTN call hosted in Europe
   crosses the ocean twice (§3.5); (c) **data residency** of call recordings
   under Uganda's Data Protection and Privacy Act 2019 (§6.1).

---

## 2. Technology comparison

### 2.1 Candidates

| | **FusionPBX + FreeSWITCH** | **FS PBX** | **FreePBX 17 + Asterisk** |
|---|---|---|---|
| Licence | MPL 1.1 (both) | Apache 2.0; optional paid modules (Contact Center, STIR/SHAKEN) | GPL core; many useful modules are commercial (Sangoma) |
| Multi-tenancy | **Native**: domains, per-domain dialplan context, SIP realm, users, groups, recordings paths | Native (built on the same FreeSWITCH domain model) | **None in the open-source product.** One instance (VM/container) per customer |
| Admin UI | PHP, functional, dated; granular permission groups | Modern Laravel/Vue UI, better customer-facing UX | Good single-tenant UI |
| Integration surface | FreeSWITCH ESL (documented, stable); FusionPBX DB (stable but not a published API) | Laravel codebase — same stack as CloudBSS; API surface to be evaluated | AMI/ARI (documented), FreePBX GraphQL API |
| Phone provisioning | Built-in templates (Yealink, Grandstream, Polycom, Cisco, …) | Inherits/redesigns FusionPBX provisioning | Endpoint Manager is commercial for many vendors |
| Maturity / community | ~15 years, large hosted-PBX install base, active forum | Young (fork of FusionPBX), small core team, fast-moving | Very large, but aimed at single-tenant |
| Supported OS | Debian 12/13 (official installer) | Debian 12/13, PHP 8.4, 4 GB RAM minimum | Debian 12 (FreePBX 17) |
| Scale-out story | Multiple FreeSWITCH nodes sharing PostgreSQL; Kamailio in front | Same engine, less documented at scale | Per-tenant instances → hundreds of VMs/containers to patch |
| Fit for DishNet | **Best**: native tenancy, no licences, proven for hosted PBX | Good; same engine; risk is project maturity and churn | **Poor** for hundreds of tenants: operational cost per tenant |

### 2.2 Why not FreePBX/Asterisk

Hundreds of companies would mean hundreds of separate FreePBX instances, each
with its own upgrades, backups, firewall rules and SIP port. Several modules a
hosted service needs (endpoint provisioning for most brands, class-of-service
controls) are commercial. Asterisk is excellent; the problem is the absence of
open-source multi-tenancy, not the engine.

### 2.3 Why FusionPBX over FS PBX (for now)

* Longer track record in multi-tenant hosted deployments; more people in East
  Africa and globally who can support it.
* FS PBX is ~one team's fork; its own README says FusionPBX-era functionality is
  still being redesigned, so internals will keep moving. Building our
  integration against a moving target increases maintenance.
* Paid FS PBX modules are optional, but STIR/SHAKEN is irrelevant in Uganda and
  South Sudan, and a contact centre can be added later either way.

FS PBX's real advantages — Laravel (same stack as CloudBSS) and a modern UI
customers could use directly — are why it gets a fair trial.

### 2.4 Phase 2 bake-off (time-boxed: 1 week)

Install both on the lab Droplet. Score each on: tenant isolation tests (§4.4),
API/integration surface (can PIS provision a tenant without touching
undocumented internals?), provisioning of Yealink/Grandstream/D-Link, upgrade
procedure, and UI suitability for customers. If FS PBX wins clearly, the
architecture below still holds — only the box labelled "PBX management"
changes, and PIS's PBX adapter is written for FS PBX instead.

---

## 3. Recommended technical architecture

### 3.1 Logical view

```mermaid
flowchart LR
  subgraph Customers
    P[Desk phones<br/>Yealink · Grandstream · D-Link]
    S[Softphones<br/>Android · iOS · desktop]
    CA[Customer admins<br/>browser]
  end

  subgraph DishNet staff
    ST[Staff browser]
  end

  subgraph DO["DigitalOcean (private VPC)"]
    direction TB
    subgraph PBX["pbx-01 · Debian 12"]
      FS[FreeSWITCH<br/>SIP 5060/5061 · RTP]
      FP[FusionPBX UI<br/>nginx · VPN only]
      PG[(PostgreSQL<br/>FusionPBX DB + CDR)]
      REC[/Recordings · voicemail<br/>block volume/]
    end
    subgraph APP["app-01 · Debian 12 · Docker"]
      PIS[PBX Integration Service<br/>Laravel API + customer portal + staff console]
      RQ[(Redis<br/>queues · cache · rate limits)]
      PDB[(PIS PostgreSQL)]
      MON[Prometheus · Grafana · Alertmanager]
    end
    SP[(DO Spaces<br/>backups · recording archive)]
  end

  BSS[CloudBSS<br/>Laravel · system of record]
  CAR[Licensed SIP trunk providers<br/>Uganda · South Sudan · international]
  VPN[DishNet Secure Connect<br/>WireGuard hub]

  P & S -- SIP TLS / UDP · SRTP/RTP --> FS
  CA -- HTTPS --> PIS
  ST -- WireGuard --> VPN --> FP
  ST -- HTTPS --> PIS
  BSS <-- HTTPS REST + signed webhooks --> PIS
  PIS -- ESL · SQL (VPC only) --> FS & PG
  PIS --> RQ & PDB
  FS <-- SIP/RTP · IP-allowlisted --> CAR
  PG & REC -. nightly .-> SP
  MON -. scrape .-> PBX & APP
```

### 3.2 Components and responsibilities

| Component | Owns | Does not own |
|---|---|---|
| **CloudBSS** (existing) | Customers, packages, subscriptions, prices, invoices, payments, support tickets | Anything about SIP |
| **PIS** (new, Laravel 11/12, own repo `dishnetafrica/cloudpbx`) | Tenant/extension lifecycle, SIP credential generation, suspension state, CDR import + rating, tariff plans, fraud rules, customer portal, staff PBX console, audit log | Invoices and payments (pushes usage to CloudBSS) |
| **FusionPBX** | PBX configuration: domains, extensions, IVR, queues, ring groups, time conditions, voicemail, recordings, device provisioning | Commercial data |
| **FreeSWITCH** | SIP registration, call control, media, recording, conferencing | — |
| **Redis** | PIS job queues (Horizon), cache, rate-limit counters | Durable data |
| **DishNet Secure Connect VPN** | Staff access to FusionPBX UI, SSH, Grafana | — |

### 3.3 Docker: where and why not

| Workload | Docker? | Reason |
|---|---|---|
| FreeSWITCH | **No** | Needs a large UDP RTP port range (16384–32768) — Docker's port mapping of tens of thousands of UDP ports is slow and fragile, forcing `network_mode: host`, which removes most of the benefit. Real-time scheduling, kernel tuning and packet timing matter. FusionPBX's official installer targets a bare Debian host. |
| FusionPBX (PHP/nginx) + its PostgreSQL | **No** | Tightly coupled to FreeSWITCH's filesystem (recordings, voicemail, sounds, XML) and upgraded by its own scripts. Splitting adds failure modes with no gain. |
| PIS, Redis, Prometheus/Grafana | **Yes** | Stateless app + standard images; reproducible deploys and rollbacks. |

### 3.4 Scaling path to hundreds of companies

| Stage | Tenants / extensions (indicative) | Topology |
|---|---|---|
| Pilot | ≤ 10 / ≤ 150 | 1 × pbx, 1 × app, 1 × lab |
| Launch | ≤ 100 / ≤ 1,000 | Bigger pbx Droplet; PostgreSQL on its own node; recordings on volume + Spaces |
| Growth | 100s / several 1,000s | **Kamailio** pair (registrar/SBC, floating Reserved IP) in front; 2+ FreeSWITCH media nodes, tenants pinned per node via dispatcher; shared PostgreSQL primary + replica; recordings to object storage |

A single FreeSWITCH node without transcoding commonly carries a few hundred
concurrent G.711 calls and a few thousand registrations; recording and
transcoding (G.711 ↔ Opus) cut that substantially. **We will measure, not
assume** (U4): SIPp load test before each stage change. The upgrade from
"Launch" to "Growth" is the one real re-architecture; it is designed now
(stable SIP hostnames per tenant, PIS addresses nodes by ID) so that it does
not change customer configuration.

### 3.5 Hosting region and media latency — decision needed

DigitalOcean has **no African region**. Candidates: FRA1, AMS3, LON1, BLR1.

* Internal calls between two phones in Kampala hosted in Frankfurt: media goes
  Kampala → Frankfurt → Kampala. Typically acceptable (ITU G.114 guidance:
  under 150 ms one-way is good, up to ~400 ms usable), but must be measured from
  DishNet's real access networks (fibre, wireless, Starlink).
* **PSTN calls are worse if the carrier's SIP trunk terminates in Kampala/Juba**:
  phone → Europe → carrier in Kampala → callee: two ocean crossings.
* Data residency (§6.1) points the same way.

**Recommendation:** pilot on DigitalOcean (region chosen from latency
measurements in Phase 2: ping/MTR from 3 DishNet customer sites to test
Droplets in FRA1, LON1, AMS3, BLR1). In parallel, ask the chosen carriers where
their SIP interconnect is. If the carrier is local and latency is poor, add a
**local edge node** (Kamailio + rtpengine, or a FreeSWITCH media node) in a
Kampala data centre in the Growth stage, keeping DigitalOcean for management,
portals and backups. This is a commercial decision for DishNet.

### 3.6 Network and protocols

| Item | Design |
|---|---|
| Public addressing | Reserved IPv4 on pbx-01 (survives Droplet rebuild). DO assigns the public IP directly to `eth0` — no 1:1 NAT on the server side, which simplifies FreeSWITCH (`ext-sip-ip`/`ext-rtp-ip` = public IP). |
| Tenant SIP hostnames | `<tenant>.pbx.<dishnet-domain>` (wildcard DNS → Reserved IP). FusionPBX domain = that FQDN = SIP realm. Wildcard TLS certificate via Let's Encrypt DNS-01. |
| Transports | TLS 5061 (default for phones that support it), UDP/TCP 5060 for devices that do not. TLS also defeats broken router SIP ALGs. |
| Media | SRTP where the endpoint supports it, RTP otherwise; RTP range UDP 16384–32768 (FreeSWITCH default). |
| Customer NAT / CGNAT | Endpoints always initiate; short registration expiry (60–120 s) or SIP keep-alives; `NDLB`/NAT handling per FusionPBX defaults; no port forwarding at customer sites. |
| Codecs | G.711 (PCMA) to trunks; G.722 for desk phones on-net; **Opus** for mobile softphones on weak links. Avoid transcoding where possible (CPU). |
| Carrier trunks | Separate SIP profile; firewall allows signalling only from each carrier's published IPs; IP auth or digest per carrier spec. |
| Private network | All server-to-server traffic (PIS ↔ PG/ESL, monitoring) inside the DO VPC. ESL bound to the VPC address only, ACL'd, non-default password. |

### 3.7 Endpoints

| Endpoint | Plan |
|---|---|
| Yealink, Grandstream | FusionPBX built-in provisioning templates; HTTPS provisioning with per-device HTTP auth; MAC-based. Zero-touch via vendor redirection services (Yealink RPS, Grandstream GDMS) optional later. |
| D-Link DPH-150GE | No assumption of built-in template. Phase 2: test manual SIP config first (registration, transfer, hold, BLF if any), then decide whether a provisioning template is worth building. TLS/SRTP support to be checked (U3). |
| Android/iOS softphones | **Mobile push is the hard part**: iOS and modern Android suspend background SIP, so incoming calls fail without a push gateway. Options to test: Linphone (open source; push needs Flexisip), commercial apps with a push service (e.g. Acrobits Groundwire, Zoiper). Decide in Phase 3 after testing. |
| Desktop | MicroSIP (Windows, open source), Linphone, Zoiper. |

---

## 4. Multi-tenant design

### 4.1 Tenant model

```
CloudBSS customer ──1:1── PIS tenant ──1:1── FusionPBX domain (acme.pbx.<dishnet-domain>)
                                │
                                ├── extensions (FusionPBX v_extensions, domain_uuid-scoped)
                                ├── users + groups (customer admin / user / viewer)
                                ├── departments → ring groups / call-centre queues
                                ├── IVRs, time conditions (business hours), voicemail
                                ├── recordings  /var/lib/freeswitch/recordings/<domain>/
                                ├── CDRs (v_xml_cdr.domain_uuid) → PIS rated_calls.tenant_id
                                ├── tariff plan + fraud profile (PIS)
                                └── DIDs (PIS number inventory → FusionPBX inbound routes)
```

### 4.2 How isolation is enforced (layers)

| Layer | Mechanism |
|---|---|
| SIP authentication | Digest realm = tenant domain; credentials are per domain, so `101@acme` and `101@beta` are different identities with different 24+ character random passwords. |
| Dialplan | Each domain is its own dialplan context; a tenant can dial only its own extensions plus routes PIS explicitly assigns (outbound route per tenant). |
| Data | Every FusionPBX table row carries `domain_uuid`; every PIS table carries `tenant_id` and every query is scoped by a global Eloquent scope + policy tests. |
| Files | Recordings and voicemail stored per domain path. **Customers never get direct file URLs**: the portal streams a file after an authorisation check, via short-lived signed links. |
| UI | FusionPBX UI not customer-facing (§7.2); the customer portal is the only customer UI, and it derives the tenant from the session, never from a request parameter. |
| Superadmin | Only DishNet staff hold FusionPBX superadmin, behind VPN + MFA. |

### 4.3 Roles (customer portal)

| Role | Can |
|---|---|
| Tenant owner | Everything below + users/roles, request extensions, view invoices |
| Tenant admin | Extensions, ring groups, business hours, forwarding, IVR prompts, call history, recordings (if granted) |
| Recording reviewer | Listen/download recordings only (explicit grant — recordings are sensitive) |
| Tenant user | Own voicemail, own forwarding, own call history |
| DishNet support / NOC / billing / superadmin | Staff console, by scope; all actions audited; support access to a tenant's recordings requires a ticket reference |

### 4.4 Isolation tests (automated, run on every PBX upgrade)

1. Register with tenant A's username/password against tenant B's realm → rejected.
2. From A, dial B's extension number, B's feature codes, B's voicemail → not reachable.
3. A's admin requests B's CDR/recording/extension IDs in the portal API → 404 (not 403, to avoid confirming existence).
4. Signed recording link of A used after expiry or by another session → denied.
5. Suspended tenant: registrations refused, outbound blocked, inbound plays announcement; reactivation restores.
6. Per-tenant concurrent-call and spend limits trigger correctly.

---

## 5. CloudBSS integration architecture

### 5.1 Principles

* CloudBSS is the system of record for **who the customer is and what they
  pay for**. PIS is the system of record for **how their telephony is
  configured and what they used**.
* Loose coupling: REST + signed webhooks + idempotency keys. No shared database.
  Either side can be down without corrupting the other; work is queued and
  retried.
* CloudBSS changes are limited to a small, separate module (a package or a
  bounded set of new files) — **no edits to existing CloudBSS behaviour**.
  Exact placement decided after reading the CloudBSS code.

### 5.2 Flows

```mermaid
sequenceDiagram
  participant B as CloudBSS
  participant P as PIS
  participant F as FusionPBX/FreeSWITCH
  B->>P: POST /v1/tenants (Idempotency-Key, package, customer ref)
  P-->>B: 202 Accepted {tenant_id, status: provisioning}
  P->>F: create domain, extensions, voicemail, default dialplan (in one DB transaction) + ESL cache flush
  P-->>B: webhook tenant.provisioned {tenant_id, sip_domain}
  Note over B,P: SIP passwords are never sent to CloudBSS; customer admin sees them once in the portal
  B->>P: POST /v1/tenants/{id}/suspend (reason: unpaid)
  P->>F: disable registrations + outbound; inbound → announcement
  P-->>B: webhook tenant.suspended
  loop hourly
    P->>F: import new CDRs (v_xml_cdr)
    P->>P: rate per tariff plan, apply fraud rules
  end
  P-->>B: webhook usage.period_closed {lines: rated calls, recordings GB, extensions}
  B->>B: invoice
```

### 5.3 PIS API (proposed; our own design — not an existing product API)

| Endpoint | Purpose |
|---|---|
| `POST /v1/tenants` · `GET/PATCH /v1/tenants/{id}` | Create tenant from subscription; change package |
| `POST /v1/tenants/{id}/suspend` · `/reactivate` · `/terminate` | Lifecycle (terminate = suspend + retention timer + deletion) |
| `POST/DELETE /v1/tenants/{id}/extensions` | Add/remove extensions (bounded by package) |
| `POST/DELETE /v1/tenants/{id}/numbers` | Assign DIDs from inventory |
| `GET /v1/tenants/{id}/usage?period=` | Rated usage for invoicing |
| `GET /v1/tenants/{id}/cdrs` | CDR listing for CloudBSS screens |
| `GET/PUT /v1/packages`, `/v1/tariff-plans` | Package entitlements and tariffs (prices remain in CloudBSS; PIS holds entitlements and per-minute rates for rating) |
| Webhooks → CloudBSS | `tenant.provisioned`, `tenant.suspended`, `tenant.reactivated`, `usage.period_closed`, `fraud.alert`, `extension.request` |

Auth: per-client API tokens (Laravel Sanctum) restricted to CloudBSS's
source IP, HMAC-SHA256 signed webhooks with timestamp, idempotency keys on all
mutating calls, OpenAPI spec published in the PIS repo, contract tests on both
sides.

### 5.4 How PIS changes the PBX (supported methods only)

1. **FreeSWITCH Event Socket (ESL)** — documented; used for live state
   (registrations, active calls, `show channels`), killing calls on suspension,
   and cache/XML reloads.
2. **FusionPBX PostgreSQL tables** — FusionPBX's own UI writes these tables;
   there is no comprehensive published REST API in stock FusionPBX that I can
   rely on. PIS writes the same rows the UI would write, in one transaction, then
   triggers the same cache clear. Risk: schema changes on upgrade. Mitigation:
   pin the FusionPBX version, keep the adapter in one module, run a contract test
   suite against the lab on every upgrade before production.
3. **CDRs** — read from `v_xml_cdr` (FusionPBX's CDR import) — read-only.

If the bake-off picks FS PBX, step 2 is replaced by FS PBX's API if it proves
sufficient.

### 5.5 Billing and rating

* **Recurring:** package (Starter 5 / Business 15 / Enterprise 40+), extra
  extensions, numbers, recording storage, premium support, phones and
  installation — all priced and invoiced in CloudBSS; PIS reports quantities.
* **Usage:** PIS rates each answered outbound call: destination prefix →
  tariff plan rate, billing increment (e.g. 60/60 or 1/1, per plan), minimum
  charge. Carrier cost is stored alongside for margin reports.
* **Prepaid / credit limit:** per-tenant spend limit enforced before the call
  (PIS keeps a running balance in Redis + DB; FreeSWITCH checks via a lookup at
  call set-up; calls are cut when exceeded). Exact mechanism (`mod_nibblebill`
  vs. a PIS lookup) chosen in Phase 6 after testing.

---

## 6. Regulatory considerations (not legal advice — confirm with counsel and the regulators)

### 6.1 Uganda

| Topic | What we know | Action |
|---|---|---|
| Regulator / law | Uganda Communications Commission (UCC), Uganda Communications Act 2013. | — |
| Licence | Providing public voice services (including hosted PBX with PSTN access and resale of minutes) requires a UCC licence. Which category covers DishNet's model, and whether DishNet's current licence already covers it, is **unconfirmed**. | Ask UCC formally; describe both models below. |
| Numbering | Numbers are assigned by UCC to licensees; a 2023 ITU notification lists a "79" range for VoIP. DishNet cannot obtain numbers directly without the right licence. | Obtain DIDs from a licensed operator, or apply after licensing. |
| Interconnect | Terminating/originating PSTN traffic must go through licensed operators. Routing international traffic to bypass licensed gateways (SIM boxes, grey routes) is illegal. | Use only licensed operators' SIP trunks. |
| Lawful interception | Regulation of Interception of Communications Act 2010 places obligations on service providers. Hosting outside Uganda may complicate compliance. | Raise with UCC during licensing. |
| Data protection | Data Protection and Privacy Act 2019: registration with the Personal Data Protection Office; restrictions on processing and transferring personal data outside Uganda. **Call recordings and CDRs are personal data.** | Register; customer contract clauses; recording-consent announcement option; evaluate local storage of recordings (§3.5). |

**Lowest-risk commercial model to start:** DishNet sells a hosted PBX
(software service) with on-net calling; PSTN access, numbers and minutes come
from a **licensed operator's SIP trunk** under that operator's licence (DishNet
as reseller/partner, per the operator's agreement), until DishNet's own
authorisation is confirmed.

### 6.2 South Sudan

| Topic | What we know | Action |
|---|---|---|
| Regulator / law | National Communication Authority (NCA), National Communication Act 2012. Operating communications equipment or services without a licence is an offence (s. 28). | — |
| Licence | NCA lists telecom, ISP, broadcasting and postal licences; **whether VoIP/hosted PBX falls under the ISP licence is unconfirmed**. | Written enquiry to NCA. |
| Numbers / trunks | Mobile operators (e.g. MTN South Sudan, Zain, Digitel) — SIP trunk/DID offerings unknown. | Commercial enquiries. |
| Data protection | I am not aware of a comprehensive data-protection statute; contractual protections still apply. | Confirm with counsel. |

**Recommendation:** pilot in Uganda first; South Sudan offers on-net calling
(and international via a licensed trunk) only after NCA confirms the licence
position.

---

## 7. Security assessment

### 7.1 Threats and controls

| Threat | Controls |
|---|---|
| **Toll fraud** (stolen credentials → premium/international calls) — the #1 financial risk | International **off by default** per tenant; allow-list of destination countries per tenant; premium/satellite prefixes blocked globally; per-tenant and per-extension concurrent-call limits (FreeSWITCH `limit`); daily spend cap with automatic block + alert; after-hours international block option; real-time alert on unusual destinations or call bursts. |
| SIP brute force / scanning | Random 24+ char SIP passwords (never user-chosen); fail2ban on FreeSWITCH auth failures (FusionPBX installer ships filters); SIP user-agent/scanner blocking; registration rate limits; optional per-tenant IP restriction (CIDR) for desk-phone-only offices. |
| Admin interface compromise | FusionPBX UI, SSH, Grafana, PostgreSQL, ESL reachable **only** over VPN/VPC; DO Cloud Firewall + nftables default-deny; MFA on PIS staff console and customer portal admins. |
| Cross-tenant access | §4.2 + §4.4 tests. |
| Credential exposure | SIP passwords stored by FusionPBX (FreeSWITCH requires recoverable secrets for digest auth) → DB encrypted volume, DB only on VPC, backups encrypted; shown once in the portal, never emailed, never logged, never sent to CloudBSS. Portal/user passwords: bcrypt/argon2. Secrets in `.env` files with 0600, not in Git. |
| Eavesdropping | TLS for SIP and SRTP where supported; HTTPS everywhere (HSTS). |
| Recording leakage | Per-role permission, signed short-lived links, every listen/download audited, retention policy per tenant, encrypted at rest in Spaces (server-side encryption) and on volume. |
| Data loss | §7.3. |
| Supply chain | Packages from Debian + SignalWire's FreeSWITCH repo (needs a free SignalWire personal access token); pinned versions; unattended security updates for OS; PBX upgrades via lab first. |
| Insider misuse | Audit log of all staff and customer admin actions (who, what, when, from where); least-privilege staff roles. |

### 7.2 Exposure matrix

| Port / service | Exposed to |
|---|---|
| SIP 5060 UDP/TCP, 5061 TLS | Internet (protected by fail2ban, rate limits) |
| RTP 16384–32768 UDP | Internet |
| HTTPS 443 – customer portal, provisioning | Internet |
| FusionPBX UI | VPN only |
| SSH | VPN / admin IPs only, key-only |
| PostgreSQL, ESL 8021, Redis, Prometheus | VPC only |

### 7.3 Backup and recovery

| Data | Method | RPO / retention |
|---|---|---|
| FusionPBX PostgreSQL | `pg_dump` nightly + WAL archiving to Spaces | ≤ 15 min (WAL); 30 days |
| Configuration (`/etc/freeswitch`, FusionPBX files, nginx) | nightly tar to Spaces | 24 h; 30 days |
| Recordings / voicemail | sync to Spaces hourly | ≤ 1 h; per tenant policy |
| PIS DB | nightly + WAL | ≤ 15 min |
| Whole Droplets | DO weekly backups (extra safety net) | 4 weeks |

Recovery runbook target: rebuild pbx-01 from scratch (Ansible + restore) in
**≤ 2 hours**, tested quarterly. Reserved IP and DNS mean phones re-register
without reconfiguration.

---

## 8. DigitalOcean specifications and monthly costs

Prices: USD list prices **to be verified** (U1), excluding VAT/taxes.

### 8.1 Pilot (≤ 10 tenants, ≤ 150 extensions, ≤ 30 concurrent calls)

| Item | Spec | ~USD/mo |
|---|---|---|
| `pbx-01` | Premium AMD/Intel, 4 vCPU / 8 GB / 160 GB NVMe, Debian 12, Reserved IP | 56 |
| Volume for recordings/voicemail | 100 GB | 10 |
| `app-01` (PIS, Redis, monitoring, Docker) | Premium 2 vCPU / 4 GB | 28 |
| `lab-01` (staging + bake-off; can be destroyed between phases) | Basic 2 vCPU / 4 GB | 24 |
| Spaces | 250 GB + 1 TB transfer | 5 |
| Droplet backups (pbx-01, app-01) | weekly, 20% | 17 |
| Bandwidth | within included Droplet transfer | 0 |
| Monitoring, TLS, FreeSWITCH/FusionPBX licences | open source / Let's Encrypt | 0 |
| **Total infrastructure** | | **≈ 140** |

Reference sizing: G.711 ≈ 87 kbit/s per direction per call including
overhead (30 calls ≈ 2.6 Mbit/s each way). Recordings ≈ 0.5–1 MB/min as WAV, far
less if stored compressed (compression option to be verified in Phase 3).

### 8.2 Launch (≤ 100 tenants, ≤ 1,000 extensions): ≈ 300–400 / month

pbx-01 upgraded to General Purpose 4 vCPU / 16 GB (~126), separate PostgreSQL
node or managed PostgreSQL with standby, app-01 ×2, more Spaces.

### 8.3 Growth (hundreds of tenants): ≈ 700–1,000 / month

2 × Kamailio (2 vCPU), 2–3 × FreeSWITCH media nodes (General Purpose 4 vCPU /
16 GB), PostgreSQL primary + replica, 2 × app, monitoring node, ~1–2 TB of
recordings in Spaces.

### 8.4 Costs outside DigitalOcean (to quote)

SIP trunk set-up/monthly and per-minute rates, DID rental (per operator), UCC
and NCA licence/application fees, legal review, mobile softphone app/push
service, phones and installation (resold), staff time (NOC/support).

---

## 9. Phased implementation plan

| Phase | Scope | Exit criteria (all must pass) | Indicative duration |
|---|---|---|---|
| **1** Architecture | This document; decisions D-CP1…; answers to §10 | DishNet approval | now |
| **2** Core PBX (lab, then pilot server) | Region latency tests; lab-01 bake-off (FusionPBX vs FS PBX); pbx-01 install via scripted, dry-run-first installer; firewall, fail2ban, TLS (wildcard), VPN-only admin; 2 test extensions; Yealink/Grandstream/D-Link + 2 softphones; NAT/CGNAT tests incl. Starlink | Registration and two-way audio on all device types over UDP and TLS; SRTP where supported; MOS/jitter recorded; nothing exposed except §7.2 | 2–3 weeks |
| **3** Multi-tenant testing | 3 test companies; IVR, queues, ring groups, business hours, voicemail-to-email, recordings, parking, conferencing, transfers; mobile push decision | §4.4 isolation suite green; feature checklist signed off | 2 weeks |
| **4** CloudBSS integration | New repo `cloudpbx` (PIS); OpenAPI contract; PBX adapter; tenant/extension lifecycle; suspend/reactivate; CDR import; CloudBSS-side module (after reading CloudBSS) | Feature + isolation + idempotency tests in CI; end-to-end in lab | 4–5 weeks |
| **5** Portals | Customer portal (RBAC, MFA, extensions, forwarding, business hours, ring groups, call history, recordings, invoices view via CloudBSS API, extension requests); staff console (tenants, numbers, trunks, live calls, health, audit) | Role-permission test matrix; security review | 4–6 weeks |
| **6** Billing + trunks | Carrier SIP trunk(s) (after contract/licence); number inventory; tariff plans; rating; spend limits; usage → CloudBSS invoices; fraud rules | Rated CDRs reconcile with carrier invoice within agreed tolerance; fraud scenarios blocked | 3–4 weeks |
| **7** Production readiness | External security audit/pen test; SIPp load test; DR drill (rebuild ≤ 2 h); runbooks; pilot with 3–5 friendly customers | Sign-off by DishNet; go/no-go | 3–4 weeks |

Every server change follows the Secure Connect discipline: dry-run first,
backup, rollback script, runbook, DishNet approval, DishNet executes (or grants
access) — no production change without approval.

---

## 10. Decisions and information needed from DishNet

1. **Approve** FusionPBX + FreeSWITCH as the baseline with the FS PBX bake-off (D-CP1–D-CP3).
2. **Which repository is CloudBSS?** I will attach and read it (read-only) before Phase 4.
3. **Licence status** in Uganda and South Sudan for voice and numbering; who at DishNet owns the UCC/NCA conversations.
4. **Carrier shortlist** for SIP trunks/DIDs (e.g. MTN, Airtel, Liquid, Roke in Uganda; MTN/Zain in South Sudan; one international wholesale carrier).
5. **Domain** for the service (e.g. `pbx.dishnetuganda.com` or a new brand domain) and DNS control for wildcard records.
6. **Region**: OK to run latency tests from 2–3 customer sites against FRA1/LON1/AMS3/BLR1 test Droplets?
7. **Repository**: OK to create a new private repo `dishnetafrica/cloudpbx` for PIS and PBX deployment code (this document would move there)?
8. **Access model** for Phase 2: as with Secure Connect, DishNet runs scripts and pastes output, or a dedicated deploy key for the lab Droplet only?
9. A **D-Link DPH-150GE** and at least one Yealink and one Grandstream phone available for Phase 2 testing.
