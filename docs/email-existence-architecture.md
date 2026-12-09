# Pre-Send Email Existence Verification & Uncertainty-Reduction Architecture (v2.0 — Production-Hardened)

**Role:** Senior Software Architecture Design  
**Grounded In:** [email-verification-literature-review.md](file:///Users/kareem/Projects/email-existence-verification/email-verification-literature-review.md)  
**Revised Against:** [Critical Review Pre-Send Email Existence Verification Architecture.md](file:///Users/kareem/Downloads/Critical%20Review%20Pre-Send%20Email%20Existence%20Verification%20Architecture.md)  
**Primary Objective:** Measurably reduce failed email sends caused by nonexistent mailboxes while preventing silent, self-reinforcing false rejections of genuine users under partial observability.

---

## 1. Architectural Reframing & Core Principles

Pre-send email existence is a **partially observable problem with irreducible uncertainty** (catch-all domains, deferred security gateways, greylisting, directory sync lag, and anti-harvest defenses). Binary `valid / invalid` checks inevitably leak bounces or silently lock out genuine users.

This v2.0 architecture implements **staged uncertainty reduction with fail-open, cost-sensitive send gating**, built on seven invariant principles:

1. **Decouple Evidence, Belief, and Policy:** Separate immutable observed facts (`EvidenceRecord`), interpreted mailbox state (`ExistenceState`), and workflow-specific action (`PolicyDecision`).
2. **Distinguish Ambiguity from Non-Evaluation:** `UNCERTAIN` (checked, genuinely ambiguous), `NOT_EVALUATED` (skipped/timed out/breaker open), and `UNDELIVERABLE_BY_SENDER` (sender/ESP incompatibility) are distinct first-class states (resolves **R27**).
3. **Never Trust a Single Uncorroborated Negative:** Temporary directory sync lag, domain outages, and anti-harvest fake `5.1.1` replies happen in production. Hard suppression requires corroborated evidence, a healthy positive-control canary, and absence of a domain-wide bounce storm (resolves **R01, R02**).
4. **Fail Open for Transactional Mail; Protect Critical Mail:** Verification outages, Redis failures, or queue backlogs must never block password resets, 2FA codes, or time-sensitive transactional emails (resolves **R05**).
5. **Isolate Everything That Can Contaminate Reputation or Latency:** Isolate probe IPs/domains from sending IPs/domains, isolate verification sending subdomains (`DKIM d=` + `Return-Path`) from primary transactional domains, and isolate bulk workloads from signup traffic (resolves **R09, R12, R18**).
6. **Close the Loop Without Selective-Labels Blindness:** Collect authenticated remote-MTA outcomes and human-confirmed ownership labels, maintain a randomized exploration holdout with propensity logging, and separate False Discovery Rate (FDR) from False Rejection Rate (FRR) (resolves **R03, R07, R10, R17**).
7. **Prove ROI Before Building Complex Probes:** Measure exact bounce-cause breakdown in Phase 0 Zero-SMTP mode before investing in Stage 3 SMTP probing; start with relational storage, not premature graph infrastructure (resolves **R20**).

---

## 2. High-Level System Architecture

```mermaid
flowchart TD
    subgraph Integration ["Integration, Abuse Defense & UX Plane"]
        AppUI["Signup UI & Pending Verification Poller"]
        AbuseGuard["Facade Abuse Guard (Rate Limit / CAPTCHA / Uniform Errors)"]
        MailDispatch["Transactional & Bulk Mail Dispatcher (Fail-Open Deadlines)"]
        OAuth["OIDC / OAuth Providers (Per-IdP Trust Table)"]
        ConfirmUI["Human-Only Confirm Page (POST / OTP, Anti-Scanner)"]
    end

    subgraph Orchestrator ["Staged Verification Plane (Workload-Isolated)"]
        Gateway["Verification Facade & Singleflight Deduplicator"]
        KillSwitch["Kill Switches (Global / Stage / Provider)"]
        S0["Stage 0: Canonicalize, Dual-Hash, Tenant Memory & Storm Check"]
        S1["Stage 1: RFC∩ESP Syntax, UTS#46 IDN & Typosquat/Typo Engine"]
        S2["Stage 2: SSRF-Safe DNS, Auth Re-Query, Null MX & Fingerprinter"]
        S3Signup["Stage 3A: Priority Signup SMTP Probe Pool (IPv4 Isolated)"]
        S3Bulk["Stage 3B: Bulk Probe Pool (Default Zero-SMTP / Quota-Capped)"]
        S4["Stage 4: Optional Governed Directory / Vendor Enrichment"]
    end

    subgraph SharedCore ["Shared Classification, Health & Policy Plane"]
        ReplyReg["Versioned Reply-Classification Registry (Contract-Tested)"]
        CanarySvc["Probe-Health & Canary Service (Positive + Negative Controls + RBLs)"]
        StormDet["Domain 5.1.1 Storm Detector"]
        EvidenceDB[("Relational Evidence & Tenant Memory Store (TTL & Erasure)")]
        BeliefPolicy["Belief Estimator, Holdout Sampler & Multi-Action Policy Engine"]
    end

    subgraph Telemetry ["Closed-Loop Telemetry & Calibration Plane"]
        WebhookIngest["Authenticated Idempotent ESP Webhook Ingest + DLQ"]
        ESPSync["Bidirectional ESP Suppression Sync"]
        CalibEngine["Hierarchical Calibration & IPW Analytics (FDR / FRR / Brier)"]
    end

    AppUI --> AbuseGuard --> Gateway
    OAuth --> Gateway
    MailDispatch -->|"Deadline-Bound Gate"| Gateway
    KillSwitch -.-> Gateway

    Gateway --> S0 --> S1 --> S2
    S2 -->|"Signup Priority"| S3Signup
    S2 -->|"Bulk Quota"| S3Bulk
    S3Signup --> S4

    S3Signup --> ReplyReg
    S3Bulk --> ReplyReg
    CanarySvc -.->|"Circuit Breaker & Window Voiding"| S3Signup
    CanarySvc -.->|"Circuit Breaker & Window Voiding"| S3Bulk

    S0 --> EvidenceDB
    S1 --> EvidenceDB
    S2 --> EvidenceDB
    ReplyReg --> EvidenceDB
    S4 --> EvidenceDB

    EvidenceDB --> BeliefPolicy
    StormDet --> BeliefPolicy
    BeliefPolicy -->|"Decision + Propensity + Version"| Gateway

    MailDispatch -->|"Isolated Verification Subdomain or Primary Pool"| ESP["External ESP / MTA"]
    ESP -->|"Signed Webhooks (Raw Diagnostics)"| WebhookIngest
    WebhookIngest --> ReplyReg
    WebhookIngest --> StormDet
    WebhookIngest --> EvidenceDB
    WebhookIngest --> ESPSync
    ConfirmUI -->|"Human-Verified Label"| EvidenceDB
    EvidenceDB --> CalibEngine
    CalibEngine -->|"Calibrated Profiles & Non-Linear Cost Params"| BeliefPolicy
```

---

## 3. Two-Speed Execution, Concurrency & UX Recovery

Latency budgets, greylisting behavior, async email edits, and account-stuck states are explicitly reconciled (**R05, R06, R11, R13, R14, R19**):

```mermaid
sequenceDiagram
    participant User as End User
    participant UI as Signup & Pending UI
    participant API as App API & Abuse Guard
    participant Verifier as Verification Engine
    participant Q as Priority Signup Queue
    participant Mailer as Mail Dispatcher

    Note over User,Verifier: Speed 1 — Sync UX Fast-Path (Hard Deadline 150ms)
    User->>UI: Submit email (account_id, email_version=1)
    UI->>API: POST /signup (Rate-limited, CAPTCHA on spike)
    API->>Verifier: Evaluate(email, mode=SYNC_UX, deadline=150ms)
    Verifier->>Verifier: Stage 0 (Tenant Memory) + Stage 1 (RFC∩ESP, Typosquat) + Stage 2 (DNS <= 150ms)

    alt Invalid RFC∩ESP Syntax or Private-IP/Null MX
        Verifier-->>API: SUPPRESS_HARD or UNDELIVERABLE_BY_SENDER
        API-->>UI: Inline validation error (Uniform response for unauth anti-oracle if sensitive)
    else Domain Typo or Known Catch-All Typosquat
        Verifier-->>API: CHALLENGE_TYPO or CHALLENGE_TYPOSQUAT
        API-->>UI: Highlighted domain confirmation prompt
    else DNS Cache Miss > 150ms OR Routable
        Verifier-->>API: PROCEED_TO_ASYNC (state=NOT_EVALUATED or PROBABLE)
        API->>Q: Enqueue Job(account_id, email_hash, email_version=1)
        API-->>UI: Session-bound Pending Verification Page (Polls / SSE)
    end

    Note over Q,Mailer: Speed 2 — Async Pre-Send Gate (Hard Signup Deadline 3s; Fail-Open)
    Q->>Verifier: Singleflight Deduplicated Check(account_id, email_hash, email_version=1)
    alt Timeout (> 3s) OR Greylisted (450/451) OR Breaker Open
        Verifier-->>Mailer: ALLOW_SEND_NOW (NOT_EVALUATED or UNCERTAIN); schedule IP-pinned background probe for future sends
    else Single Probe Nonexistence (e.g., 550 5.1.1 / 5.1.10 / 5.4.1)
        Verifier-->>API: CHALLENGE_PENDING_USER (Verify email_version == 1)
        API-->>UI: Live banner ("We couldn't reach this address — fix or retry") with session-bound edit token
        Note over UI: Unverified accounts auto-expire (e.g., 24h) releasing address
    else Confirmed Valid / Probable / Irreducible Catch-All
        Verifier-->>Mailer: Verify email_version == 1 & decision TTL fresh -> ALLOW_SEND
        Mailer->>Mailer: Dispatch verification link/OTP (Human-only POST/OTP confirm)
    end
```

### Reliability & UX Guarantees
- **Deadline Propagation (R13):** Every stage receives the remaining caller deadline. A Stage 2 DNS cache miss exceeding ~150 ms in `SYNC_UX` aborts cleanly, returns `NOT_EVALUATED (DEADLINE_EXCEEDED)`, and hands off to `ASYNC_PRESEND`.
- **Greylisting Decoupling (R13):** A `450/451` greylist response is **terminal `UNCERTAIN` for the current signup send**—the signup email dispatches immediately rather than stalling 5–15 minutes. A separate background retry pinned to the **exact same `(probe_ip, mail_from)`** updates cache for subsequent sends.
- **No Orphaned Users (R11):** Signup keeps the user on a **session-bound verification-pending screen** (polling or SSE) that surfaces `CHALLENGE_PENDING_USER` within seconds and allows editing the email via a session-bound token. Unverified accounts expire automatically (e.g., 24 hours) and release the email address.
- **Concurrency & Race Safety (R14):** Every async job carries `(account_id, email_hash, email_version)`. State updates and sends compare `email_version` atomically before committing; stale results are discarded. Concurrent identical probes coalesce via distributed **singleflight deduplication** and decisions carry a short pre-send validity TTL (e.g., 5 minutes).
- **Anti-Enumeration & Oracle Hardening (R06):** Public endpoints apply layered rate limits (client IP, device fingerprint, target domain), CAPTCHA/proof-of-work on volume anomalies, strict per-target-domain probe quotas with spike alerts, and uniform unauthenticated error semantics. Suppression memory is **tenant-scoped by default**; cross-tenant sharing is disabled unless covered by an explicit DPA.

---

## 4. State Model, Workflow Classes & Policy Matrix

### 4.1 Explicit Existence & Deliverability States (Resolves R27)

| State | Definition | Must Never Be Conflated With |
|---|---|---|
| `CONFIRMED_EXISTENT` | Fresh human-confirmed ownership, recent remote-MTA delivery (non-catch-all), trusted IdP assertion within TTL, or authorized directory match. | Automated security-scanner link clicks. |
| `PROBABLE_EXISTENT` | Routable MX + positive `250` on verified non-catch-all domain (with passing positive & negative controls), no negative history. | Guaranteed delivery or ownership. |
| `UNCERTAIN` | Actively evaluated, but evidence is genuinely ambiguous (catch-all domain, deferred security gateway, `252`, single uncorroborated negative, active domain storm, greylist). | `NOT_EVALUATED`. |
| `NOT_EVALUATED` | Check did not run or did not finish. Always carries a mandatory `reason` (`SYNC_DEADLINE_EXCEEDED`, `GATE_TIMEOUT_FAIL_OPEN`, `BREAKER_OPEN`, `ZERO_SMTP_MODE`, `KILL_SWITCH_ACTIVE`, `QUOTA_EXCEEDED`). | `UNCERTAIN` (keeps abstention metrics & calibration clean). |
| `DELIVERABILITY_IMPAIRED` | Mailbox likely exists but temporarily/administratively unable to accept mail (`550 5.2.1` disabled, `5.2.2` full). Escalates to temporary suppression after $N$ consecutive failures over $D$ days (e.g., 3 failures over 14 days, **R15**). | `CONFIRMED_NONEXISTENT`. |
| `UNDELIVERABLE_BY_SENDER` | Mailbox may exist, but *our* sender/ESP cannot deliver to it (e.g., ESP-rejected RFC quoted local part, unregistered `privaterelay.appleid.com` sending domain, unsupported SMTPUTF8). | Mailbox nonexistence. |
| `CONFIRMED_NONEXISTENT` | High-certainty nonexistence: invalid `RFC ∩ ESP` syntax, authoritative-reconfirmed `NXDOMAIN`, RFC 7505 Null MX / private-IP MX, OR $\ge 2$ corroborated mailbox-nonexistence observations with clean canaries and no domain storm. | Single probe/bounce, policy `5.7.1`, or `4xx`. |

### 4.2 Workflow Classes, Fail-Open Deadlines & Risk-Tag Policies (Resolves R05, R15, R19, R27)

| Workflow Class | Examples | Gate Deadline & Outage Behavior | What Can Suppress? | Risk-Tag Policy (`disposable`, `role`, `typosquat`, `trap_risk`) |
|---|---|---|---|---|
| **`CRITICAL_SECURITY`** | Password reset, 2FA/MFA codes, security alerts, legally required notices | **Fail Open** at 500 ms (`NOT_EVALUATED` → `ALLOW_SEND`). | **Only** `RFC ∩ ESP` syntax fail, authoritative `NXDOMAIN`/Null MX, or $\ge 3$ independent remote-MTA nonexistence bounces across $\ge 24\text{h}$. **Never** suppressed by SMTP probes alone. | `typosquat`: block recovery tokens without 2FA (**R19**). `disposable`/`role`: allow. |
| **`ACCOUNT_SIGNUP`** | Account verification email/OTP | **Fail Open** at 3 s (`ALLOW_SEND`). | Syntax/DNS hard fails, or $\ge 2$ corroborated nonexistence observations. Single probe negative → `CHALLENGE_PENDING_USER` (**R01**). | `typosquat`: mandatory highlighted confirmation (**R19**). `disposable`: tenant-configurable (`ALLOW_TAG` / `CHALLENGE` / `BLOCK`). `role`: allow with tag. |
| **`TRANSACTIONAL_STD`** | Receipts, invoices, notifications | **Fail Open** at 2 s (`ALLOW_SEND`). | `CONFIRMED_NONEXISTENT`, escalated `DELIVERABILITY_IMPAIRED` (in-app alert instead of email, **R15**), `UNDELIVERABLE_BY_SENDER`. | `disposable`/`role`: allow. |
| **`MARKETING_BULK`** | Newsletters, re-engagement, lifecycle campaigns | **Fail Closed / Defer** on verifier outage (retry later; non-urgent). Default **Zero-SMTP** (**R18**). | `CONFIRMED_NONEXISTENT`, `DELIVERABILITY_IMPAIRED`, `UNDELIVERABLE_BY_SENDER`, stale unengaged addresses, and post-`5.1.1` addresses lacking fresh double opt-in (**R15**). | `trap_risk` (bounced previously or >12m unengaged): **require confirmed re-opt-in** even if SMTP returns `250` (**R15**). `disposable`/`role`: suppress by default. |

---

## 5. Evidence Accumulation, Storm Detection & Reply Classification

### 5.1 Multi-Observation Confirmation & Escalating TTLs (Resolves R01)
No single `5.1.1` (from either an ESP bounce or an SMTP probe) creates a long-lived hard suppression:
1. **Observation 1 (Single Nonexistence Reply):**
   - Records `PROVISIONAL_NONEXISTENT` evidence.
   - At signup, triggers `CHALLENGE_PENDING_USER` ("Check for typos or confirm to send anyway"), never silent suppression.
   - If observed via bounce webhook, enters a **short probation window (24–72 hours)** for non-critical mail while permitting `CRITICAL_SECURITY` mail and user-triggered re-verification.
2. **Corroboration Gate for `CONFIRMED_NONEXISTENT`:**
   - Requires **$\ge 2$ nonexistence observations** separated by at least 30 minutes (guarding against directory sync lag in M365/Workspace) OR across **two distinct paths** (e.g., remote-MTA bounce + healthy-canary probe), provided the **Domain Storm Detector** is quiet.
3. **Escalating Suppression TTLs:**
   - 1st corroborated confirmation: **72 hours**
   - 2nd confirmation after retry/re-entry: **14 days**
   - 3rd+ confirmation: **30–90 days** (with double opt-in required for bulk re-entry per **R15**).

### 5.2 Domain-Level Storm Detector (Resolves R01)
- Stores the **cleartext domain** alongside the keyed email hash in the relational evidence table.
- Tracks rolling 15-minute and 60-minute nonexistence-reply rates per domain against a 14-day domain baseline, plus a **known-good canary check** ("did an address at this domain with verified delivery in the last 30 days just return `5.1.1`?").
- **Trigger:** If a domain's nonexistence rate spikes above baseline (e.g., $>3\times$ baseline with $\ge 5$ events) OR $\ge 2$ recently-delivered addresses at that domain suddenly return nonexistence within 60 minutes:
  - All nonexistence observations for that domain during the storm window are stamped `SUSPECT_DOMAIN_OUTAGE`.
  - Suppression writes for that domain freeze automatically; an operational alert fires; existing delivery records are preserved.

### 5.3 Versioned Reply-Classification Registry (Resolves R04, R29)
Both Stage 3 SMTP probes and ESP webhook ingest pass raw remote-MTA diagnostic strings through the **exact same versioned, contract-tested registry**—never trusting coarse ESP "hard/soft bounce" abstractions:

- **Lookup Key:** `(provider_family, basic_code, enhanced_code, compiled_regex_pattern)`
- **Output:** `(evidence_class, polarity, confidence_tier, registry_version)`
- **Default Fallback:** Any unrecognized reply maps to `UNKNOWN` (→ `UNCERTAIN`), **never** to nonexistence.

| Raw Remote-MTA Reply Example | Provider Family | Classified Evidence Class | State Impact |
|---|---|---|---|
| `550 5.1.1 The email account ... does not exist` | Gmail / Workspace | `MAILBOX_NONEXISTENT` | Counts toward accumulation gate |
| `550 5.1.10 RESOLVER.ADR.RecipientNotFound` | Microsoft 365 / EXO | `MAILBOX_NONEXISTENT` | Counts toward accumulation gate |
| `550 5.4.1 Recipient address rejected: Access denied` | Microsoft 365 (DBEB) | `MAILBOX_NONEXISTENT_DBEB` | Counts toward accumulation gate (verify canary first) |
| `554 delivery error: dd This user doesn't have a ... account` | Yahoo / AOL | `MAILBOX_NONEXISTENT` | Counts toward accumulation gate |
| `550 5.1.0` / `5.1.6` / `5.0.0` + `"user unknown"` / legacy `550 No such user here` | Postfix / Exim / Custom | `MAILBOX_NONEXISTENT_WEAK` | Requires corroborated second observation |
| `550 5.1.1` with policy text (`"blocked"`, `"spamhaus"`, `"reputation"`, `"SPF"`) | Misconfigured MTAs | `POLICY_REJECTION` | **Never** nonexistence; feeds probe-health alerts |
| `550 5.2.1` (disabled) / `550 5.2.2` (over quota) | Cross-provider | `MAILBOX_IMPAIRED` | `DELIVERABILITY_IMPAIRED` (escalates after repeat) |
| `550 5.7.1` / `554 5.7.x` | Cross-provider | `POLICY_REJECTION` | Feeds probe-IP circuit breaker; never suppresses user |
| `421` / `450` / `451` / `452` | Cross-provider | `TRANSIENT_OR_GREYLIST` | Terminal `UNCERTAIN` for current send; IP-pinned retry |
| `252` (cannot verify) | Cross-provider | `INDETERMINATE_VRFY` | `UNCERTAIN` |

All registry rules are versioned in Git, reviewed like code, and guarded by golden contract tests built from real anonymized SMTP/DSN transcripts.

---

## 6. Stage-by-Stage Hardening: Canonicalization, Syntax, DNS & Identity

### 6.1 Canonicalization & Versioned Dual-Key Hashing (Resolves R23, R24)
- **Domain Normalization:** Convert IDNs via **UTS #46** (with Punycode A-label output) and run Unicode confusable / mixed-script detection (flagging homograph spoofing). Lowercase ASCII domain.
- **Local-Part Preservation:** Never rewrite dots, `+` subaddress tags, or case for sending or exact suppression matching.
- **Dual Versioned Keys:**
  - `exact_key`: `v{k}:HMAC-SHA256(pepper_v{k}, exact_local + "@" + ascii_domain)` — **sole key used for suppression matching**.
  - `normalized_key`: `v{k}:HMAC-SHA256(pepper_v{k}, lower_local + "@" + ascii_domain)` — used strictly for analytics, storm correlation, and deduplication.
  - **Pepper Rotation:** Keys carry a `v{k}:` version prefix. During rotation from `v{k}` to `v{k+1}`, writes use `v{k+1}` while reads probe `[v{k+1}, v{k}]` until old TTLs expire.

### 6.2 Syntax, ESP Intersection & Typosquat Defense (Resolves R19, R22)
- **Hard-Fail Boundary (`RFC ∩ ESP`):** Hard-fail only addresses outside the intersection of RFC 5321/5322 validity and what the configured ESP can actually transmit (e.g., quoted local parts like `"john doe"@example.com` or RFC comments rejected by the ESP map to `UNDELIVERABLE_BY_SENDER` / inline error).
- **Provider Syntax Rules = Warnings Only:** Documented provider rules (e.g., Gmail length/character rules) never hard-reject, preventing false rejections on legacy accounts or custom Workspace domains.
- **Typosquat Protection (R19):** Maintain a curated, versioned list of known registered typosquat domains with active catch-all MX (e.g., common misspellings of `gmail.com`, `outlook.com`, `yahoo.com`, `icloud.com`). Overrides on these domains require a **highlighted second confirmation**, stamp `TYPOSQUAT_RISK`, and **prohibit sending account-recovery/reset tokens without a second factor**.

### 6.3 Complete DNS Edge-Case Mapping (Resolves R21)

| DNS Observation | Handling & Resulting State | TTL & Override |
|---|---|---|
| Recursive `NXDOMAIN` | Perform **one direct authoritative nameserver re-query** (bypassing recursive negative cache for newly registered domains). If authoritative `NXDOMAIN` confirmed → `CONFIRMED_NONEXISTENT`. | Short TTL (15–30 min); allow user re-check override. |
| Explicit RFC 7505 Null MX (`MX 0 .`) | `CONFIRMED_NONEXISTENT` (domain explicitly refuses mail). | Clamped DNS TTL (15m–24h). |
| MX resolves to private, loopback (`127.0.0.1`), link-local, or reserved IP | Mapped explicitly to `CONFIRMED_NONEXISTENT` (`DOMAIN_PRIVATE_MX_UNDELIVERABLE`), distinct from SSRF socket block. | Short TTL (1–6h). |
| MX points to CNAME or IP literal | Non-RFC-compliant; attempt bounded single CNAME chase (SSRF-checked) or classify `UNCERTAIN_NONSTANDARD_DNS` (never crash or hard-reject silently). | 1h. |
| No MX, A/AAAA record exists (RFC 5321 Implicit MX) | Treat as potentially routable (`UNCERTAIN` in Zero-SMTP; Stage 3 checks if port 25 listens; connection refused on web-only host → `UNCERTAIN_NO_SMTP_LISTENER`, requires corroboration). | Clamped DNS TTL. |
| `SERVFAIL`, DNSSEC-bogus, or timeout | `NOT_EVALUATED (DNS_TRANSIENT_FAILURE)`. Never cache beyond 60 s; fail open to async. | ≤ 60 s. |

### 6.4 Per-IdP OIDC Trust Table (Resolves R08)
Cryptographic token validity is **never** equated with mailbox existence. Stage 0 enforces an explicit per-IdP trust policy with bounded assertion TTLs (e.g., 30 days):

| Identity Provider | Trust Conditions for `CONFIRMED_EXISTENT` | Caveats & Handling |
|---|---|---|
| **Google / Workspace** | `email_verified == true` AND (`domain == gmail.com` OR `hd` claim matches email domain). | Non-Gmail consumer Google accounts can keep `email_verified=true` after external mailbox deletion → treat as `PROBABLE_EXISTENT`, not permanent confirmation. |
| **Microsoft Entra ID** | Require explicit domain-verification claim (`xms_edov == true` / verified domain match) to defeat nOAuth admin-set email spoofing. | Without `xms_edov`, record **no** identity assertion and run the normal pipeline. |
| **Apple Sign In (`privaterelay.appleid.com`)** | Dedicated provider profile. Check internal config that sending domain + Return-Path are registered with Apple Private Relay. | If sending domain is **not** registered → `UNDELIVERABLE_BY_SENDER` + ops alert (preventing silent 100% bounces). |
| **Generic / Third-Party OIDC** | **Untrusted by default** unless explicitly allowlisted after security review. | Run standard verification pipeline. |

---

## 7. Isolated Probe Infrastructure, Canaries & Protocol Contract

### 7.1 Positive-Control Canaries & Probe-Health Service (Resolves R02)
Interpreting a probe reply requires **both** a negative control (random-address catch-all probe) and a **positive control** (known-live mailbox):
- **Provider & Gateway Canaries:** Maintain dedicated, controlled canary mailboxes across every major provider and gateway family (Gmail, Workspace, Outlook.com, M365 with DBEB, Yahoo/AOL, Proofpoint, Mimecast, custom Postfix).
- **Interleaved Probing:** Probe canaries on a continuous schedule and interleave them randomly with live probes from each probe IP.
- **Per-Domain Sanity Control:** Before trusting a `5.1.1` from a custom corporate domain, verify (when available in cache/history) that the domain still accepts a known recently-delivered address or passes its positive control.
- **Automatic Failure Response & Retrospective Voiding:** If a canary returns nonexistence (`5.1.1`, `5.1.10`, `5.4.1`, etc.):
  1. Immediately trip the circuit breaker for `(probe_ip, provider_family)`.
  2. **Retrospectively void** all negative observations recorded by that `probe_ip` for that `provider_family` during the fault window (since the last passing canary check).
  3. Re-queue affected pending checks for evaluation on a healthy IP or fall back to `NOT_EVALUATED`.

### 7.2 Probe Identity, Reputation Operations & Circuit Breaker (Resolves R12, R18)
- **Complete Probe Identity Spec:**
  - Dedicated probe domain (never shared with sending domains) with working MX, strict SPF, valid `MAIL FROM` (e.g., `verify-probe@probe.mail-check.example.net`) passing sender callout verification, active `postmaster@` and `abuse@` mailboxes, and an HTTPS landing page explaining the verification service with an automated domain opt-out form.
  - **IPv4-Only Default:** Force IPv4 egress on probe sockets unless dedicated IPv6 FCrDNS, SPF, and reputation monitoring are explicitly provisioned.
  - **Hosting AUP Compliance:** Written approval from the hosting/VPS provider authorizing outbound port-25 SMTP verification traffic before deploying Stage 3.
  - **IP Lifecycle Budget:** Pre-allocated standby probe IPs and automated rotation runbook for burned IPs.
- **Statistically Sound Circuit Breaker:**
  - Requires a minimum sample floor (e.g., $n \ge 30$ probes in window) before tripping on rate metrics (`5.7.1`, `421`, timeouts) to avoid low-volume false trips; trips **immediately** on any canary failure or external RBL listing.
  - Continuous ingestion of **Spamhaus, Barracuda, and Microsoft SNDS** status per probe IP.
  - **Exponential Half-Open Recovery:** Probing resumes only after a cool-down window and only after **canary probes pass consecutively** in half-open state.
- **Strict Workload Isolation (R18):**
  - Separate queues, separate token buckets, and separate probe IP pools for `SIGNUP` (strict priority) vs. `BULK` (default Zero-SMTP; hard per-tenant daily quotas). A 1M-address bulk import cannot queue behind or burn the reputation of signup probes.

### 7.3 SMTP Protocol & SSRF Contract (Resolves R29)
Implemented in the stateless Rust/Go probe worker and verified in the SMTP Simulator:
- **SSRF Pinning:** Post-resolution IP check blocking RFC 1918, loopback, link-local, metadata (`169.254.169.254`), CGNAT, multicast, and reserved ranges; connect directly to the validated IPv4 literal.
- **Banner & Early-Talker Compliance:** Wait for complete `220` greeting (including multiline `220-` continuations) before transmitting anything.
- **Handshake & TLS:** Send `EHLO`; fall back cleanly to `HELO` on `500/502`. Support `STARTTLS` opportunistically (mandatory if server responds `530 Must issue a STARTTLS command first`); configurable policy for invalid/expired leaf certs (default: proceed with TLS encryption for probe-only sessions while logging cert anomaly, never downgrade if server mandates TLS).
- **Multiline Replies & Pipelining:** Accumulate full RFC 5321 multiline responses (`XYZ-` until `XYZ `) up to 4 KB buffer cap before parsing. Disable `PIPELINING` by default to ensure deterministic per-command attribution (enable only if explicitly tested per provider).
- **Single-RCPT Discipline:** Issue **at most one `RCPT TO`** per SMTP session followed by `RSET`/`QUIT` to avoid triggering multi-recipient directory-harvest heuristics.
- **Greylist Pinning:** Store `(probe_ip, mail_from)` on `450/451` so background retries hit the remote server from the identical tuple.
- **Strict Timeouts:** Connect $\le 2\text{s}$, command read $\le 2.5\text{s}$, total session $\le 8\text{s}$, max 2 MX hosts tried.

---

## 8. Closed-Loop Ingestion, Reputation Isolation & Unbiased Calibration

### 8.1 Hardened Webhook Ingest & Bidirectional ESP Sync (Resolves R07)
- **Authentication & Replay Defense:** Verify cryptographic ESP webhook signatures (HMAC/Ed25519/RSA per ESP), enforce ESP IP allowlists where offered, and reject timestamps older than a 5-minute skew window.
- **Idempotency & Ordering:** Deduplicate strictly on `(esp_provider, esp_event_id)`. Order state transitions by `event_timestamp`:
  - A `DELIVERED` event timestamped *after* a bounce clears provisional suppression and triggers an audit flag.
  - **Late Async Bounces (DSNs):** Support out-of-band bounces arriving 1–72 hours after initial `250` acceptance by matching on `message_id` + `trace_id`.
- **Bidirectional ESP Suppression Sync:** When a user completes an override/re-verification or a domain storm is cleared, proactively call the ESP's Suppression Removal API so the ESP does not silently drop future emails.
- **Resilience:** Persist raw payloads to a Dead-Letter Queue (DLQ) on parse/downstream error with idempotent replay tooling.

### 8.2 Human-Only Confirmation Ground Truth (Resolves R10)
Security gateways (Microsoft Defender Safe Links, Proofpoint URL Defense, Mimecast) automatically `GET` verification links.
- **Protocol Rule:** Bare `GET` requests to verification URLs **only render a confirmation page**—never confirm ownership. Confirmation requires an explicit human action: a **POST button click** (CSRF-protected, optional lightweight JS challenge) or a **6-digit OTP code** typed into the pending page.
- **Scanner Telemetry Filter:** Log User-Agent, source IP ASN, and time-delta from send; discard known scanner ASNs and sub-second automated bursts. Only human-confirmed completions write `IDENTITY_ASSERTION` ground-truth labels.

### 8.3 Domain + IP Sending Reputation Architecture (Resolves R09)
An isolated IP pool alone does not isolate **domain reputation** (`DKIM d=` and `Return-Path`), and a low-volume cold pool harms B2B catch-all inbox placement. Two sanctioned sending topologies are supported:
1. **Dedicated Warmed Verification Subdomain (Recommended at scale):** Route signup verification traffic through a dedicated subdomain (e.g., `verify.mail.example.com`) with its own `DKIM d=`, `Return-Path`, and dedicated IPs, **warmed continuously with known-good traffic** (not solely high-risk `UNCERTAIN` sends).
2. **Primary Pool with Hourly `UNCERTAIN` Cap (Recommended at lower volume):** Keep `UNCERTAIN` signup mail on the healthy primary transactional domain/IPs, enforced by a hard hourly `UNCERTAIN` volume cap and rolling bounce-rate budget.
- **Continuous Placement Monitoring:** Track inbox placement per pool/subdomain via automated seed tests, **Google Postmaster Tools**, and **Microsoft SNDS**.

### 8.4 Solving Selective-Labels Bias, Calibration & Non-Linear Cost (Resolves R03, R16, R17, R25)
- **Relational Evidence Store (R20):** Start with partitioned relational tables (`verification_assessments`, `evidence_records`, `tenant_mailbox_memory`, `domain_metrics`)—no graph database.
- **Exploration Holdout & Propensity Logging (R03):**
  - For soft-suppressions and `UNCERTAIN` policies (never syntax, authoritative `NXDOMAIN`, or Null MX), route a small randomized exploration fraction (e.g., 1–3%, strictly capped by pool bounce budget) to `ALLOW_SEND`.
  - Log the exact **propensity** $p_i = P(\text{allowed} \mid x_i)$ on every decision record so Phase 3 training applies **Inverse-Propensity Weighting (IPW)**.
  - **Label Hygiene:** Strictly exclude ESP `dropped` / `suppressed` events from ground truth; only **remote-MTA responses** and **human-confirmed completions** count as labels. Record user email-override successes and support re-verifications as labeled false rejections.
  - Schedule a **periodic shadow audit** (e.g., 1 week per quarter on a bounded sample) to detect silent policy drift.
- **Hierarchical Partial-Pooling Model (R25):**
  - Instead of dropping correlated features or waiting indefinitely for custom-domain sample minimums, fit a **hierarchical (partial-pooling) regularized logistic model** across levels: `global → provider_family → gateway_family → domain`.
  - Include all evidence features (allowing L2 regularization to learn empirical correlations directly from data) and place opaque Stage 4 commercial vendors in their own feature group to measure empirical lift over Stage 3.
- **Multi-Action, Non-Linear Cost Policy (R16):**
  - Choose action $a \in \{\text{ALLOW}, \text{CHALLENGE}, \text{OFFER\_OAUTH}, \text{DEFER}, \text{SUPPRESS}\}$ minimizing expected loss:
    $$a^* = \arg\min_a \mathbb{E}\big[L(a, Y; r_{\text{pool}})\big]$$
    where each action carries an explicit business cost (e.g., `CHALLENGE` includes empirical user drop-off friction) and bounce cost $C_{\text{FN}}(r_{\text{pool}})$ increases **non-linearly** as rolling pool/domain bounce rate $r_{\text{pool}}$ approaches ESP/ISP warning thresholds, backed by a hard pool bounce-rate circuit breaker.
- **Rigorous Metrics & Sample Sizing (R17):**
  - Report **FDR** (share of `CONFIRMED_NONEXISTENT` flags that were actually genuine) and **FRR** (share of genuine human-confirmed users wrongly suppressed) **separately**, both with 95% Wilson confidence intervals.
  - Enforce upfront sample-size gates: demonstrating $<0.1\%$ error at 95% confidence with zero observed errors requires **$n \approx 3{,}000$ human-confirmed positive labels per evaluated segment** (Rule of Three: $3 / 0.001 = 3{,}000$).

---

## 9. Privacy, Vendor Governance, SLOs & Test Harness

### 9.1 Privacy, Retention & GDPR Compliance (Resolves R24)
- **Pseudonymous Classification:** Keyed HMAC email hashes are explicitly treated as **pseudonymous personal data** under GDPR, not anonymous data.
- **Table-Level Retention:**
  - Raw `evidence_records` & SMTP diagnostic excerpts: **90 days** automated purge.
  - `tenant_mailbox_memory` (delivery/suppression hashes): bounded by escalating TTL (max **90 days** without renewal) unless retained under a documented legitimate-interest suppression register.
  - Aggregated provider/domain metrics (zero mailbox identifiers): **18–24 months**.
- **Erasure (DSAR):** User deletion requests erase both `exact_key` and `normalized_key` hashes across evidence and memory tables, retaining only a minimal legal/suppression tombstone if required under documented legitimate interest.
- **Probing DPIA:** Because Stage 3 discloses recipient addresses to third-party MX hosts, complete a Data Protection Impact Assessment (DPIA) and document the lawful basis prior to Phase 2.

### 9.2 Stage 4 Vendor Governance (Resolves R28)
Any external commercial verification adapter must pass a formal checklist before activation:
- Contractual **zero-retention / no-resale** guarantee for submitted addresses and signed DPA + data-residency alignment.
- Defined API SLA and strict client timeout ($\le 2\text{s}$).
- Hard **per-tenant monthly spend cap** (auto-degrading to `NOT_EVALUATED (BUDGET_EXCEEDED)`).
- Explicit licensing terms governing whether returned classifications may be cached locally.

### 9.3 SLOs, Kill Switches & SMTP Behavior Simulator (Resolves R26)
- **Service Level Objectives:**
  - `SYNC_UX` gate latency: p95 $\le 120\text{ ms}$, p99 $\le 150\text{ ms}$ (deadline-enforced).
  - `ASYNC_PRESEND` signup gate latency: p95 $\le 1.5\text{ s}$, p99 $\le 3.0\text{ s}$ (fail-open).
  - `CRITICAL_SECURITY` mail delay due to verifier: **0 s** (max 500 ms fail-open).
  - Webhook ingest lag: p95 $\le 10\text{ s}$; DLQ age $< 5\text{ min}$.
- **Multi-Level Kill Switches:** Instant feature-flag kill switches at four granularities: **Global Bypass**, **Per-Stage**, **Per-Provider**, and **Per-Workflow**, backed by documented on-call runbooks and quarterly game-day failure drills (simulating Redis outage, canary failure, and domain bounce storm).
- **SMTP Behavior Simulator:** Standalone test harness reproducing greylisting (keyed on IP/sender/recipient), tarpits, catch-all, M365 DBEB (`5.4.1`), fake harvest-defense `5.1.1`, multiline banners, `STARTTLS` requirements, early-talker checks, and private-IP DNS responses.

### 9.4 Mandatory 22-Scenario Edge-Case Regression Matrix
Every scenario below runs automatically in CI against the SMTP Simulator and Policy Engine:

| # | Scenario | Expected State | Expected Action (Context) | Validates |
|---|---|---|---|---|
| 1 | M365 mailbox created 2 min ago; RCPT returns `550 5.1.10` | `UNCERTAIN` (1st observation) | `CHALLENGE_PENDING_USER` / `ALLOW_SEND` (Signup) | R01, R04 |
| 2 | 40% of known-good addresses at one domain return `5.1.1` in 1h | Bounces stamped `SUSPECT_DOMAIN_OUTAGE` | `ALLOW_SEND`; storm alert raised | R01 |
| 3 | Canary behind Proofpoint returns `5.1.1` | Probe-health failure | Breaker trips; IP window negatives voided | R02 |
| 4 | Gateway answers `250` to random & real recipients | `UNCERTAIN` (`CATCH_ALL_DEFERRED`) | `ALLOW_SEND` (Signup) | Baseline |
| 5 | Exchange Online DBEB replies `550 5.4.1` | `MAILBOX_NONEXISTENT_DBEB` (needs 2nd obs) | `CHALLENGE_PENDING_USER` | R01, R04 |
| 6 | Yahoo replies `554 delivery error: dd This user doesn't have...` | `MAILBOX_NONEXISTENT` via registry | Per accumulation policy | R04 |
| 7 | Verifier down or queue 5 min behind; password reset requested | `NOT_EVALUATED (GATE_TIMEOUT)` | `ALLOW_SEND` (Fail-open) | R05, R27 |
| 8 | Bounce webhook with invalid HMAC signature | Rejected at ingest (401) | No state change | R07 |
| 9 | Duplicate webhooks; `DELIVERED` arrives after bounce | Resolved by `event_id` & `event_timestamp` | Idempotent, consistent state | R07 |
| 10 | Microsoft OIDC login with no `xms_edov` domain-verification claim | No identity assertion recorded | Normal pipeline | R08 |
| 11 | Apple Private Relay address; sending domain unregistered | `UNDELIVERABLE_BY_SENDER` | Block send; alert ops to register domain | R08, R27 |
| 12 | Verification link opened only by Safe Links `GET` scanner | Not confirmed | Account stays pending; no positive label | R10 |
| 13 | User edits email while job for old address is in flight | Stale `email_version` discarded | Zero impact on new address | R14 |
| 14 | Greylist `451`, retry attempted | `UNCERTAIN` now; retry pinned to same `(IP, MAIL FROM)` | `ALLOW_SEND` now (Signup) | R13 |
| 15 | Sync check; MX lookup returns `SERVFAIL` after 4 s | `NOT_EVALUATED (SYNC_DEADLINE)` | `PROCEED_TO_ASYNC` within 150 ms | R13, R21 |
| 16 | MX record resolves to `127.0.0.1` | `CONFIRMED_NONEXISTENT` (`PRIVATE_MX`) | Inline error | R21 |
| 17 | Newly registered domain; recursive negative-cache `NXDOMAIN` | Authoritative re-query executed | User override allowed | R21 |
| 18 | Catch-all typosquat domain; user overrides suggestion | `UNCERTAIN` + `TYPOSQUAT_RISK` | Highlighted 2nd confirm; no recovery tokens w/o 2FA | R19 |
| 19 | Hard-bounced 18 months ago, now returns `250`; bulk campaign | `TRAP_RISK` | Suppress bulk; require double opt-in | R15 |
| 20 | 1M-address bulk import during signup peak | Isolated bulk queue / Zero-SMTP | Signup p95 latency unaffected | R18 |
| 21 | Quoted local part (`"john doe"@example.com`) rejected by ESP | `UNDELIVERABLE_BY_SENDER` | Inline error | R22 |
| 22 | Mixed-case address bounced; later re-entered in lowercase | Exact-key match only (no merge) | Evaluated per policy | R23 |

---

## 10. Exit-Criteria Rollout Gates (Resolves R20 & Replaces Time-Based Phases)

Advancement is governed strictly by empirical exit criteria rather than calendar weeks:

### Phase 0 — Instrumentation, ROI Baseline & Shadow Mode
- **Deliverables:** Authenticated/idempotent webhook ingest + DLQ; shared Reply-Classification Registry; human-only POST/OTP confirmation; relational evidence tables with retention/erasure; SMTP Behavior Simulator + 22-case CI suite; Zero-SMTP shadow logging.
- **Exit Criteria:**
  1. Published empirical **bounce-cause breakdown** (exact share from syntax, typos, `NXDOMAIN`, Null MX, repeat bounces, and remaining mailbox-level `5.1.1`).
  2. Formal **Stage 3 Go/No-Go Decision:** proceed to build Stage 3 *only* if residual mailbox-level `5.1.1` volume justifies probe infrastructure cost and operational risk.
  3. FDR and FRR dashboards live with 95% confidence intervals and planned sample sizes ($n \ge 3{,}000$ positives per target segment).

### Phase 1 — Zero-SMTP Production Gates
- **Exit Criteria (Must Hold Before Shipping):**
  1. Fail-open deadlines, `CRITICAL_SECURITY` exemption lane, and multi-level kill switches verified via game-day drill.
  2. Reply-Classification Registry active on webhook ingest; Domain Storm Detector live; authoritative `NXDOMAIN` re-query & typosquat list live.
  3. Anti-enumeration rate limits, uniform unauthenticated responses, tenant-scoped memory, dual-key hashing, and per-IdP OIDC trust table verified.
  4. Bidirectional ESP suppression sync tested end-to-end.

### Phase 2 — Per-Provider Isolated Stage 3 Enforcement (Only if Phase 0 Go/No-Go Approved)
- **Entry Criteria (Enforced Per Provider, Never Globally):**
  1. DPIA approved; hosting AUP written approval obtained; probe identity (FCrDNS, SPF, `MAIL FROM`, abuse/opt-out page, IPv4-only) live.
  2. Positive-control canaries green per target provider for **14 consecutive days**; RBL/SNDS monitors wired to statistical circuit breaker.
  3. Shadow-mode upper 95% CI bound on **FDR** below business target at the planned sample size for that specific provider.
  4. Dedicated verification subdomain warmed (or primary-pool `UNCERTAIN` cap live); workload isolation (`SIGNUP` vs `BULK`) verified under load; session-bound verification-pending UX with email-edit shipped.

### Phase 3 — Unbiased Hierarchical Calibration & Multi-Action Optimization
- **Entry Criteria:**
  1. Exploration holdout has reached planned sample sizes per provider segment; propensity $p_i$ logged on 100% of decisions; ESP-dropped events excluded from training labels.
  2. Hierarchical partial-pooling model beats Phase 1 deterministic rules on held-out **IPW-weighted Brier Score** and calibration error without exceeding the hard pool bounce-rate budget.
  3. Any Stage 4 commercial adapter has passed the Vendor Governance checklist and demonstrated statistically significant marginal lift over Stage 3.

---

## 11. Critical Review Traceability Matrix (R01–R29)

| ID | Priority | Finding Summary | Resolved In |
|---|---|---|---|
| **R01** | P0 | Single `5.1.1` → 90d hard suppression | §5.1 (Multi-obs gate, signup `CHALLENGE`, escalating TTLs), §5.2 (Domain Storm Detector) |
| **R02** | P0 | No positive-control canaries | §7.1 (Interleaved provider/gateway canaries, domain sanity control, window voiding) |
| **R03** | P0 | Selective-labels blindness | §8.4 (Exploration holdout, propensity logging/IPW, remote-MTA-only labels, quarterly shadow audits) |
| **R04** | P0 | Status-code taxonomy only `5.1.1` | §5.3 (Versioned, contract-tested Reply-Classification Registry shared by Stage 3 & webhooks) |
| **R05** | P0 | No fail-open rule / critical mail unprotected | §4.2 (Workflow classes, `CRITICAL_SECURITY` lane, fail-open deadlines), §9.3 (Kill switches) |
| **R06** | P1 | Signup mailbox-enumeration oracle | §3 (Rate limits, CAPTCHA/PoW, uniform unauth responses, domain probe quotas, tenant-scoped memory) |
| **R07** | P1 | Unauthenticated/unordered webhooks & ESP desync | §8.1 (Signature/IP/replay checks, `event_id` idempotency, timestamp ordering, late DSNs, bidirectional ESP sync, DLQ) |
| **R08** | P1 | Uniform OIDC email trust | §6.4 (Per-IdP trust table: Google `hd`, Entra `xms_edov`, Apple Private Relay registration, TTLs) |
| **R09** | P1 | IP pool doesn't isolate domain reputation | §8.3 (Warmed verification subdomain `DKIM d=`/`Return-Path` OR primary pool + `UNCERTAIN` cap + Postmaster/SNDS) |
| **R10** | P1 | Security scanner clicks pollute ground truth | §8.2 (Human-only POST/OTP confirmation + scanner UA/IP/timing filter) |
| **R11** | P1 | Async suppression leaves user stuck | §3 (Session-bound pending page with polling/SSE, inline edit token, unverified account expiry) |
| **R12** | P1 | Probe reputation operations underspecified | §7.2 (Probe identity spec, `MAIL FROM`/MX/SPF/opt-out, IPv4 default, hosting AUP, statistical breaker + RBLs, IP budget) |
| **R13** | P1 | Latency budgets contradict greylisting/DNS | §3 (150ms sync DNS cutoff → async, 3s signup deadline, greylist terminal `UNCERTAIN` + IP-pinned bg retry) |
| **R14** | P1 | Race conditions between edits, jobs & sends | §3 (`(account_id, email_hash, email_version)` optimistic versioning, singleflight dedup, decision TTL) |
| **R15** | P1 | Spam traps & recycled mailboxes unmodeled | §4.1 (`5.2.x` escalation), §4.2 (`TRAP_RISK`, double opt-in after `5.1.1`, engagement gate for bulk, in-app alerts) |
| **R16** | P1 | Linear binary cost ignores aggregate thresholds | §8.4 (Multi-action expected loss + non-linear $C_{\text{FN}}(r_{\text{pool}})$ + hard pool bounce budget) |
| **R17** | P1 | FRR vs FDR conflation & missing sample sizing | §8.4 (Separate FDR/FRR with 95% Wilson CIs, Rule-of-Three $n \approx 3{,}000$ per segment) |
| **R18** | P1 | No workload isolation (signup vs bulk) | §7.2 (Separate queues, buckets & IPs; signup priority; bulk Zero-SMTP default + tenant quotas) |
| **R19** | P1 | Typosquat catch-all domains get tokens | §6.2 & §4.2 (Curated typosquat MX list, highlighted 2nd confirm, no recovery tokens without 2FA) |
| **R20** | P1 | No baseline ROI per stage / premature graph DB | §8.4 (Relational store) & §10 (Phase 0 bounce-cause breakdown + formal Stage 3 Go/No-Go gate) |
| **R21** | P2 | DNS edge cases inconsistent | §6.3 (Authoritative `NXDOMAIN` re-query, private-IP MX state, CNAME/IP-literal/SERVFAIL/A-fallback map) |
| **R22** | P2 | Provider syntax rules & ESP-unsendable syntax | §6.2 (`RFC ∩ ESP` hard-fail boundary, provider rules as warnings, UTS #46 + confusable check) |
| **R23** | P2 | Canonicalization & hash-key strategy undefined | §6.1 (Dual versioned `exact_key` / `normalized_key`, pepper versioning with dual-read rotation) |
| **R24** | P2 | Pseudonymous data treated as anonymous | §9.1 (GDPR pseudonymous classification, per-table retention, DSAR hash erasure, Stage 3 DPIA) |
| **R25** | P2 | Coarse independence groups & calibration | §8.4 (Hierarchical partial-pooling model learning correlations; opaque vendor feature group) |
| **R26** | P2 | No SLOs, kill switches or SMTP simulator | §9.3 (SLOs, 4-tier kill switches, runbooks, game days, SMTP Behavior Simulator) & §9.4 (22-case matrix) |
| **R27** | P2 | Conflates not checked with ambiguous | §4.1 (`NOT_EVALUATED` with reason + `UNDELIVERABLE_BY_SENDER` + explicit workflow risk-tag policies) |
| **R28** | P3 | Stage 4 vendor governance thin | §9.2 (Zero-retention DPA, SLA, per-tenant spend caps, caching terms) |
| **R29** | P3 | SMTP protocol details unspecified | §7.3 (Banner wait, `EHLO`→`HELO`, `STARTTLS`, multiline, no `PIPELINING`, single `RCPT`, `252`) |
