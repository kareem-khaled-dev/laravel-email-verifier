# Laravel Package Blueprint: Plug-and-Play Pre-Send Email Verification

**Implements:** [email-existence-architecture.md](email-existence-architecture.md) (v2.0 Production-Hardened)  
**Package:** `t-horizons/laravel-email-verifier` (`THorizons\EmailVerifier`)  
**Target Runtime:** Laravel 13 + PHP 8.3+ (backward-compatible with PHP 8.0+ and Laravel 9–13)  
**Default Operating Mode:** Zero-SMTP Shadow Mode (Phase 0 baseline instrumentation) → Zero-SMTP Enforcement (Phase 1) → Opt-In Stage 3 Probing (Phase 2, gated by Phase 0 ROI)

---

## 1. Package Design Philosophy

- **Zero-Friction Plug-and-Play:** Installing the package requires **no outbound port 25**, **no external daemon**, and **no graph database**. Out of the box, it runs on Laravel's existing database, cache (Redis/database), queue, and mailer stack.
- **Shadow-First Defaults:** Because baseline ESP bounce logs do not exist yet, `EV_MODE=shadow` ships as the default. The package immediately captures authenticated ESP bounces or RFC 3464 SMTP DSNs, classifies them via the versioned Reply Registry, filters security-scanner clicks, and builds an empirical bounce-cause breakdown before blocking a single email.
- **Developer-Controlled Economics & Policies:** Error costs (`c_fp`, `c_fn_base`, `c_challenge`), bounce-rate caps, workflow deadlines, kill switches, and mailer routing live in a publishable `config/email-verifier.php` file backed by `.env` variables.
- **Hexagonal & Swappable:** External concerns—ESP webhook parsers/suppression APIs, DNS resolvers, Stage 3 isolated SMTP workers, and Stage 4 vendors—sit behind clean PHP interfaces.

---

## 2. Package Architecture & Laravel Lifecycle Integration

```mermaid
flowchart LR
    subgraph LaravelApp ["Host Laravel Application"]
        FormReq["FormRequest / VerifiableEmail Rule"]
        PendingUI["Pending Verification Controller (Poll / Edit Email)"]
        Mailable["Mailable / Notification + #[VerificationWorkflow]"]
        ConfirmCtrl["HumanConfirmEmailController (GET Page -> POST / OTP)"]
        WebhookCtrl["Signed ESP Webhook Controller"]
    end

    subgraph PkgCore ["Laravel Email Verification Package"]
        Facade["EmailVerifier Facade & Pipeline"]
        Listener["PreSendVerificationListener (MessageSending + Fail-Open)"]
        Job["VerifyEmailPreSendJob (Singleflight + email_version)"]
        Registry["ReplyClassificationRegistry (Versioned JSON)"]
        Storm["DomainStormDetector"]
        Policy["WorkflowPolicyEngine (Config Costs & Holdout)"]
        EspMgr["EspAdapterManager (SES / Postmark / Mailgun / SendGrid / Resend)"]
        ProbePort["ProbeClientInterface (NullProbeClient default / HttpWorker)"]
    end

    subgraph Storage ["Existing Laravel Infrastructure"]
        DB[("Relational DB (ev_* tables)")]
        Cache[("Laravel Cache (Singleflight / DNS / Cooldowns)")]
        Queue[("Laravel Queues (signup-priority / bulk-low)")]
    end

    FormReq -->|"Sync <= 150ms"| Facade
    PendingUI -->|"email_version check"| Facade
    Mailable --> Listener
    Listener -->|"Deadline <= 500ms-3s"| Facade
    Listener -->|"Inject X-EV-Trace-Id"| EspMgr
    Facade --> Job --> Queue
    Facade --> Policy
    Facade --> Storm
    Facade --> ProbePort
    WebhookCtrl --> EspMgr --> Registry --> DB
    ConfirmCtrl -->|"Human Label"| DB
    Facade --> DB
    Facade --> Cache
```

---

## 3. Directory & Namespace Layout

```text
packages/laravel-email-verification/
├── composer.json
├── config/
│   └── email-verification.php          # Publishable config (.env-backed)
├── database/
│   └── migrations/
│       ├── 0001_create_ev_assessments_table.php
│       ├── 0002_create_ev_evidence_records_table.php
│       ├── 0003_create_ev_mailbox_memory_table.php
│       ├── 0004_create_ev_webhook_events_table.php
│       ├── 0005_create_ev_domain_metrics_table.php
│       └── 0006_create_ev_canary_runs_table.php
├── resources/
│   ├── registry/
│   │   └── smtp-replies-v1.json        # Versioned, contract-tested reply rules
│   ├── lists/
│   │   ├── common-domains.json         # Typo suggestion targets
│   │   └── typosquat-mx-domains.json   # Known catch-all typosquat domains
│   └── views/
│       └── confirm-email.blade.php     # Human-only POST/OTP confirmation page
├── routes/
│   └── email-verification.php          # Signed webhooks, pending status, human confirm
├── src/
│   ├── EmailVerificationServiceProvider.php
│   ├── Facades/EmailVerifier.php
│   ├── Attributes/VerificationWorkflow.php
│   ├── Contracts/
│   │   ├── EmailVerifierInterface.php
│   │   ├── ReplyClassifierInterface.php
│   │   ├── EspAdapterInterface.php
│   │   ├── ProbeClientInterface.php
│   │   ├── DnsResolverInterface.php
│   │   └── EnrichmentClientInterface.php
│   ├── Data/                           # Readonly PHP 8.2+ DTOs & Backed Enums
│   │   ├── ExistenceState.php          # 7 explicit states (incl. NOT_EVALUATED, UNDELIVERABLE_BY_SENDER)
│   │   ├── NotEvaluatedReason.php
│   │   ├── PolicyAction.php
│   │   ├── WorkflowClass.php
│   │   ├── CanonicalEmail.php          # exact_key, normalized_key, cleartext domain
│   │   ├── EvidenceRecordData.php
│   │   └── VerificationDecision.php
│   ├── Pipeline/
│   │   ├── Stage0MemoryAndStorm.php
│   │   ├── Stage1SyntaxAndTypo.php
│   │   ├── Stage2DnsAndFingerprint.php
│   │   ├── Stage3ProbeOrchestrator.php
│   │   └── Stage4Enrichment.php
│   ├── Classification/
│   │   ├── ReplyClassificationRegistry.php
│   │   ├── ProviderFingerprinter.php
│   │   ├── OidcTrustEvaluator.php
│   │   └── DomainStormDetector.php
│   ├── Policy/
│   │   ├── WorkflowPolicyEngine.php    # Phase 1 rules + Phase 3 cost-sensitive loss
│   │   ├── HoldoutSampler.php          # Randomized exploration + propensity
│   │   └── SuppressionManager.php      # Multi-obs accumulation + escalating TTLs
│   ├── Adapters/
│   │   ├── Esp/ (SesAdapter, PostmarkAdapter, MailgunAdapter, SendGridAdapter, ResendAdapter)
│   │   ├── Dns/ (NativeDnsResolver with Auth Re-Query + SSRF CIDR Guard)
│   │   └── Probe/ (NullProbeClient, HttpWorkerProbeClient, SimulatedProbeClient)
│   ├── Http/
│   │   ├── Controllers/ (WebhookController, HumanConfirmController, PendingVerificationController)
│   │   └── Middleware/ (VerifyEspWebhookSignature, AllowEspWebhookIps)
│   ├── Listeners/PreSendVerificationListener.php
│   ├── Jobs/VerifyEmailPreSendJob.php
│   ├── Rules/VerifiableEmail.php
│   └── Console/Commands/
│       ├── ReportBaselineCommand.php   # Phase 0 bounce breakdown + FDR/FRR + Stage 3 Go/No-Go
│       ├── PruneEvidenceCommand.php    # GDPR retention cleanup
│       ├── EraseMailboxCommand.php     # GDPR DSAR hash erasure
│       ├── ReplayWebhookDlqCommand.php
│       ├── RunCanaryChecksCommand.php
│       └── TestReplyRegistryCommand.php
└── tests/
    ├── Simulator/SmtpBehaviorSimulator.php
    ├── Feature/EdgeCaseMatrixTest.php  # All 22 scenarios from Architecture §9.4
    └── Contract/ReplyRegistryGoldenTest.php
```

---

## 4. Publishable Configuration (`config/email-verifier.php`)

Install from GitHub and publish the configuration file:

```bash
composer config repositories.t-horizons-laravel-email-verifier vcs https://github.com/kareem-khaled-dev/laravel-email-verifier
composer require t-horizons/laravel-email-verifier:^0.1
php artisan vendor:publish --tag=email-verifier-config
php artisan migrate
```

Key highlights in `config/email-verifier.php` (see the repository's [config/email-verifier.php](../config/email-verifier.php) for the exact live template):

```php
<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Operating Mode & Multi-Level Kill Switches (R05, R26)
    |--------------------------------------------------------------------------
    | Modes: 'shadow' (log-only baseline, never blocks) | 'enforce'
    */
    'mode' => env('EV_MODE', 'shadow'),

    'kill_switches' => [
        'global_bypass' => env('EV_GLOBAL_BYPASS', false),
        'disabled_stages' => explode(',', (string) env('EV_DISABLED_STAGES', 'stage3_probe,stage4_enrichment')),
        'disabled_providers' => array_filter(explode(',', (string) env('EV_DISABLED_PROVIDERS', ''))),
        'disabled_workflows' => array_filter(explode(',', (string) env('EV_DISABLED_WORKFLOWS', ''))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Versioned Keyed Hashing (R23, R24)
    |--------------------------------------------------------------------------
    | Keys carry a version prefix (e.g. "v1:..."). Keep previous peppers
    | listed during rotation so reads match both versions cleanly.
    */
    'hashing' => [
        'current_version' => env('EV_PEPPER_VERSION', 'v1'),
        'peppers' => [
            'v1' => env('EV_PEPPER_V1', env('APP_KEY')),
            // 'v2' => env('EV_PEPPER_V2'),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Workflow Profiles & Developer-Configurable Error Costs (R05, R15, R16, R19, R27)
    |--------------------------------------------------------------------------
    | Tune c_fp (cost of blocking a genuine user) vs c_fn_base (cost of a hard
    | bounce) in your preferred currency or relative units per use case.
    */
    'workflows' => [
        'critical_security' => [
            'fail_open' => true,
            'sync_deadline_ms' => 150,
            'async_deadline_ms' => 500,
            'allow_probe_suppression' => false, // Never suppress password reset/2FA on probe alone
            'min_independent_bounces_to_suppress' => 3,
            'mailer' => env('EV_CRITICAL_MAILER', null), // null = app default mailer
            'risk_tags' => [
                'typosquat' => 'require_2fa_for_recovery',
                'disposable' => 'allow',
                'role' => 'allow',
            ],
        ],

        'account_signup' => [
            'fail_open' => true,
            'sync_deadline_ms' => 150,
            'async_deadline_ms' => 3000,
            'single_probe_negative_action' => 'challenge_pending_user', // Never silent suppress on 1st obs
            'costs' => [
                'c_fp' => (float) env('EV_SIGNUP_C_FP', 25.00),       // Lost signup value
                'c_fn_base' => (float) env('EV_SIGNUP_C_FN', 0.50),   // Single bounce baseline cost
                'c_challenge' => (float) env('EV_SIGNUP_C_CHALLENGE', 2.00),
                'pool_bounce_budget_rate' => (float) env('EV_SIGNUP_MAX_BOUNCE_RATE', 0.02),
            ],
            // Sending pool strategy (R09): default primary pool + hourly uncertain cap;
            // optionally set EV_VERIFY_MAILER to a warmed verification subdomain mailer.
            'uncertain_routing' => [
                'mailer' => env('EV_VERIFY_MAILER', null),
                'max_uncertain_share_per_hour' => (float) env('EV_SIGNUP_UNCERTAIN_CAP', 0.15),
            ],
            'risk_tags' => [
                'typosquat' => 'challenge_highlighted_confirm',
                'disposable' => env('EV_SIGNUP_DISPOSABLE_POLICY', 'allow_tagged'), // allow_tagged|challenge|block
                'role' => 'allow_tagged',
            ],
        ],

        'transactional_std' => [
            'fail_open' => true,
            'sync_deadline_ms' => 150,
            'async_deadline_ms' => 2000,
            'costs' => [
                'c_fp' => (float) env('EV_TX_C_FP', 15.00),
                'c_fn_base' => (float) env('EV_TX_C_FN', 0.50),
                'pool_bounce_budget_rate' => 0.02,
            ],
            'risk_tags' => [
                'typosquat' => 'allow_tagged',
                'disposable' => 'allow',
                'role' => 'allow',
            ],
        ],

        'marketing_bulk' => [
            'fail_open' => false, // Defer non-urgent bulk sends if verifier is unavailable
            'sync_deadline_ms' => 250,
            'async_deadline_ms' => 10000,
            'use_stage3_probe' => false, // Default Zero-SMTP for bulk (R18)
            'require_recent_engagement_days' => (int) env('EV_BULK_ENGAGEMENT_DAYS', 365),
            'require_double_opt_in_after_511' => true, // Spam-trap / recycled mailbox guard (R15)
            'costs' => [
                'c_fp' => (float) env('EV_BULK_C_FP', 1.00),
                'c_fn_base' => (float) env('EV_BULK_C_FN', 5.00),
                'pool_bounce_budget_rate' => (float) env('EV_BULK_MAX_BOUNCE_RATE', 0.01),
            ],
            'risk_tags' => [
                'typosquat' => 'suppress',
                'disposable' => 'suppress',
                'role' => 'suppress',
                'trap_risk' => 'require_re_opt_in',
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Accumulation, Escalating TTLs & Domain Storm Detector (R01, R15)
    |--------------------------------------------------------------------------
    */
    'accumulation' => [
        'min_observations_for_confirmed' => 2,
        'min_separation_minutes' => 30,
        'escalating_suppression_hours' => [72, 336, 2160], // 3d -> 14d -> 90d
        'impaired_escalation' => [
            'max_52x_failures' => 3,
            'window_days' => 14,
            'temporary_suppression_hours' => 168, // 7d
        ],
        'storm_detector' => [
            'enabled' => true,
            'rate_multiplier_threshold' => 3.0,
            'min_events_in_window' => 5,
            'known_good_hit_threshold' => 2, // >=2 recently-delivered users returning 5.1.1 triggers storm
            'window_minutes' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | ESP Webhook Ingest, Syntax Capabilities & Bidirectional Sync (R07, R22)
    |--------------------------------------------------------------------------
    */
    'esp' => [
        'driver' => env('EV_ESP_DRIVER', 'ses'), // ses|postmark|mailgun|sendgrid|resend|custom
        'webhook_secret' => env('EV_ESP_WEBHOOK_SECRET'),
        'webhook_allowed_ips' => array_filter(explode(',', (string) env('EV_ESP_ALLOWED_IPS', ''))),
        'webhook_max_skew_seconds' => 300,
        'bidirectional_suppression_sync' => env('EV_ESP_SUPPRESSION_SYNC', true),
        'syntax_capabilities' => [
            'allow_quoted_local_part' => env('EV_ESP_ALLOW_QUOTED_LOCAL', false),
            'allow_smtputf8' => env('EV_ESP_ALLOW_SMTPUTF8', true),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | DNS, Abuse Controls & OIDC Trust Table (R06, R08, R21)
    |--------------------------------------------------------------------------
    */
    'dns' => [
        'timeout_ms' => 1500,
        'authoritative_nxdomain_requery' => true,
        'nxdomain_cache_ttl_seconds' => 1200, // 20m short negative TTL
        'servfail_max_cache_seconds' => 60,
    ],

    'abuse' => [
        'max_signups_per_ip_per_minute' => 10,
        'max_probes_per_domain_per_hour' => 50,
        'uniform_unauthenticated_errors' => true,
    ],

    'oidc' => [
        'assertion_ttl_days' => 30,
        'providers' => [
            'google' => ['require_email_verified' => true, 'require_hd_for_workspace' => true],
            'microsoft_entra' => ['require_xms_edov' => true],
            'apple_private_relay' => [
                'registered_sending_domains' => array_filter(explode(',', (string) env('EV_APPLE_RELAY_DOMAINS', ''))),
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Stage 3 Isolated Probe Worker (Disabled by Default — Zero-SMTP Mode)
    |--------------------------------------------------------------------------
    */
    'probe' => [
        'driver' => env('EV_PROBE_DRIVER', 'null'), // null | http_worker
        'worker_url' => env('EV_PROBE_WORKER_URL'),
        'worker_token' => env('EV_PROBE_WORKER_TOKEN'),
        'queues' => [
            'signup' => env('EV_QUEUE_SIGNUP', 'ev-signup-priority'),
            'bulk' => env('EV_QUEUE_BULK', 'ev-bulk-low'),
        ],
        'enabled_providers' => array_filter(explode(',', (string) env('EV_PROBE_ENABLED_PROVIDERS', ''))),
        'breaker' => [
            'min_sample_size' => 30,
            'policy_reject_rate_threshold' => 0.05,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Calibration Holdout, Metrics & GDPR Retention (R03, R17, R24)
    |--------------------------------------------------------------------------
    */
    'calibration' => [
        'exploration_holdout_rate' => (float) env('EV_HOLDOUT_RATE', 0.02),
        'target_sample_size_per_segment' => 3000,
    ],

    'retention' => [
        'raw_evidence_days' => (int) env('EV_RETENTION_EVIDENCE_DAYS', 90),
        'assessments_days' => (int) env('EV_RETENTION_ASSESSMENTS_DAYS', 180),
        'aggregates_days' => (int) env('EV_RETENTION_AGGREGATES_DAYS', 730),
        'keep_suppression_tombstone_on_erasure' => env('EV_ERASURE_KEEP_TOMBSTONE', true),
    ],
];
```

---

## 5. Core Contracts & Relational Schema

### 5.1 Core PHP Contracts

- **`EmailVerifierInterface`**
  - `evaluateSync(string $email, WorkflowClass $workflow, ?string $accountId = null, int $emailVersion = 1): VerificationDecision`
  - `evaluateAsync(string $email, WorkflowClass $workflow, string $accountId, int $emailVersion): VerificationDecision`
  - `recordOidcAssertion(string $email, string $idp, array $claims): void`
  - `recordHumanConfirmation(string $email, string $accountId, array $requestTelemetry): void`
  - `requestUserOverride(string $email, string $accountId): void` (also triggers bidirectional ESP suppression removal)
- **`EspAdapterInterface`**
  - `verifyWebhookSignature(Request $request): bool`
  - `parseWebhookEvent(Request $request): NormalizedEspEvent` (preserves raw remote-MTA diagnostic string for the Reply Registry; tags ESP-side `dropped`/`suppressed` events so calibration excludes them)
  - `removeFromSuppressionList(string $email): bool`
- **`ProbeClientInterface`**
  - `probe(CanonicalEmail $email, ProviderProfile $profile, ?string $pinnedProbeIp = null): ProbeResult`
  - `probeCanary(string $canaryEmail, string $probeIp): ProbeResult`

### 5.2 Relational Database Tables

| Table | Purpose & Key Columns | Retention / GDPR |
|---|---|---|
| `ev_assessments` | Immutable audit log of every decision: `id`, `exact_key`, `normalized_key`, `domain`, `workflow`, `mode` (`shadow`/`enforce`), `existence_state`, `not_evaluated_reason`, `action`, `propensity`, `is_holdout`, `provider_family`, `registry_version`, `account_id`, `email_version`, `created_at`. | 180 days; hashes erased on DSAR. |
| `ev_evidence_records` | Individual observations: `assessment_id`, `exact_key`, `domain`, `stage`, `independence_group`, `evidence_class`, `polarity`, `raw_code`, `enhanced_status`, `probe_ip`, `is_voided`, `observed_at`, `expires_at`. | 90 days; hashes erased on DSAR. |
| `ev_mailbox_memory` | Current per-mailbox state keyed by `exact_key` (unique) + `normalized_key` + `domain`: `nonexistent_obs_count`, `first_nonexistent_at`, `last_nonexistent_at`, `last_delivered_at`, `human_confirmed_at`, `impaired_count`, `escalation_level`, `suppressed_until`, `re_opt_in_required`, `oidc_verified_until`. | Escalating TTL (3d–90d); DSAR erases or retains minimal legitimate-interest tombstone per config. |
| `ev_webhook_events` | Idempotency & DLQ log: unique `(esp_provider, esp_event_id)`, `event_timestamp`, `message_id`, `assessment_id`, `event_type`, `status` (`processed`/`ignored_out_of_order`/`dlq`), `raw_payload`. | 90 days. |
| `ev_domain_metrics` | Rolling hourly domain stats (zero PII): `domain`, `bucket_hour`, `sent_count`, `nonexistent_count`, `known_good_nonexistent_count`, `storm_active`, `catch_all_detected_until`. | 24 months (anonymous aggregates). |
| `ev_canary_runs` | Stage 3 positive-control log: `provider_family`, `probe_ip`, `canary_id`, `passed`, `raw_reply`, `checked_at`. | 90 days. |

---

## 6. Plug-and-Play Developer Integration Surface

### 6.1 Sync Signup Validation & Typo/Typosquat Prompt
```php
// In SignupRequest::rules()
'email' => ['required', 'string', new VerifiableEmail(WorkflowClass::ACCOUNT_SIGNUP)],
```
When the engine emits `CHALLENGE_TYPO` or `CHALLENGE_TYPOSQUAT`, users can confirm and override the advisory suggestion via `confirm_email_typo=1` (or a custom field name) without hard-blocking legitimate uncommon domains.

### 6.2 Workflow Tagging & Fail-Open Pre-Send Guard
Attach the PHP 8 attribute and `HasVerificationWorkflow` trait to any `Mailable` (defaults to `transactional_std` if omitted):
```php
#[VerificationWorkflow(WorkflowClass::CRITICAL_SECURITY)]
class PasswordResetMail extends Mailable
{
    use HasVerificationWorkflow;

    public function build(): self
    {
        return $this->attachVerificationWorkflowHeader()->view('emails.password-reset');
    }
}
```
The package registers `PreSendVerificationListener` on Laravel's `Illuminate\Mail\Events\MessageSending`:
1. Checks kill switches and workflow deadlines (`500 ms` for `CRITICAL_SECURITY`, `3 s` for `ACCOUNT_SIGNUP`, fail-open on timeout/exception).
2. Evaluates **all** recipients across `To`, `Cc`, and `Bcc`.
3. Injects `X-EV-Trace-Id: {assessment_id}` **only on single-recipient non-Bcc messages** (preventing `varchar(64)` overflows and Bcc leakage).
4. In `shadow` mode: logs what *would* have been suppressed and never blocks delivery.
5. In `enforce` mode: blocks only explicit suppression actions (`shouldBlockDelivery()`); dispatches `EmailVerificationActionRequired` for `CHALLENGE_*` and `DEFER_AND_NOTIFY_USER` without silently cancelling mail.

### 6.3 Pending Verification UX & Human-Only Confirmation
- **Pending Status & Email Edit (`GET /email-verifier/pending/{pendingToken}`, `PATCH /email-verifier/pending/{pendingToken}`):** Session- or user-bound opaque token endpoints (`PendingVerificationController::issuePendingToken()`) under `web` middleware allowing the pending screen to poll for async results (failing open after `pending_timeout_seconds`) and edit the email atomically (`incrementAccountEmailVersion()`).
- **Human-Only Confirmation (`GET /email-verifier/confirm/{token}` → `POST /email-verifier/confirm/{token}`):** `GET` renders a confirmation button and stores `rendered_at` **server-side** in Cache. `POST` validates CSRF, server-side minimum delay, and scanner UA rules before recording `HUMAN_OWNERSHIP_CONFIRMED`.

### 6.4 Artisan Operations & Phase 0 Baseline CLI
- `php artisan email-verifier:report-baseline` — Outputs the **Phase 0 Bounce-Cause Breakdown**, human-confirmed sample progress toward $n = 3{,}000$, and Stage 3 Go/No-Go readiness.
- `php artisan email-verifier:test-reply "550 5.4.1 Recipient address rejected: Access denied" --provider=microsoft_365` — Tests raw replies against `smtp-replies-v1.json` (`--provider` defaults to `any`).
- `php artisan email-verifier:canary-check` — Runs configured Stage 3 positive-control canaries, tripping breakers and rolling back voided mailbox suppressions on failure.
- `php artisan email-verifier:prune` & `php artisan email-verifier:erase user@example.com` — Scheduled GDPR retention cleanup and full DSAR erasure across memory, evidence, assessments, and webhook tables.

---

## 7. Implementation Roadmap (Starting With Phase 0)

| Milestone | Scope | Exit Gate |
|---|---|---|
| **v0.1 — Phase 0 (Zero-SMTP Shadow & Instrumentation)** | Package scaffold, publishable config, migrations, dual-key versioned hashing, `RFC ∩ ESP` syntax + UTS #46 + typo/typosquat lists, SSRF-safe DNS + authoritative `NXDOMAIN` re-query, Reply-Classification Registry (`v1`) + golden tests, signed idempotent ESP webhook ingest + DLQ, Human-Only POST/OTP confirm, `MessageSending` shadow listener, `report-baseline` CLI, and SMTP Behavior Simulator + 22-case CI test suite. | Collect empirical bounce-cause breakdown & confirm clean human labels + webhook integrity. Run formal **Stage 3 Go/No-Go** check. |
| **v0.2 — Phase 1 (Zero-SMTP Production Enforcement)** | Enable `EV_MODE=enforce` for deterministic Zero-SMTP gates, Domain Storm Detector, multi-observation suppression accumulation + escalating TTLs, fail-open `CriticalSecurity` lane, Pending-UX edit flow (`email_version`), OIDC per-IdP trust evaluator, and bidirectional ESP suppression sync. | Game-day drill passes for Redis outage, storm spike, and kill switches. |
| **v0.3 — Phase 2 (Optional Isolated Stage 3 Probe Worker)** | *Built only if v0.1 baseline proves significant residual mailbox-level `5.1.1` bounces.* Companion stateless Rust/Go worker behind `HttpWorkerProbeClient`, interleaved positive-control canaries + fault-window voiding, IPv4 probe identity & RBL breaker, separate signup/bulk queues. | Per-provider 14-day green canaries + shadow FDR upper 95% CI below target at planned sample size. |
| **v0.4 — Phase 3 (Hierarchical Calibration & Multi-Action Policy)** | IPW-weighted hierarchical calibration using exploration holdout + logged propensities, non-linear pool bounce-rate cost curve, optional governed Stage 4 vendor adapter. | Beats Phase 1 rules on held-out IPW Brier score within bounce budget. |
