# T-Horizons Laravel Email Verifier

**Package:** `t-horizons/laravel-email-verifier`  
**Namespace:** `THorizons\EmailVerifier`  
**Compatibility:** Targets **Laravel 13 + PHP 8.3+**, with full backward compatibility for **PHP 8.0+** and **Laravel 9–13**.

A production-hardened, plug-and-play pre-send email existence verification and uncertainty-reduction package for Laravel. Built around empirical deliverability constraints to cut nonexistent-mailbox hard bounces (`550 5.1.1`, `550 5.1.10`, `550 5.4.1`, Yahoo `554`) without silently locking out genuine users.

---

## Documentation

- [Literature Review](email-verification-literature-review.md)
- [Production-Hardened System Architecture (v2.0)](docs/email-existence-architecture.md)
- [Laravel Package Blueprint](docs/laravel-package-blueprint.md)

---

## Key Capabilities

- **Zero-SMTP Shadow Mode by Default:** Ships safely with `EV_MODE=shadow` and `EV_PROBE_DRIVER=null`. Collects real bounce/delivery telemetry via signed Generic JSON Webhooks or RFC 3464 SMTP DSNs before blocking any sends.
- **Publishable Cost & Workflow Config (`config/email-verifier.php`):** Tune error costs (`c_fp`, `c_fn_base`, `c_challenge`), fail-open deadlines, kill switches, and mailer routing per workflow (`critical_security`, `account_signup`, `transactional_std`, `marketing_bulk`).
- **7 Explicit States:** Separates `UNCERTAIN` (checked, ambiguous), `NOT_EVALUATED` (timed out / breaker open / Zero-SMTP), `DELIVERABILITY_IMPAIRED` (`5.2.x`), and `UNDELIVERABLE_BY_SENDER` (ESP syntax / unregistered Apple Private Relay) from `CONFIRMED_NONEXISTENT`.
- **Anti-False-Rejection Safeguards:**
  - Multi-observation corroboration gate + non-burst escalating TTLs (`72h -> 14d -> 90d`)
  - Separate `impaired_suppressed_until` tracking so `5.2.x` mailbox-full/disabled states never escalate into `CONFIRMED_NONEXISTENT`
  - Domain-level `5.1.1` storm detector (freezes *new* storm-window suppressions without lifting pre-existing confirmed dead mailboxes)
  - Versioned, contract-tested Reply-Classification Registry (`resources/registry/smtp-replies-v1.json`)
  - Fail-open `critical_security` lane (password resets / 2FA protected from probe-only suppression)
  - Pre-RCPT SMTP failure isolation (`BANNER`, `EHLO`, `MAIL_FROM` rejections logged as `PROBE_HEALTH`, never blamed on recipients)
  - Positive-control canary health service (`email-verifier:canary-check`) with fault-window evidence voiding and automatic suppression rollback
  - Human-only `GET -> POST` confirmation with server-side `rendered_at` timing and scanner UA filtering (Safe Links, Proofpoint, Mimecast)
- **GDPR & Security Built In:** Versioned dual-key HMAC-SHA256 hashing (`exact_key` + `normalized_key`), recursive Unicode/slash payload redaction (`PayloadRedactor`), session-/user-bound opaque pending tokens, post-resolution SSRF CIDR pinning, DSAR erasure & retention Artisan commands, and typosquat catch-all MX protection.

---

## Installation (Direct from GitHub via Composer)

Register the GitHub repository in your Laravel project's `composer.json` and install the tagged release directly from GitHub (bypassing default Packagist):

```bash
composer config repositories.t-horizons-laravel-email-verifier vcs https://github.com/kareem-khaled-dev/laravel-email-verifier
composer require t-horizons/laravel-email-verifier:^0.1
```

Then publish the configuration and run the migrations:

```bash
php artisan vendor:publish --tag=email-verifier-config
php artisan migrate
```

Optional publish tags:

```bash
php artisan vendor:publish --tag=email-verifier-views
php artisan vendor:publish --tag=email-verifier-migrations
```

---

## Configuration (`.env` & `config/email-verifier.php`)

### Core `.env` Variables

```dotenv
# Operating mode: 'shadow' (log-only Phase 0 baseline) or 'enforce'
EV_MODE=shadow

# Kill switches (instant emergency bypass)
EV_GLOBAL_BYPASS=false
EV_DISABLED_STAGES=stage3_probe,stage4_enrichment
EV_DISABLED_PROVIDERS=
EV_DISABLED_WORKFLOWS=

# Versioned HMAC hashing pepper (keep previous versions in config during rotation)
EV_PEPPER_VERSION=v1
EV_PEPPER_V1=base64:replace-with-random-secret

# Webhook / DSN ingest driver: 'generic' (signed JSON) or 'smtp' (RFC 3464 DSN)
EV_ESP_DRIVER=generic
EV_ESP_WEBHOOK_SECRET=whsec_replace_with_shared_secret
EV_ESP_ALLOWED_IPS=

# Developer-configurable error costs per workflow (relative units or currency)
EV_SIGNUP_C_FP=25.00
EV_SIGNUP_C_FN=0.50
EV_SIGNUP_C_CHALLENGE=2.00
EV_SIGNUP_MAX_BOUNCE_RATE=0.02

EV_BULK_C_FP=1.00
EV_BULK_C_FN=5.00
EV_BULK_MAX_BOUNCE_RATE=0.01
```

### Opt-In Stage 3 Direct SMTP Probing (Phase 2 Only)

Stage 3 is disabled by default (`EV_PROBE_DRIVER=null`). Enable it only after Phase 0 baseline telemetry justifies it, on a dedicated port-25 host with valid FCrDNS, SPF, and a resolvable `MAIL FROM` domain:

```dotenv
EV_DISABLED_STAGES=stage4_enrichment
EV_PROBE_DRIVER=smtp_direct
EV_PROBE_EGRESS_IP=203.0.113.10
EV_PROBE_HELO_DOMAIN=probe.yourdomain.com
EV_PROBE_MAIL_FROM=verify-probe@probe.yourdomain.com
EV_PROBE_IPV4_ONLY=true
```

---

## Usage Guide

### 1. Sync Signup Validation Rule (`<= 150ms`)

`VerifiableEmail` runs Stage 0 memory, Stage 1 `RFC ∩ ESP` syntax/typo/typosquat checks, and deadline-bounded Stage 2 DNS without ever running slow SMTP probes during HTTP signup:

```php
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Rules\VerifiableEmail;

$request->validate([
    'email' => ['required', 'string', new VerifiableEmail(WorkflowClass::ACCOUNT_SIGNUP)],
]);
```

Users can confirm and override an advisory typo suggestion by passing `confirm_email_typo=1` (or the confirmed email string) in the follow-up request. You can customize the input field name via `new VerifiableEmail(WorkflowClass::ACCOUNT_SIGNUP, overrideInputField: 'confirm_typo')`.

### 2. Tagging Mailables & Listening for Non-Blocking Actions

Attach `#[VerificationWorkflow]` and the `HasVerificationWorkflow` trait to your `Mailable` classes so `PreSendVerificationListener` applies the exact workflow policy on Laravel's `MessageSending` event:

```php
use Illuminate\Mail\Mailable;
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Concerns\HasVerificationWorkflow;
use THorizons\EmailVerifier\Data\WorkflowClass;

#[VerificationWorkflow(WorkflowClass::CRITICAL_SECURITY)]
class PasswordResetMail extends Mailable
{
    use HasVerificationWorkflow;

    public function build(): self
    {
        return $this->attachVerificationWorkflowHeader()
            ->view('emails.password-reset');
    }
}
```

How `PreSendVerificationListener` behaves:
- Evaluates **all** recipients across `To`, `Cc`, and `Bcc`.
- Cancels or removes recipients **only** for explicit suppression actions (`SUPPRESS_HARD`, `SUPPRESS_TEMPORARY`, `REQUIRE_RE_OPT_IN`, `REQUIRE_2FA_FOR_RECOVERY`) in `enforce` mode.
- Never silently drops `CHALLENGE_*` or `DEFER_AND_NOTIFY_USER` messages; instead it dispatches `THorizons\EmailVerifier\Events\EmailVerificationActionRequired` so your app can surface in-app notices or trigger custom retry handling.
- Injects `X-EV-Trace-Id` only on single-recipient non-`Bcc` messages (keeping values within `varchar(64)` and preventing `Bcc` leakage).

### 3. Session-Bound Pending Verification UX (Async Signup Flow)

After signup, issue an opaque session- or user-bound pending token and dispatch `VerifyEmailPreSendJob`:

```php
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Http\Controllers\PendingVerificationController;
use THorizons\EmailVerifier\Jobs\VerifyEmailPreSendJob;

$pendingToken = PendingVerificationController::issuePendingToken(
    accountId: (string) $user->id,
    sessionId: $request->session()->getId(),
    authUserId: (string) $user->id,
);

VerifyEmailPreSendJob::dispatch(
    email: $user->email,
    workflow: WorkflowClass::ACCOUNT_SIGNUP,
    accountId: (string) $user->id,
    emailVersion: 1,
);
```

Built-in session-protected endpoints (under `web` middleware):
- `GET /email-verifier/pending/{pendingToken}` — Poll verification status (fails open automatically after `pending_timeout_seconds`).
- `PATCH /email-verifier/pending/{pendingToken}` with `{"email": "fixed@example.com"}` — Atomically increments `email_version` and queues re-verification while discarding stale in-flight jobs.

### 4. Human-Only Email Confirmation (Anti-Scanner Ground Truth)

Store a short-lived confirmation token and link users to `route('email-verifier.confirm.show', ['token' => $token])`:

```php
use Illuminate\Support\Facades\Cache;

$token = bin2hex(random_bytes(24));
Cache::put('ev:confirm_token:' . $token, [
    'email' => $user->email,
    'account_id' => (string) $user->id,
], 3600);
```

- `GET /email-verifier/confirm/{token}` renders the confirmation page and records `rendered_at` **server-side** in Cache (never confirms on `GET`).
- `POST /email-verifier/confirm/{token}` verifies CSRF, enforces the minimum human delay using the server-side timestamp, filters automated scanner user-agents, and records a clean `HUMAN_OWNERSHIP_CONFIRMED` label.

### 5. Signed Webhook & SMTP DSN Ingestion

Point your ESP or MTA bounce relay to `POST /email-verifier/webhooks`:

- **Signature headers required:**
  - `X-EV-Timestamp`: Unix timestamp (rejected outside `webhook_max_skew_seconds`, default 300 s)
  - `X-EV-Signature`: `sha256=` + `hash_hmac('sha256', $timestamp . '.' . $rawBody, $webhookSecret)`
- **Generic JSON payload (`EV_ESP_DRIVER=generic`):**
  ```json
  {
    "event_id": "evt_01J...",
    "event_type": "bounce",
    "recipient": "user@example.com",
    "timestamp": 1796780000,
    "message_id": "<msg-1@app.example>",
    "smtp_code": 550,
    "enhanced_status": "5.1.1",
    "diagnostic_code": "550 5.1.1 The email account does not exist",
    "metadata": { "assessment_id": "ev_..." }
  }
  ```
- **SMTP RFC 3464 DSN (`EV_ESP_DRIVER=smtp`):** POST either the raw RFC 3464 DSN text or `{"raw_dsn": "..."}`. Failed (`dlq`) events remain retryable by the provider, and recipient PII is recursively redacted before storage.

### 6. Programmatic Facade (`EmailVerifier`)

```php
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Facades\EmailVerifier;

// Direct sync or async evaluation
$decision = EmailVerifier::evaluateSync('alice@example.com', WorkflowClass::ACCOUNT_SIGNUP);
$async    = EmailVerifier::evaluateAsync('alice@example.com', WorkflowClass::TRANSACTIONAL_STD);

// Record OIDC assertion (evaluated against per-IdP trust rules, e.g. Google hd / Entra xms_edov)
EmailVerifier::recordOidcAssertion($user->email, 'microsoft_entra', $idTokenClaims);

// Clear local suppression (and remove from ESP suppression list when bidirectional sync is enabled)
EmailVerifier::requestUserOverride($user->email, (string) $user->id);
```

---

## Artisan Commands & Scheduling

```bash
# Phase 0 bounce-cause breakdown & Stage 3 Go/No-Go readiness
php artisan email-verifier:report-baseline

# Test how any raw SMTP/DSN reply is classified (--provider defaults to 'any')
php artisan email-verifier:test-reply "550 5.4.1 Recipient address rejected: Access denied" --provider=microsoft_365

# Run positive-control canaries (trips breaker & rolls back voided suppressions on failure)
php artisan email-verifier:canary-check

# GDPR retention cleanup (prunes expired evidence, assessments, and webhook records)
php artisan email-verifier:prune

# GDPR DSAR erasure for a specific email address across all tables
php artisan email-verifier:erase user@example.com
```

Recommended schedule (`routes/console.php` in Laravel 11–13):

```php
use Illuminate\Support\Facades\Schedule;

Schedule::command('email-verifier:prune')->daily();
Schedule::command('email-verifier:canary-check')->everyFifteenMinutes(); // when Stage 3 is enabled
```

---

## Testing

```bash
# With Composer / PHPUnit installed:
vendor/bin/phpunit

# Standalone zero-dependency runner (48 tests, 175 assertions):
php tests/run_standalone.php
```
