# T-Horizons Laravel Email Verifier

**Package:** `t-horizons/laravel-email-verifier`  
**Compatibility:** Targets **Laravel 13 + PHP 8.3+**, with full backward compatibility for **PHP 8.0+** and **Laravel 9–13**.

A production-hardened, plug-and-play pre-send email existence verification and uncertainty-reduction package for Laravel. Designed around empirical deliverability realities to reduce nonexistent-mailbox hard bounces (`550 5.1.1`, `550 5.1.10`, `550 5.4.1`, Yahoo `554`) without silently locking out genuine users.

---

## Documentation

- [Literature Review](email-verification-literature-review.md)
- [Production-Hardened System Architecture (v2.0)](docs/email-existence-architecture.md)
- [Laravel Package Blueprint](docs/laravel-package-blueprint.md)

---

## Key Capabilities

- **Zero-SMTP Shadow Mode Out of the Box:** Ships safely in `EV_MODE=shadow` with `EV_PROBE_DRIVER=null`. Collects real bounce/delivery telemetry via signed Generic JSON Webhooks or RFC 3464 SMTP DSNs before blocking any sends.
- **Publishable Cost & Workflow Config (`config/email-verifier.php`):** Configure error costs (`c_fp`, `c_fn_base`, `c_challenge`), fail-open deadlines, kill switches, and mailer routing per workflow (`critical_security`, `account_signup`, `transactional_std`, `marketing_bulk`).
- **7 Explicit States:** Separates `UNCERTAIN` (checked, ambiguous), `NOT_EVALUATED` (timed out / breaker open / Zero-SMTP), `DELIVERABILITY_IMPAIRED` (`5.2.x`), and `UNDELIVERABLE_BY_SENDER` (ESP syntax / unregistered Apple Private Relay) from `CONFIRMED_NONEXISTENT`.
- **Anti-False-Rejection Safeguards:**
  - Multi-observation corroboration gate + escalating TTLs (`72h -> 14d -> 90d`)
  - Domain-level `5.1.1` storm detector
  - Versioned, contract-tested Reply-Classification Registry (`resources/registry/smtp-replies-v1.json`)
  - Fail-open `critical_security` lane (password resets / 2FA protected from probe-only suppression)
  - Positive-control canary service with fault-window negative voiding (for opt-in Stage 3 SMTP probing)
  - Human-only `GET -> POST` confirmation flow defeating security-scanner clicks (Safe Links, Proofpoint, Mimecast)
- **GDPR & Security Built In:** Versioned dual-key HMAC-SHA256 hashing (`exact_key` + `normalized_key`), post-resolution SSRF CIDR pinning, DSAR erasure & retention Artisan commands, and typosquat catch-all MX protection.

---

## Installation & Quick Start

```bash
composer require t-horizons/laravel-email-verifier
php artisan vendor:publish --tag=email-verifier-config
php artisan migrate
```

### 1. Configure `.env`

```dotenv
EV_MODE=shadow
EV_ESP_DRIVER=generic            # or 'smtp' for RFC 3464 DSN ingestion
EV_ESP_WEBHOOK_SECRET=whsec_your_secret
EV_PEPPER_V1=base64:your-secret-pepper
EV_SIGNUP_C_FP=25.00
EV_SIGNUP_C_FN=0.50
```

### 2. Sync Signup Validation Rule (`<= 150ms`)

```php
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Rules\VerifiableEmail;

$request->validate([
    'email' => ['required', 'string', new VerifiableEmail(WorkflowClass::ACCOUNT_SIGNUP)],
]);
```

### 3. Tag Critical Mailables

```php
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Concerns\HasVerificationWorkflow;
use THorizons\EmailVerifier\Data\WorkflowClass;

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

### 4. Inspect Phase 0 Baseline & Operate

```bash
php artisan email-verifier:report-baseline
php artisan email-verifier:test-reply "550 5.4.1 Recipient address rejected: Access denied" --provider=microsoft_365
php artisan email-verifier:prune
php artisan email-verifier:erase user@example.com
```

---

## Testing

```bash
# With Composer / PHPUnit installed:
vendor/bin/phpunit

# Standalone zero-dependency verification (runs all golden + 22 edge-case scenarios):
php tests/run_standalone.php
```
