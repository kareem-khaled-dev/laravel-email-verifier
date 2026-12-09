<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Rules;

use Closure;
use Illuminate\Contracts\Validation\ValidationRule;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\VerificationDecision;
use THorizons\EmailVerifier\Data\WorkflowClass;

/**
 * Plug-and-play Laravel sync validation rule (target <= 150ms).
 * Never runs slow Stage 3 SMTP probes inside an HTTP request.
 */
final class VerifiableEmail implements ValidationRule
{
    private ?VerificationDecision $lastDecision = null;

    public function __construct(
        private string $workflow = WorkflowClass::ACCOUNT_SIGNUP,
        private bool $allowTypoOverride = false,
        private ?EmailVerifierInterface $verifier = null,
        private string $overrideInputField = 'confirm_email_typo'
    ) {
    }

    public function validate(string $attribute, mixed $value, Closure $fail): void
    {
        if (!is_string($value) || trim($value) === '') {
            $fail('Please provide a valid email address.');
            return;
        }

        $verifier = $this->verifier ?? app(EmailVerifierInterface::class);
        $decision = $verifier->evaluateSync($value, $this->workflow);
        $this->lastDecision = $decision;

        if ($decision->isShadowMode()) {
            return;
        }

        $overrideGranted = $this->allowTypoOverride || $this->requestConfirmsTypo($value);

        if ($decision->action === PolicyAction::SUPPRESS_HARD) {
            $uniform = (bool) config('email-verifier.abuse.uniform_unauthenticated_errors', true);
            $fail($uniform
                ? 'This email address cannot receive mail. Please check it and try again.'
                : 'Email address rejected: ' . ($decision->subReason ?? 'invalid') . '.'
            );
            return;
        }

        if ($decision->action === PolicyAction::CHALLENGE_TYPOSQUAT && !$overrideGranted) {
            $suggestion = $decision->deliverabilitySignals['typo_suggestion'] ?? null;
            $msg = is_string($suggestion)
                ? "Did you mean {$suggestion}? Please confirm this domain before continuing."
                : 'Please double-check your email domain before continuing.';
            $fail($msg);
            return;
        }

        if ($decision->action === PolicyAction::CHALLENGE_TYPO && !$overrideGranted) {
            $suggestion = $decision->deliverabilitySignals['typo_suggestion'] ?? null;
            if (is_string($suggestion)) {
                $fail("Did you mean {$suggestion}? Confirm your email address to proceed.");
            }
        }
    }

    private function requestConfirmsTypo(string $email): bool
    {
        if (!function_exists('request') || !app()->bound('request')) {
            return false;
        }

        $val = request()->input($this->overrideInputField);
        return $val === true || $val === '1' || $val === 1 || $val === 'true' || (is_string($val) && strcasecmp(trim($val), trim($email)) === 0);
    }

    public function lastDecision(): ?VerificationDecision
    {
        return $this->lastDecision;
    }
}
