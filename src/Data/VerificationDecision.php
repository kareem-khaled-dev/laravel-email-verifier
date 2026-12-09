<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class VerificationDecision
{
    /**
     * @param array<string, bool|string|null> $deliverabilitySignals
     * @param EvidenceRecordData[] $evidence
     * @param string[] $riskTags
     */
    public function __construct(
        public string $assessmentId,
        public string $workflow,
        public string $mode,
        public string $existenceState,
        public string $action,
        public ?string $notEvaluatedReason = null,
        public ?string $subReason = null,
        public ?string $providerFamily = null,
        public ?string $mailer = null,
        public float $propensity = 1.0,
        public bool $isHoldout = false,
        public ?string $accountId = null,
        public int $emailVersion = 1,
        public array $deliverabilitySignals = [],
        public array $riskTags = [],
        public array $evidence = [],
        public ?int $expiresAtTimestamp = null,
        public ?string $rationale = null
    ) {
    }

    public function shouldAllowSend(): bool
    {
        if ($this->mode === 'shadow') {
            return true;
        }

        return in_array($this->action, [
            PolicyAction::ALLOW_SEND,
            PolicyAction::PROCEED_TO_ASYNC,
        ], true);
    }

    /**
     * Returns true ONLY for explicit suppression/block actions in enforce mode (Bug #2).
     * Advisory challenges and defers are NOT silent delivery cancellations inside MessageSending.
     */
    public function shouldBlockDelivery(): bool
    {
        if ($this->mode === 'shadow') {
            return false;
        }

        return in_array($this->action, [
            PolicyAction::SUPPRESS_HARD,
            PolicyAction::SUPPRESS_TEMPORARY,
            PolicyAction::REQUIRE_RE_OPT_IN,
            PolicyAction::REQUIRE_2FA_FOR_RECOVERY,
        ], true);
    }

    public function isShadowMode(): bool
    {
        return $this->mode === 'shadow';
    }

    /**
     * @return array<string, mixed>
     */
    public function toArray(): array
    {
        return [
            'assessment_id' => $this->assessmentId,
            'workflow' => $this->workflow,
            'mode' => $this->mode,
            'existence_state' => $this->existenceState,
            'not_evaluated_reason' => $this->notEvaluatedReason,
            'sub_reason' => $this->subReason,
            'action' => $this->action,
            'provider_family' => $this->providerFamily,
            'mailer' => $this->mailer,
            'propensity' => $this->propensity,
            'is_holdout' => $this->isHoldout,
            'account_id' => $this->accountId,
            'email_version' => $this->emailVersion,
            'deliverability_signals' => $this->deliverabilitySignals,
            'risk_tags' => $this->riskTags,
            'evidence' => array_map(
                static fn (EvidenceRecordData $e): array => $e->toArray(),
                $this->evidence
            ),
            'expires_at' => $this->expiresAtTimestamp,
            'rationale' => $this->rationale,
        ];
    }
}
