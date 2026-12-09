<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier;

use Throwable;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\OidcTrustEvaluator;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Contracts\DnsResolverInterface;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;
use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\DnsLookupResult;
use THorizons\EmailVerifier\Data\EvidenceRecordData;
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NotEvaluatedReason;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\VerificationDecision;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\Pipeline\Stage1SyntaxAndTypo;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Policy\WorkflowPolicyEngine;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;

/**
 * Central Verification Engine coordinating Stages 0-3, kill switches,
 * fail-open deadlines, versioned account edits, OIDC trust, human-only
 * confirmations, and user overrides.
 */
final class EmailVerifierManager implements EmailVerifierInterface
{
    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private array $config,
        private VerificationStoreInterface $store,
        private EmailCanonicalizer $canonicalizer,
        private Stage1SyntaxAndTypo $stage1,
        private DnsResolverInterface $dnsResolver,
        private ProviderFingerprinter $fingerprinter,
        private ProbeClientInterface $probeClient,
        private ReplyClassifierInterface $replyClassifier,
        private DomainStormDetector $stormDetector,
        private SuppressionManager $suppressionManager,
        private WorkflowPolicyEngine $policyEngine,
        private OidcTrustEvaluator $oidcEvaluator,
        private ?EspAdapterInterface $espAdapter = null
    ) {
    }

    public function evaluateSync(
        string $email,
        string $workflow,
        ?string $accountId = null,
        int $emailVersion = 1,
        ?int $nowTimestamp = null
    ): VerificationDecision {
        return $this->evaluate($email, $workflow, true, $accountId, $emailVersion, $nowTimestamp);
    }

    public function evaluateAsync(
        string $email,
        string $workflow,
        ?string $accountId = null,
        int $emailVersion = 1,
        ?int $nowTimestamp = null,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): VerificationDecision {
        return $this->evaluate($email, $workflow, false, $accountId, $emailVersion, $nowTimestamp, $pinnedProbeIp, $pinnedMailFrom);
    }

    public function recordOidcAssertion(string $email, string $idp, array $claims, ?int $nowTimestamp = null): bool
    {
        $now = $nowTimestamp ?? time();
        $canonical = $this->canonicalizer->canonicalize($email);
        if ($canonical === null) {
            return false;
        }

        $outcome = $this->oidcEvaluator->evaluate($canonical, $idp, $claims);
        if ($outcome === OidcTrustEvaluator::OUTCOME_UNTRUSTED) {
            return false;
        }

        if ($outcome === OidcTrustEvaluator::OUTCOME_UNDELIVERABLE_RELAY) {
            $this->store->recordEvidence(
                null,
                $canonical->exactKey,
                $canonical->normalizedKey,
                $canonical->domainAscii,
                new EvidenceRecordData(
                    stage: 'STAGE_0_OIDC',
                    independenceGroup: 'IDENTITY_ASSERTION',
                    evidenceClass: 'APPLE_RELAY_UNREGISTERED_SENDER',
                    polarity: 'SENDER_INCOMPATIBLE',
                    confidence: 'HIGH',
                    providerFamily: 'apple_private_relay',
                    observedAtTimestamp: $now
                )
            );
            return false;
        }

        if ($outcome === OidcTrustEvaluator::OUTCOME_TRUSTED_CONFIRMED) {
            $memory = $this->store->findMemoryByExactKeys($canonical->exactLookupKeys)
                ?? new MailboxMemoryState($canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii);
            $memory->oidcVerifiedUntil = $now + $this->oidcEvaluator->assertionTtlSeconds();
            $this->store->saveMemory($memory);

            $this->store->recordEvidence(
                null,
                $canonical->exactKey,
                $canonical->normalizedKey,
                $canonical->domainAscii,
                new EvidenceRecordData(
                    stage: 'STAGE_0_OIDC',
                    independenceGroup: 'IDENTITY_ASSERTION',
                    evidenceClass: 'OIDC_TRUSTED_CONFIRMED',
                    polarity: 'POSITIVE',
                    confidence: 'HIGH',
                    observedAtTimestamp: $now,
                    ttlSeconds: $this->oidcEvaluator->assertionTtlSeconds()
                )
            );
            return true;
        }

        return false;
    }

    public function recordHumanConfirmation(string $email, ?string $accountId = null, array $telemetry = [], ?int $nowTimestamp = null): bool
    {
        $now = $nowTimestamp ?? time();
        $method = strtoupper((string) ($telemetry['method'] ?? 'POST'));
        if ($method !== 'POST') {
            return false; // R10: Never confirm on bare GET (security scanner protection)
        }

        $ua = trim((string) ($telemetry['user_agent'] ?? ''));
        if ($ua === '') {
            return false; // Bug #9: Reject empty user-agent automated requests
        }
        $uaLower = strtolower($ua);
        $scannerPatterns = (array) ($this->config['human_confirm']['scanner_user_agents'] ?? []);
        foreach ($scannerPatterns as $needle) {
            if ($needle !== '' && str_contains($uaLower, strtolower((string) $needle))) {
                return false;
            }
        }

        // Bug #9: Require server-issued rendered_at timestamp (never skip delay check if omitted)
        $renderedAt = isset($telemetry['rendered_at']) && is_numeric($telemetry['rendered_at'])
            ? (int) $telemetry['rendered_at']
            : null;
        $minDelay = (int) ($this->config['human_confirm']['min_human_delay_seconds'] ?? 2);
        if ($renderedAt === null || ($now - $renderedAt) < $minDelay) {
            return false;
        }

        $canonical = $this->canonicalizer->canonicalize($email);
        if ($canonical === null) {
            return false;
        }

        $memory = $this->store->findMemoryByExactKeys($canonical->exactLookupKeys)
            ?? new MailboxMemoryState($canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii);

        $memory->humanConfirmedAt = $now;
        $memory->suppressedUntil = null;
        $memory->impairedSuppressedUntil = null;
        $memory->reOptInRequired = false;
        $memory->nonexistentObsCount = 0;
        $memory->nonexistentPaths = [];
        $memory->firstNonexistentAt = null;
        $memory->lastNonexistentAt = null;
        $memory->escalationLevel = 0;
        $memory->impairedCount = 0;
        $memory->firstImpairedAt = null;
        $memory->lastImpairedAt = null;
        $this->store->saveMemory($memory);

        $this->store->recordEvidence(
            null,
            $canonical->exactKey,
            $canonical->normalizedKey,
            $canonical->domainAscii,
            new EvidenceRecordData(
                stage: 'HUMAN_CONFIRMATION',
                independenceGroup: 'IDENTITY_ASSERTION',
                evidenceClass: 'HUMAN_OWNERSHIP_CONFIRMED',
                polarity: 'POSITIVE',
                confidence: 'HIGH',
                observedAtTimestamp: $now,
                ttlSeconds: 365 * 86400
            )
        );

        return true;
    }

    public function requestUserOverride(string $email, ?string $accountId = null): void
    {
        $canonical = $this->canonicalizer->canonicalize($email);
        if ($canonical === null) {
            return;
        }

        $memory = $this->store->findMemoryByExactKeys($canonical->exactLookupKeys);
        if ($memory !== null) {
            $memory->suppressedUntil = null;
            $memory->nonexistentObsCount = 0;
            $memory->nonexistentPaths = [];
            $this->store->saveMemory($memory);
        }

        if (
            $this->espAdapter !== null
            && (bool) ($this->config['esp']['bidirectional_suppression_sync'] ?? false)
        ) {
            $this->espAdapter->removeFromSuppressionList($email);
        }
    }

    private function evaluate(
        string $email,
        string $workflow,
        bool $isSync,
        ?string $accountId,
        int $emailVersion,
        ?int $nowTimestamp,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): VerificationDecision {
        $now = $nowTimestamp ?? time();
        $mode = (string) ($this->config['mode'] ?? 'shadow');
        $assessmentId = 'ev_' . bin2hex(random_bytes(12));
        $wfConfig = (array) ($this->config['workflows'][$workflow] ?? $this->config['workflows'][WorkflowClass::TRANSACTIONAL_STD] ?? []);
        $deadlineMs = $isSync
            ? (int) ($wfConfig['sync_deadline_ms'] ?? 150)
            : (int) ($wfConfig['async_deadline_ms'] ?? 3000);
        $decisionTtl = (int) ($wfConfig['decision_ttl_seconds'] ?? 300);

        // Multi-level kill switches (R05, R26)
        $ks = (array) ($this->config['kill_switches'] ?? []);
        if (
            (bool) ($ks['global_bypass'] ?? false)
            || in_array($workflow, (array) ($ks['disabled_workflows'] ?? []), true)
        ) {
            return new VerificationDecision(
                assessmentId: $assessmentId,
                workflow: $workflow,
                mode: $mode,
                existenceState: ExistenceState::NOT_EVALUATED,
                action: PolicyAction::ALLOW_SEND,
                notEvaluatedReason: NotEvaluatedReason::KILL_SWITCH_ACTIVE,
                accountId: $accountId,
                emailVersion: $emailVersion,
                expiresAtTimestamp: $now + $decisionTtl,
                rationale: 'Kill switch active; failing open.'
            );
        }

        // Optimistic concurrency guard for async jobs (R14)
        if (!$isSync && $accountId !== null) {
            $currentVersion = $this->store->getAccountEmailVersion($accountId);
            if ($emailVersion < $currentVersion) {
                return new VerificationDecision(
                    assessmentId: $assessmentId,
                    workflow: $workflow,
                    mode: $mode,
                    existenceState: ExistenceState::NOT_EVALUATED,
                    action: PolicyAction::SUPPRESS_TEMPORARY,
                    notEvaluatedReason: 'STALE_EMAIL_VERSION',
                    accountId: $accountId,
                    emailVersion: $emailVersion,
                    rationale: 'Discarded stale async verification job for superseded email_version.'
                );
            }
        }

        try {
            $canonical = $this->canonicalizer->canonicalize($email);
            if ($canonical === null) {
                return $this->finalizeDecision(
                    assessmentId: $assessmentId,
                    workflow: $workflow,
                    mode: $mode,
                    existenceState: ExistenceState::CONFIRMED_NONEXISTENT,
                    subReason: 'INVALID_RFC_SYNTAX',
                    notEvaluatedReason: null,
                    providerFamily: null,
                    riskTags: [],
                    signals: [],
                    evidence: [
                        new EvidenceRecordData('STAGE_1_SYNTAX', 'LOCAL_SYNTAX_POLICY', 'INVALID_RFC_SYNTAX', 'NEGATIVE', 'HIGH', null, null, null, null, null, false, false, $now),
                    ],
                    exactKey: 'invalid:' . hash('sha256', $email),
                    normalizedKey: 'invalid:' . hash('sha256', strtolower($email)),
                    domain: '',
                    accountId: $accountId,
                    emailVersion: $emailVersion,
                    now: $now,
                    decisionTtl: $decisionTtl,
                    isSync: $isSync
                );
            }

            $evidence = [];
            $riskTags = [];
            $signals = [
                'mailbox_full' => false,
                'mailbox_disabled' => false,
                'disposable_domain' => false,
                'role_address' => false,
                'typosquat_domain' => false,
                'typo_suggestion' => null,
                'mixed_script_confusable' => $canonical->hasMixedScriptConfusable,
            ];

            // Apple Private Relay sender-domain registration check (R08, R27)
            if ($canonical->domainAscii === 'privaterelay.appleid.com') {
                $registered = (array) ($this->config['oidc']['providers']['apple_private_relay']['registered_sending_domains'] ?? []);
                if (count($registered) === 0) {
                    $evidence[] = new EvidenceRecordData(
                        'STAGE_0_CONFIG',
                        'LOCAL_SYNTAX_POLICY',
                        'APPLE_RELAY_UNREGISTERED_SENDER',
                        'SENDER_INCOMPATIBLE',
                        'HIGH',
                        null,
                        null,
                        null,
                        null,
                        'apple_private_relay',
                        false,
                        false,
                        $now
                    );
                    return $this->finalizeDecision(
                        $assessmentId,
                        $workflow,
                        $mode,
                        ExistenceState::UNDELIVERABLE_BY_SENDER,
                        'APPLE_RELAY_UNREGISTERED_SENDER',
                        null,
                        'apple_private_relay',
                        $riskTags,
                        $signals,
                        $evidence,
                        $canonical->exactKey,
                        $canonical->normalizedKey,
                        $canonical->domainAscii,
                        $accountId,
                        $emailVersion,
                        $now,
                        $decisionTtl,
                        $isSync
                    );
                }
            }

            // STAGE 1: RFC ∩ ESP Syntax, Typo & Risk Tags (R19, R22)
            $s1 = $this->stage1->inspect($canonical);
            $signals['disposable_domain'] = $s1['is_disposable'];
            $signals['role_address'] = $s1['is_role'];
            $signals['typosquat_domain'] = $s1['is_typosquat'];
            $signals['typo_suggestion'] = $s1['typo_suggestion'];

            if ($s1['is_disposable']) {
                $riskTags[] = 'disposable';
            }
            if ($s1['is_role']) {
                $riskTags[] = 'role';
            }
            if ($s1['is_typosquat']) {
                $riskTags[] = 'typosquat';
            }

            if (!$s1['valid_rfc']) {
                $evidence[] = new EvidenceRecordData('STAGE_1_SYNTAX', 'LOCAL_SYNTAX_POLICY', 'INVALID_RFC_SYNTAX', 'NEGATIVE', 'HIGH', null, null, null, null, null, false, false, $now);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, 'INVALID_RFC_SYNTAX', null, null,
                    $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if (!$s1['sendable_by_esp']) {
                $reason = $s1['esp_rejection_reason'] ?? 'ESP_SYNTAX_UNSUPPORTED';
                $evidence[] = new EvidenceRecordData('STAGE_1_SYNTAX', 'LOCAL_SYNTAX_POLICY', $reason, 'SENDER_INCOMPATIBLE', 'HIGH', null, null, null, null, null, false, false, $now);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNDELIVERABLE_BY_SENDER, $reason, null, null,
                    $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            // STAGE 0: Local Memory, Storm Check, Trap Risk & OIDC Zero-Probe Bypass (R01, R08, R15)
            $memory = $this->store->findMemoryByExactKeys($canonical->exactLookupKeys);
            $stormActive = $this->stormDetector->isStormActive($canonical->domainAscii, $now);

            if ($memory !== null) {
                // Spam-trap / recycled mailbox guard for bulk/re-engagement (R15)
                if ($workflow === WorkflowClass::MARKETING_BULK) {
                    $engagementDays = (int) ($wfConfig['require_recent_engagement_days'] ?? 365);
                    $staleThreshold = $now - ($engagementDays * 86400);
                    $lastPositive = max((int) ($memory->lastDeliveredAt ?? 0), (int) ($memory->humanConfirmedAt ?? 0));
                    $bouncedPreviously = $memory->reOptInRequired || $memory->lastNonexistentAt !== null;

                    if ($bouncedPreviously || ($lastPositive > 0 && $lastPositive < $staleThreshold)) {
                        $riskTags[] = 'trap_risk';
                    }
                }

                // Bug #5 & #6: Evaluate active suppressions BEFORE human/OIDC positive bypasses,
                // and NEVER lift pre-existing corroborated suppressions just because a domain storm is active.
                if ($memory->suppressedUntil !== null && $memory->suppressedUntil > $now) {
                    $subReason = 'CORROBORATED_SUPPRESSION_MEMORY';
                    if ($workflow === WorkflowClass::CRITICAL_SECURITY) {
                        $minCrit = (int) ($wfConfig['min_independent_bounces_to_suppress'] ?? 3);
                        $minSpanSec = ((int) ($wfConfig['min_bounce_span_hours'] ?? 24)) * 3600;
                        $span = ($memory->lastNonexistentAt ?? 0) - ($memory->firstNonexistentAt ?? 0);
                        if ($memory->nonexistentObsCount >= $minCrit && $span >= $minSpanSec) {
                            $subReason = 'CRITICAL_MULTI_BOUNCE_CONFIRMED';
                        } else {
                            $subReason = 'INSUFFICIENT_FOR_CRITICAL_SECURITY';
                        }
                    }

                    $evidence[] = new EvidenceRecordData('STAGE_0_MEMORY', 'EMPIRICAL_DELIVERY_HISTORY', 'SUPPRESSION_MEMORY_HIT', 'NEGATIVE', 'HIGH', null, null, null, null, null, false, false, $now);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, $subReason, null,
                        $this->fingerprinter->fingerprint($canonical->domainAscii),
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }

                // Bug #7: Active 5.2.x impairment suppression is strictly separate from nonexistence suppression
                if ($memory->impairedSuppressedUntil !== null && $memory->impairedSuppressedUntil > $now) {
                    $signals['mailbox_disabled'] = true;
                    $evidence[] = new EvidenceRecordData('STAGE_0_MEMORY', 'EMPIRICAL_DELIVERY_HISTORY', 'REPEATED_52X_IMPAIRED', 'IMPAIRED', 'HIGH', null, null, null, null, null, false, false, $now);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::DELIVERABILITY_IMPAIRED, 'REPEATED_52X_IMPAIRED', null,
                        $this->fingerprinter->fingerprint($canonical->domainAscii),
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }

                // Bug #6: Human/OIDC positive bypass applies ONLY if no newer nonexistence bounce occurred after confirmation
                $hasLaterNonexistence = $memory->lastNonexistentAt !== null
                    && ($memory->humanConfirmedAt === null || $memory->lastNonexistentAt > $memory->humanConfirmedAt);

                if (
                    $memory->humanConfirmedAt !== null
                    && ($now - $memory->humanConfirmedAt) <= (30 * 86400)
                    && !$hasLaterNonexistence
                    && !in_array('trap_risk', $riskTags, true)
                ) {
                    $evidence[] = new EvidenceRecordData('STAGE_0_MEMORY', 'IDENTITY_ASSERTION', 'HUMAN_OWNERSHIP_CONFIRMED', 'POSITIVE', 'HIGH', null, null, null, null, null, false, false, $memory->humanConfirmedAt);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_EXISTENT, 'HUMAN_CONFIRMED_MEMORY', null,
                        $this->fingerprinter->fingerprint($canonical->domainAscii),
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }

                if (
                    $memory->oidcVerifiedUntil !== null
                    && $memory->oidcVerifiedUntil > $now
                    && $memory->nonexistentObsCount === 0
                    && !in_array('trap_risk', $riskTags, true)
                ) {
                    $evidence[] = new EvidenceRecordData('STAGE_0_MEMORY', 'IDENTITY_ASSERTION', 'OIDC_TRUSTED_CONFIRMED', 'POSITIVE', 'HIGH', null, null, null, null, null, false, false, $now);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_EXISTENT, 'OIDC_MEMORY_BYPASS', null,
                        $this->fingerprinter->fingerprint($canonical->domainAscii),
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }
            }

            // If a known typosquat or likely typo is present in SYNC signup, surface challenge immediately
            if ($isSync && $workflow === WorkflowClass::ACCOUNT_SIGNUP) {
                if ($s1['is_typosquat']) {
                    $evidence[] = new EvidenceRecordData('STAGE_1_SYNTAX', 'LOCAL_SYNTAX_POLICY', 'TYPOSQUAT_DOMAIN', 'RISK_TAG', 'HIGH', null, null, null, null, null, false, false, $now);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, 'TYPOSQUAT_DOMAIN', null, null,
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }
                if ($s1['typo_suggestion'] !== null) {
                    $evidence[] = new EvidenceRecordData('STAGE_1_SYNTAX', 'LOCAL_SYNTAX_POLICY', 'TYPO_DETECTED', 'ADVISORY', 'MEDIUM', null, null, $s1['typo_suggestion'], null, null, false, false, $now);
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, 'TYPO_DETECTED', null, null,
                        $riskTags, $signals, $evidence, $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, $isSync
                    );
                }
            }

            // STAGE 2: SSRF-Safe DNS, Null MX, Private-IP MX & Provider Fingerprinting (R13, R21)
            $dns = $this->dnsResolver->resolve($canonical->domainAscii, $deadlineMs);
            $providerFamily = $this->fingerprinter->fingerprint($canonical->domainAscii, $dns->mxRecords);

            if ($dns->status === DnsLookupResult::STATUS_DEADLINE_EXCEEDED) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'DNS_DEADLINE_EXCEEDED',
                    $isSync ? NotEvaluatedReason::SYNC_DEADLINE_EXCEEDED : NotEvaluatedReason::GATE_TIMEOUT_FAIL_OPEN,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if ($dns->status === DnsLookupResult::STATUS_TRANSIENT_FAILURE) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'DNS_TRANSIENT_FAILURE',
                    NotEvaluatedReason::DNS_TRANSIENT_FAILURE,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if ($dns->status === DnsLookupResult::STATUS_NXDOMAIN_AUTHORITATIVE) {
                $evidence[] = new EvidenceRecordData('STAGE_2_DNS', 'DNS_ROUTING', 'AUTHORITATIVE_NXDOMAIN', 'NEGATIVE', 'HIGH', null, null, $dns->detail, null, $providerFamily, false, false, $now, $dns->ttlSeconds);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, 'AUTHORITATIVE_NXDOMAIN', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if ($dns->status === DnsLookupResult::STATUS_NULL_MX) {
                $evidence[] = new EvidenceRecordData('STAGE_2_DNS', 'DNS_ROUTING', 'RFC7505_NULL_MX', 'NEGATIVE', 'HIGH', null, null, $dns->detail, null, $providerFamily, false, false, $now, $dns->ttlSeconds);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, 'RFC7505_NULL_MX', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if ($dns->status === DnsLookupResult::STATUS_PRIVATE_MX) {
                $evidence[] = new EvidenceRecordData('STAGE_2_DNS', 'DNS_ROUTING', 'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP', 'NEGATIVE', 'HIGH', null, null, $dns->detail, null, $providerFamily, false, false, $now, $dns->ttlSeconds);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, 'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            if ($dns->status === DnsLookupResult::STATUS_NXDOMAIN_RECURSIVE_UNCONFIRMED || $dns->status === DnsLookupResult::STATUS_NONSTANDARD_DNS) {
                $evidence[] = new EvidenceRecordData('STAGE_2_DNS', 'DNS_ROUTING', $dns->status, 'INCONCLUSIVE', 'LOW', null, null, $dns->detail, null, $providerFamily, false, false, $now, $dns->ttlSeconds);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, $dns->status, null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, $isSync
                );
            }

            $evidence[] = new EvidenceRecordData('STAGE_2_DNS', 'DNS_ROUTING', $dns->status, 'PREREQUISITE_MET', 'HIGH', null, null, null, null, $providerFamily, false, false, $now, $dns->ttlSeconds);

            // Never run Stage 3 SMTP probes in SYNC mode
            if ($isSync) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::PROBABLE_EXISTENT, 'SYNC_DNS_ROUTABLE', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, true
                );
            }

            // Check trap_risk before Stage 3 (R15: bulk trap risk doesn't need SMTP probe)
            if (in_array('trap_risk', $riskTags, true)) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, 'TRAP_RISK_HISTORY', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            // STAGE 3: Isolated Provider-Aware SMTP Probe (Opt-in, Zero-SMTP by default)
            $disabledStages = (array) ($ks['disabled_stages'] ?? []);
            $disabledProviders = (array) ($ks['disabled_providers'] ?? []);
            $bulkAllowProbe = $workflow !== WorkflowClass::MARKETING_BULK || (bool) ($wfConfig['use_stage3_probe'] ?? false);

            if (
                !$this->probeClient->isEnabled()
                || in_array('stage3_probe', $disabledStages, true)
                || !$bulkAllowProbe
            ) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'ZERO_SMTP_MODE',
                    NotEvaluatedReason::ZERO_SMTP_MODE,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            if (in_array($providerFamily, $disabledProviders, true)) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'PROVIDER_KILL_SWITCH',
                    NotEvaluatedReason::KILL_SWITCH_ACTIVE,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            // Bug #7: Normalize effective probe IP consistently so breaker, evidence, and canary voiding always match
            $effectiveProbeIp = $pinnedProbeIp ?? (string) ($this->config['probe']['egress_ip'] ?? 'default');
            if ($effectiveProbeIp === '') {
                $effectiveProbeIp = 'default';
            }

            if ($this->store->isBreakerOpen($providerFamily, $effectiveProbeIp, $now)) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'PROBE_BREAKER_OPEN',
                    NotEvaluatedReason::BREAKER_OPEN,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            // Catch-all negative control (domain-cached; Bug #1 & #5: only act when RCPT stage reached)
            $isCatchAll = $this->store->getCachedCatchAll($canonical->domainAscii, $now);
            if ($isCatchAll === null && $providerFamily !== 'gmail') {
                $caProbe = $this->probeClient->probeCatchAll($canonical->domainAscii, $providerFamily, $dns->mxRecords, $pinnedProbeIp);
                if ($caProbe->reachedRecipientStage()) {
                    if ($caProbe->smtpCode === 250 || $caProbe->smtpCode === 251 || $caProbe->isCatchAll === true) {
                        $isCatchAll = true;
                        $this->store->setCachedCatchAll($canonical->domainAscii, true, $now + 86400);
                    } else {
                        $caClass = $this->replyClassifier->classify(
                            $providerFamily,
                            $caProbe->smtpCode,
                            $caProbe->enhancedStatus,
                            $caProbe->rawReply
                        );
                        // Cache non-catch-all ONLY when random address got a genuine nonexistence rejection
                        if ($caClass->isNonexistent()) {
                            $isCatchAll = false;
                            $this->store->setCachedCatchAll($canonical->domainAscii, false, $now + 86400);
                        }
                    }
                }
            }

            if ($isCatchAll === true) {
                $sub = in_array($providerFamily, ['proofpoint', 'mimecast', 'barracuda'], true)
                    ? 'UNCERTAIN_DEFERRED_GATEWAY'
                    : 'CATCH_ALL_DOMAIN';
                $evidence[] = new EvidenceRecordData('STAGE_3_SMTP', 'MX_ACTIVE_PROBE', $sub, 'INCONCLUSIVE', 'HIGH', 250, null, null, $effectiveProbeIp, $providerFamily, false, false, $now, 86400);
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, $sub, null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            $probeResult = $this->probeClient->probe($canonical, $providerFamily, $dns->mxRecords, $pinnedProbeIp, $pinnedMailFrom);
            $recordedProbeIp = ($probeResult->probeIp !== null && $probeResult->probeIp !== '') ? $probeResult->probeIp : $effectiveProbeIp;

            if (!$probeResult->connected) {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'PROBE_CONNECT_FAILED',
                    NotEvaluatedReason::GATE_TIMEOUT_FAIL_OPEN,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            // Bug #1: Any SMTP error BEFORE RCPT TO (BANNER, EHLO, STARTTLS, MAIL_FROM) is a probe/sender
            // health failure and MUST NEVER be classified or counted against the recipient mailbox!
            if (!$probeResult->reachedRecipientStage()) {
                $evidence[] = new EvidenceRecordData(
                    stage: 'STAGE_3_SMTP',
                    independenceGroup: 'MX_ACTIVE_PROBE',
                    evidenceClass: 'PROBE_PRE_RCPT_FAILURE_' . $probeResult->stageReached,
                    polarity: 'PROBE_HEALTH',
                    confidence: 'HIGH',
                    rawCode: $probeResult->smtpCode,
                    enhancedStatus: $probeResult->enhancedStatus,
                    rawExcerpt: $probeResult->rawReply,
                    probeIp: $recordedProbeIp,
                    providerFamily: $providerFamily,
                    observedAtTimestamp: $now,
                    ttlSeconds: 3600
                );
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::NOT_EVALUATED, 'PRE_RCPT_PROBE_FAILURE',
                    NotEvaluatedReason::INFRASTRUCTURE_ERROR,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            $classified = $this->replyClassifier->classify(
                $providerFamily,
                $probeResult->smtpCode,
                $probeResult->enhancedStatus,
                $probeResult->rawReply
            );

            $evidence[] = new EvidenceRecordData(
                stage: 'STAGE_3_SMTP',
                independenceGroup: 'MX_ACTIVE_PROBE',
                evidenceClass: $classified->evidenceClass,
                polarity: $classified->polarity,
                confidence: $classified->confidence,
                rawCode: $probeResult->smtpCode,
                enhancedStatus: $probeResult->enhancedStatus,
                rawExcerpt: $probeResult->rawReply,
                probeIp: $recordedProbeIp,
                providerFamily: $providerFamily,
                isSuspectStorm: $stormActive,
                observedAtTimestamp: $now,
                ttlSeconds: 30 * 86400
            );

            if ($classified->isNonexistent()) {
                $mem = $memory ?? new MailboxMemoryState($canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii);
                $corroborated = $this->suppressionManager->applyNonexistenceObservation($mem, 'stage3_probe', $now, $stormActive);
                $this->store->saveMemory($mem);

                if ($corroborated && !$stormActive) {
                    return $this->finalizeDecision(
                        $assessmentId, $workflow, $mode, ExistenceState::CONFIRMED_NONEXISTENT, $classified->evidenceClass, null,
                        $providerFamily, $riskTags, $signals, $evidence,
                        $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                        $accountId, $emailVersion, $now, $decisionTtl, false
                    );
                }

                // First uncorroborated probe negative -> UNCERTAIN + CHALLENGE_PENDING_USER at signup (R01)
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, 'SINGLE_NEGATIVE_OBSERVATION', null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            if ($classified->isImpaired()) {
                $signals['mailbox_disabled'] = $classified->evidenceClass === 'MAILBOX_DISABLED';
                $signals['mailbox_full'] = $classified->evidenceClass === 'MAILBOX_FULL';
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::DELIVERABILITY_IMPAIRED, $classified->evidenceClass, null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            if ($classified->isPolicyRejection() || $classified->isTransient() || $classified->evidenceClass === 'INDETERMINATE_VRFY' || $classified->evidenceClass === 'UNKNOWN') {
                return $this->finalizeDecision(
                    $assessmentId, $workflow, $mode, ExistenceState::UNCERTAIN, $classified->evidenceClass, null,
                    $providerFamily, $riskTags, $signals, $evidence,
                    $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                    $accountId, $emailVersion, $now, $decisionTtl, false
                );
            }

            return $this->finalizeDecision(
                $assessmentId, $workflow, $mode, ExistenceState::PROBABLE_EXISTENT, $classified->evidenceClass, null,
                $providerFamily, $riskTags, $signals, $evidence,
                $canonical->exactKey, $canonical->normalizedKey, $canonical->domainAscii,
                $accountId, $emailVersion, $now, $decisionTtl, false
            );
        } catch (Throwable $e) {
            // R05: Never crash critical/transactional mail on verifier errors
            $failOpen = (bool) ($wfConfig['fail_open'] ?? true);
            return new VerificationDecision(
                assessmentId: $assessmentId,
                workflow: $workflow,
                mode: $mode,
                existenceState: ExistenceState::NOT_EVALUATED,
                action: $failOpen ? PolicyAction::ALLOW_SEND : PolicyAction::DEFER_AND_NOTIFY_USER,
                notEvaluatedReason: NotEvaluatedReason::INFRASTRUCTURE_ERROR,
                accountId: $accountId,
                emailVersion: $emailVersion,
                expiresAtTimestamp: $now + $decisionTtl,
                rationale: 'Verifier exception caught; failing ' . ($failOpen ? 'open' : 'closed') . ': ' . $e->getMessage()
            );
        }
    }

    /**
     * @param string[] $riskTags
     * @param array<string, bool|string|null> $signals
     * @param EvidenceRecordData[] $evidence
     */
    private function finalizeDecision(
        string $assessmentId,
        string $workflow,
        string $mode,
        string $existenceState,
        ?string $subReason,
        ?string $notEvaluatedReason,
        ?string $providerFamily,
        array $riskTags,
        array $signals,
        array $evidence,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        ?string $accountId,
        int $emailVersion,
        int $now,
        int $decisionTtl,
        bool $isSync
    ): VerificationDecision {
        $policy = $this->policyEngine->decide(
            workflow: $workflow,
            existenceState: $existenceState,
            subReason: $subReason,
            riskTags: $riskTags,
            context: [
                'is_sync' => $isSync,
                'not_evaluated_reason' => $notEvaluatedReason,
            ]
        );

        $decision = new VerificationDecision(
            assessmentId: $assessmentId,
            workflow: $workflow,
            mode: $mode,
            existenceState: $existenceState,
            action: $policy['action'],
            notEvaluatedReason: $notEvaluatedReason,
            subReason: $subReason,
            providerFamily: $providerFamily,
            mailer: $policy['mailer'],
            propensity: $policy['propensity'],
            isHoldout: $policy['is_holdout'],
            accountId: $accountId,
            emailVersion: $emailVersion,
            deliverabilitySignals: $signals,
            riskTags: $riskTags,
            evidence: $evidence,
            expiresAtTimestamp: $now + $decisionTtl,
            rationale: $policy['rationale']
        );

        $this->store->recordAssessment($decision, $exactKey, $normalizedKey, $domain, $this->replyClassifier->version());
        foreach ($evidence as $item) {
            $this->store->recordEvidence($assessmentId, $exactKey, $normalizedKey, $domain, $item);
        }

        return $decision;
    }
}
