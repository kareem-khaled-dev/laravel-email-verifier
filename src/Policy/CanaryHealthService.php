<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Policy;

use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;

/**
 * Positive-control canary probe health service (resolves R02, R12).
 * Detects anti-harvest servers returning fake 5.1.1 replies, trips the circuit
 * breaker, and retrospectively voids negative probe results in the fault window.
 */
final class CanaryHealthService
{
    /**
     * @param array<string, mixed> $breakerConfig
     */
    public function __construct(
        private VerificationStoreInterface $store,
        private ProbeClientInterface $probeClient,
        private ReplyClassifierInterface $classifier,
        private array $breakerConfig = [],
        private int $minObsForConfirmed = 2
    ) {
    }

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     * @return array{passed: bool, breaker_tripped: bool, voided_negatives: int, rolled_back_mailboxes: int}
     */
    public function runCanary(
        string $canaryId,
        string $canaryEmail,
        string $providerFamily,
        array $mxRecords,
        string $probeIp = 'default',
        ?int $nowTimestamp = null
    ): array {
        $now = $nowTimestamp ?? time();
        $effectiveProbeIp = $probeIp !== '' ? $probeIp : 'default';
        $bindIp = $effectiveProbeIp === 'default' ? null : $effectiveProbeIp;

        $result = $this->probeClient->probeCanary($canaryEmail, $providerFamily, $mxRecords, $bindIp);
        $classification = $this->classifier->classify(
            $providerFamily,
            $result->smtpCode,
            $result->enhancedStatus,
            $result->rawReply
        );

        $passed = $result->reachedRecipientStage()
            && !$classification->isNonexistent()
            && !$classification->isPolicyRejection()
            && ($result->smtpCode === 250 || $result->smtpCode === 251);

        $this->store->recordCanaryRun(
            providerFamily: $providerFamily,
            probeIp: $effectiveProbeIp,
            canaryId: $canaryId,
            passed: $passed,
            rawCode: $result->smtpCode,
            enhancedStatus: $result->enhancedStatus,
            rawReply: $result->rawReply,
            checkedAt: $now
        );

        if ($passed) {
            return ['passed' => true, 'breaker_tripped' => false, 'voided_negatives' => 0, 'rolled_back_mailboxes' => 0];
        }

        $cooldownMinutes = (int) ($this->breakerConfig['cooldown_minutes'] ?? 30);
        $this->store->openBreaker(
            $providerFamily,
            $effectiveProbeIp,
            $now + ($cooldownMinutes * 60),
            'CANARY_FAILURE:' . $classification->evidenceClass
        );

        // Void negative probe results from this IP for this provider since last passing canary
        // and roll back any mailbox memory suppressions caused by them (Bug #7).
        $lastGoodTs = $this->store->getLastPassingCanaryTimestamp($providerFamily, $effectiveProbeIp);
        $sinceTs = $lastGoodTs ?? ($now - 3600);
        $voided = $this->store->voidNegativeEvidenceByProbeWindow($effectiveProbeIp, $providerFamily, $sinceTs);
        $rolledBack = $this->store->rollbackVoidedProbeObservations(
            $effectiveProbeIp,
            $providerFamily,
            $sinceTs,
            $this->minObsForConfirmed
        );

        return [
            'passed' => false,
            'breaker_tripped' => true,
            'voided_negatives' => $voided,
            'rolled_back_mailboxes' => $rolledBack,
        ];
    }
}
