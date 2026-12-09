<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\EvidenceRecordData;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\VerificationDecision;

interface VerificationStoreInterface
{
    /**
     * @param string[] $exactLookupKeys
     */
    public function findMemoryByExactKeys(array $exactLookupKeys): ?MailboxMemoryState;

    public function saveMemory(MailboxMemoryState $memory): void;

    public function recordAssessment(
        VerificationDecision $decision,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        ?string $registryVersion = null
    ): void;

    public function recordEvidence(
        ?string $assessmentId,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        EvidenceRecordData $evidence
    ): void;

    public function voidNegativeEvidenceByProbeWindow(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp
    ): int;

    /**
     * Rolls back mailbox memory counts and active suppressions caused by voided
     * probe negatives from a faulty probe IP during a canary fault window (Bug #7).
     */
    public function rollbackVoidedProbeObservations(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp,
        int $minObsForConfirmed = 2
    ): int;

    public function recordWebhookEvent(NormalizedEspEvent $event, ?string $exactKey, string $status, ?string $errorMessage = null): bool;

    public function hasWebhookEvent(string $espProvider, string $espEventId): bool;

    public function incrementDomainMetric(
        string $domain,
        int $bucketHourTimestamp,
        string $field,
        int $delta = 1
    ): void;

    /**
     * @return array{sent: int, delivered: int, nonexistent: int, known_good_nonexistent: int, policy_reject: int, baseline_rate: float, storm_active: bool}
     */
    public function getDomainStormWindowStats(string $domain, int $windowMinutes, int $nowTimestamp): array;

    public function markDomainStormActive(string $domain, int $bucketHourTimestamp, bool $active): void;

    public function getCachedCatchAll(string $domain, int $nowTimestamp): ?bool;

    public function setCachedCatchAll(string $domain, bool $isCatchAll, int $expiresAtTimestamp): void;

    public function recordCanaryRun(
        string $providerFamily,
        string $probeIp,
        string $canaryId,
        bool $passed,
        ?int $rawCode,
        ?string $enhancedStatus,
        ?string $rawReply,
        int $checkedAt
    ): void;

    public function getLastPassingCanaryTimestamp(string $providerFamily, string $probeIp): ?int;

    public function isBreakerOpen(string $providerFamily, string $probeIp, int $nowTimestamp): bool;

    public function openBreaker(string $providerFamily, string $probeIp, int $untilTimestamp, string $reason): void;

    public function getAccountEmailVersion(string $accountId): int;

    public function setAccountEmailVersion(string $accountId, int $version): void;

    /**
     * Atomically increments and returns the new email_version for an account (Bug #14).
     */
    public function incrementAccountEmailVersion(string $accountId): int;

    public function incrementHourlyUncertainCount(string $workflow, int $bucketHourTimestamp): int;

    public function incrementHourlyTotalCount(string $workflow, int $bucketHourTimestamp): int;

    public function getHourlyUncertainShare(string $workflow, int $bucketHourTimestamp): float;

    /**
     * @param string[] $exactKeys
     * @param string[] $normalizedKeys
     */
    public function eraseMailboxData(array $exactKeys, array $normalizedKeys, bool $keepTombstone): int;

    public function pruneExpired(int $evidenceBeforeTs, int $assessmentsBeforeTs): array;

    /**
     * @return array<string, mixed>
     */
    public function getBaselineReportStats(): array;
}
