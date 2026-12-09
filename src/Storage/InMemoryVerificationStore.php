<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Storage;

use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\EvidenceRecordData;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\VerificationDecision;

/**
 * In-memory implementation of VerificationStoreInterface for fast unit/edge-case
 * tests and zero-database usage.
 */
final class InMemoryVerificationStore implements VerificationStoreInterface
{
    /** @var array<string, MailboxMemoryState> */
    public array $memories = [];

    /** @var array<int, array<string, mixed>> */
    public array $assessments = [];

    /** @var array<int, array<string, mixed>> */
    public array $evidence = [];

    /** @var array<string, array<string, mixed>> */
    public array $webhooks = [];

    /** @var array<string, array<int, array<string, mixed>>> */
    public array $domainMetrics = [];

    /** @var array<string, array{is_catch_all: bool, expires_at: int}> */
    public array $catchAllCache = [];

    /** @var array<int, array<string, mixed>> */
    public array $canaryRuns = [];

    /** @var array<string, array{until: int, reason: string}> */
    public array $breakers = [];

    /** @var array<string, int> */
    public array $accountVersions = [];

    /** @var array<string, int> */
    public array $hourlyUncertain = [];

    /** @var array<string, int> */
    public array $hourlyTotal = [];

    public function findMemoryByExactKeys(array $exactLookupKeys): ?MailboxMemoryState
    {
        foreach ($exactLookupKeys as $key) {
            if (isset($this->memories[$key])) {
                return clone $this->memories[$key];
            }
        }
        return null;
    }

    public function saveMemory(MailboxMemoryState $memory): void
    {
        $this->memories[$memory->exactKey] = clone $memory;
    }

    public function recordAssessment(
        VerificationDecision $decision,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        ?string $registryVersion = null
    ): void {
        $this->assessments[] = array_merge($decision->toArray(), [
            'exact_key' => $exactKey,
            'normalized_key' => $normalizedKey,
            'domain' => $domain,
            'registry_version' => $registryVersion,
            'created_at' => time(),
        ]);
    }

    public function recordEvidence(
        ?string $assessmentId,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        EvidenceRecordData $evidence
    ): void {
        $this->evidence[] = array_merge($evidence->toArray(), [
            'assessment_id' => $assessmentId,
            'exact_key' => $exactKey,
            'normalized_key' => $normalizedKey,
            'domain' => $domain,
        ]);
    }

    public function voidNegativeEvidenceByProbeWindow(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp
    ): int {
        $count = 0;
        foreach ($this->evidence as $i => $row) {
            if (
                ($row['probe_ip'] ?? null) === $probeIp
                && ($row['provider_family'] ?? null) === $providerFamily
                && ($row['polarity'] ?? '') === 'NEGATIVE'
                && ((int) ($row['observed_at'] ?? 0)) >= $sinceTimestamp
                && !((bool) ($row['is_voided'] ?? false))
            ) {
                $this->evidence[$i]['is_voided'] = true;
                $count++;
            }
        }
        return $count;
    }

    public function rollbackVoidedProbeObservations(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp,
        int $minObsForConfirmed = 2
    ): int {
        $voidedByExactKey = [];
        foreach ($this->evidence as $row) {
            if (
                ($row['probe_ip'] ?? null) === $probeIp
                && ($row['provider_family'] ?? null) === $providerFamily
                && ($row['polarity'] ?? '') === 'NEGATIVE'
                && ((bool) ($row['is_voided'] ?? false)) === true
                && ((int) ($row['observed_at'] ?? 0)) >= $sinceTimestamp
            ) {
                $ek = (string) ($row['exact_key'] ?? '');
                if ($ek !== '') {
                    $voidedByExactKey[$ek] = ($voidedByExactKey[$ek] ?? 0) + 1;
                }
            }
        }

        $rolledBack = 0;
        foreach ($voidedByExactKey as $exactKey => $voidedCount) {
            if (!isset($this->memories[$exactKey])) {
                continue;
            }
            $mem = $this->memories[$exactKey];
            $mem->nonexistentObsCount = max(0, $mem->nonexistentObsCount - $voidedCount);
            if ($mem->nonexistentObsCount < $minObsForConfirmed) {
                $mem->suppressedUntil = null;
                $mem->escalationLevel = 0;
                $mem->nonexistentPaths = array_values(array_filter(
                    $mem->nonexistentPaths,
                    static fn (string $p): bool => $p !== 'stage3_probe'
                ));
                if ($mem->nonexistentObsCount === 0) {
                    $mem->firstNonexistentAt = null;
                    $mem->lastNonexistentAt = null;
                    $mem->reOptInRequired = false;
                }
            }
            $this->memories[$exactKey] = $mem;
            $rolledBack++;
        }

        return $rolledBack;
    }

    public function recordWebhookEvent(NormalizedEspEvent $event, ?string $exactKey, string $status, ?string $errorMessage = null): bool
    {
        $key = $event->espProvider . ':' . $event->espEventId;
        // Bug #11: Allow retries when the prior attempt failed into 'dlq'
        if (isset($this->webhooks[$key]) && ($this->webhooks[$key]['status'] ?? '') !== 'dlq') {
            return false;
        }
        $this->webhooks[$key] = [
            'esp_provider' => $event->espProvider,
            'esp_event_id' => $event->espEventId,
            'event_type' => $event->eventType,
            'exact_key' => $exactKey,
            'message_id' => $event->messageId,
            'assessment_id' => $event->assessmentId,
            'is_esp_suppressed' => $event->isEspSuppressed,
            'event_timestamp' => $event->eventTimestamp,
            'status' => $status,
            'error_message' => $errorMessage,
            'raw_payload' => [], // Redacted PII
            'created_at' => time(),
        ];
        return true;
    }

    public function hasWebhookEvent(string $espProvider, string $espEventId): bool
    {
        $key = $espProvider . ':' . $espEventId;
        // Bug #11: Failed ('dlq') attempts must NOT suppress provider retries
        return isset($this->webhooks[$key]) && ($this->webhooks[$key]['status'] ?? '') !== 'dlq';
    }

    public function incrementDomainMetric(
        string $domain,
        int $bucketHourTimestamp,
        string $field,
        int $delta = 1
    ): void {
        $domain = strtolower($domain);
        if (!isset($this->domainMetrics[$domain][$bucketHourTimestamp])) {
            $this->domainMetrics[$domain][$bucketHourTimestamp] = [
                'sent_count' => 0,
                'delivered_count' => 0,
                'nonexistent_count' => 0,
                'known_good_nonexistent_count' => 0,
                'policy_reject_count' => 0,
                'storm_active' => false,
            ];
        }
        $this->domainMetrics[$domain][$bucketHourTimestamp][$field] =
            ((int) ($this->domainMetrics[$domain][$bucketHourTimestamp][$field] ?? 0)) + $delta;
    }

    public function getDomainStormWindowStats(string $domain, int $windowMinutes, int $nowTimestamp): array
    {
        $domain = strtolower($domain);
        $cutoff = $nowTimestamp - ($windowMinutes * 60);
        $buckets = $this->domainMetrics[$domain] ?? [];

        $sent = 0;
        $delivered = 0;
        $nonexistent = 0;
        $knownGoodNonexistent = 0;
        $policyReject = 0;
        $stormActive = false;

        $histSent = 0;
        $histNonexistent = 0;

        foreach ($buckets as $bucketTs => $row) {
            if ($bucketTs >= $cutoff - 3600) {
                $sent += (int) $row['sent_count'];
                $delivered += (int) $row['delivered_count'];
                $nonexistent += (int) $row['nonexistent_count'];
                $knownGoodNonexistent += (int) $row['known_good_nonexistent_count'];
                $policyReject += (int) $row['policy_reject_count'];
                if ((bool) $row['storm_active']) {
                    $stormActive = true;
                }
            } else {
                $histSent += (int) $row['sent_count'];
                $histNonexistent += (int) $row['nonexistent_count'];
            }
        }

        $baselineRate = $histSent > 0 ? ($histNonexistent / $histSent) : 0.02;

        return [
            'sent' => $sent,
            'delivered' => $delivered,
            'nonexistent' => $nonexistent,
            'known_good_nonexistent' => $knownGoodNonexistent,
            'policy_reject' => $policyReject,
            'baseline_rate' => $baselineRate,
            'storm_active' => $stormActive,
        ];
    }

    public function markDomainStormActive(string $domain, int $bucketHourTimestamp, bool $active): void
    {
        $domain = strtolower($domain);
        if (!isset($this->domainMetrics[$domain][$bucketHourTimestamp])) {
            $this->incrementDomainMetric($domain, $bucketHourTimestamp, 'sent_count', 0);
        }
        $this->domainMetrics[$domain][$bucketHourTimestamp]['storm_active'] = $active;
    }

    public function getCachedCatchAll(string $domain, int $nowTimestamp): ?bool
    {
        $domain = strtolower($domain);
        if (!isset($this->catchAllCache[$domain])) {
            return null;
        }
        if ($this->catchAllCache[$domain]['expires_at'] < $nowTimestamp) {
            unset($this->catchAllCache[$domain]);
            return null;
        }
        return $this->catchAllCache[$domain]['is_catch_all'];
    }

    public function setCachedCatchAll(string $domain, bool $isCatchAll, int $expiresAtTimestamp): void
    {
        $this->catchAllCache[strtolower($domain)] = [
            'is_catch_all' => $isCatchAll,
            'expires_at' => $expiresAtTimestamp,
        ];
    }

    public function recordCanaryRun(
        string $providerFamily,
        string $probeIp,
        string $canaryId,
        bool $passed,
        ?int $rawCode,
        ?string $enhancedStatus,
        ?string $rawReply,
        int $checkedAt
    ): void {
        $this->canaryRuns[] = [
            'provider_family' => $providerFamily,
            'probe_ip' => $probeIp,
            'canary_id' => $canaryId,
            'passed' => $passed,
            'raw_code' => $rawCode,
            'enhanced_status' => $enhancedStatus,
            'raw_reply' => $rawReply,
            'checked_at' => $checkedAt,
        ];
    }

    public function getLastPassingCanaryTimestamp(string $providerFamily, string $probeIp): ?int
    {
        $last = null;
        foreach ($this->canaryRuns as $run) {
            if (
                $run['provider_family'] === $providerFamily
                && $run['probe_ip'] === $probeIp
                && $run['passed'] === true
            ) {
                $ts = (int) $run['checked_at'];
                if ($last === null || $ts > $last) {
                    $last = $ts;
                }
            }
        }
        return $last;
    }

    public function isBreakerOpen(string $providerFamily, string $probeIp, int $nowTimestamp): bool
    {
        $key = $providerFamily . ':' . $probeIp;
        if (!isset($this->breakers[$key])) {
            return false;
        }
        return $this->breakers[$key]['until'] > $nowTimestamp;
    }

    public function openBreaker(string $providerFamily, string $probeIp, int $untilTimestamp, string $reason): void
    {
        $this->breakers[$providerFamily . ':' . $probeIp] = [
            'until' => $untilTimestamp,
            'reason' => $reason,
        ];
    }

    public function getAccountEmailVersion(string $accountId): int
    {
        return $this->accountVersions[$accountId] ?? 1;
    }

    public function setAccountEmailVersion(string $accountId, int $version): void
    {
        $this->accountVersions[$accountId] = $version;
    }

    public function incrementAccountEmailVersion(string $accountId): int
    {
        $next = ($this->accountVersions[$accountId] ?? 1) + 1;
        $this->accountVersions[$accountId] = $next;
        return $next;
    }

    public function incrementHourlyUncertainCount(string $workflow, int $bucketHourTimestamp): int
    {
        $key = $workflow . ':' . $bucketHourTimestamp;
        $this->hourlyUncertain[$key] = ($this->hourlyUncertain[$key] ?? 0) + 1;
        return $this->hourlyUncertain[$key];
    }

    public function incrementHourlyTotalCount(string $workflow, int $bucketHourTimestamp): int
    {
        $key = $workflow . ':' . $bucketHourTimestamp;
        $this->hourlyTotal[$key] = ($this->hourlyTotal[$key] ?? 0) + 1;
        return $this->hourlyTotal[$key];
    }

    public function getHourlyUncertainShare(string $workflow, int $bucketHourTimestamp): float
    {
        $key = $workflow . ':' . $bucketHourTimestamp;
        $total = $this->hourlyTotal[$key] ?? 0;
        if ($total === 0) {
            return 0.0;
        }
        return ($this->hourlyUncertain[$key] ?? 0) / $total;
    }

    public function eraseMailboxData(array $exactKeys, array $normalizedKeys, bool $keepTombstone): int
    {
        $erased = 0;
        foreach ($exactKeys as $key) {
            if (isset($this->memories[$key])) {
                if ($keepTombstone && $this->memories[$key]->suppressedUntil !== null) {
                    $this->memories[$key] = new MailboxMemoryState(
                        exactKey: $key,
                        normalizedKey: '',
                        domain: '',
                        suppressedUntil: $this->memories[$key]->suppressedUntil,
                        isTombstone: true
                    );
                } else {
                    unset($this->memories[$key]);
                }
                $erased++;
            }
        }

        $this->evidence = array_values(array_filter(
            $this->evidence,
            static fn (array $row): bool => !in_array($row['exact_key'] ?? '', $exactKeys, true)
                && !in_array($row['normalized_key'] ?? '', $normalizedKeys, true)
        ));

        $this->assessments = array_values(array_filter(
            $this->assessments,
            static fn (array $row): bool => !in_array($row['exact_key'] ?? '', $exactKeys, true)
                && !in_array($row['normalized_key'] ?? '', $normalizedKeys, true)
        ));

        // Bug #10: Also purge matching ev_webhook_events so no PII/hashes remain
        foreach ($this->webhooks as $k => $row) {
            if (in_array($row['exact_key'] ?? '', $exactKeys, true)) {
                unset($this->webhooks[$k]);
            }
        }

        return $erased;
    }

    public function pruneExpired(int $evidenceBeforeTs, int $assessmentsBeforeTs): array
    {
        $beforeEv = count($this->evidence);
        $this->evidence = array_values(array_filter(
            $this->evidence,
            static fn (array $row): bool => ((int) ($row['observed_at'] ?? 0)) >= $evidenceBeforeTs
        ));

        $beforeAss = count($this->assessments);
        $this->assessments = array_values(array_filter(
            $this->assessments,
            static fn (array $row): bool => ((int) ($row['created_at'] ?? 0)) >= $assessmentsBeforeTs
        ));

        $beforeWh = count($this->webhooks);
        foreach ($this->webhooks as $k => $row) {
            if (((int) ($row['created_at'] ?? 0)) < $evidenceBeforeTs) {
                unset($this->webhooks[$k]);
            }
        }

        return [
            'evidence_pruned' => $beforeEv - count($this->evidence),
            'assessments_pruned' => $beforeAss - count($this->assessments),
            'webhooks_pruned' => $beforeWh - count($this->webhooks),
        ];
    }

    public function getBaselineReportStats(): array
    {
        $byState = [];
        $byCause = [
            'syntax_or_esp' => 0,
            'typo_or_typosquat' => 0,
            'nxdomain_or_null_mx' => 0,
            'repeat_bounce' => 0,
            'mailbox_level_51x' => 0,
        ];

        foreach ($this->assessments as $a) {
            $state = (string) ($a['existence_state'] ?? 'UNKNOWN');
            $byState[$state] = ($byState[$state] ?? 0) + 1;

            $sub = (string) ($a['sub_reason'] ?? '');
            if (in_array($sub, ['INVALID_RFC_SYNTAX', 'ESP_UNSUPPORTED_QUOTED_LOCAL_PART', 'ESP_UNSUPPORTED_SMTPUTF8'], true)) {
                $byCause['syntax_or_esp']++;
            } elseif (in_array($sub, ['TYPO_DETECTED', 'TYPOSQUAT_DOMAIN'], true)) {
                $byCause['typo_or_typosquat']++;
            } elseif (in_array($sub, ['AUTHORITATIVE_NXDOMAIN', 'RFC7505_NULL_MX', 'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP'], true)) {
                $byCause['nxdomain_or_null_mx']++;
            } elseif ($sub === 'CORROBORATED_SUPPRESSION_MEMORY') {
                $byCause['repeat_bounce']++;
            }
        }

        foreach ($this->evidence as $ev) {
            if (in_array($ev['evidence_class'] ?? '', ['MAILBOX_NONEXISTENT', 'MAILBOX_NONEXISTENT_DBEB', 'MAILBOX_NONEXISTENT_WEAK'], true)) {
                $byCause['mailbox_level_51x']++;
            }
        }

        $humanConfirmed = 0;
        foreach ($this->memories as $mem) {
            if ($mem->humanConfirmedAt !== null) {
                $humanConfirmed++;
            }
        }

        return [
            'total_assessments' => count($this->assessments),
            'by_state' => $byState,
            'bounce_causes' => $byCause,
            'human_confirmed_positives' => $humanConfirmed,
            'webhooks_processed' => count($this->webhooks),
        ];
    }
}
