<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Storage;

use Illuminate\Support\Facades\Cache;
use Illuminate\Support\Facades\DB;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Data\EvidenceRecordData;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\VerificationDecision;
use THorizons\EmailVerifier\Support\PayloadRedactor;

/**
 * Laravel database-backed implementation of VerificationStoreInterface.
 */
final class DatabaseVerificationStore implements VerificationStoreInterface
{
    public function findMemoryByExactKeys(array $exactLookupKeys): ?MailboxMemoryState
    {
        if (count($exactLookupKeys) === 0) {
            return null;
        }

        $row = DB::table('ev_mailbox_memory')
            ->whereIn('exact_key', $exactLookupKeys)
            ->first();

        if ($row === null) {
            return null;
        }

        $paths = is_string($row->nonexistent_paths)
            ? (json_decode($row->nonexistent_paths, true) ?: [])
            : [];

        return new MailboxMemoryState(
            exactKey: (string) $row->exact_key,
            normalizedKey: (string) $row->normalized_key,
            domain: (string) $row->domain,
            nonexistentObsCount: (int) $row->nonexistent_obs_count,
            nonexistentPaths: $paths,
            firstNonexistentAt: $row->first_nonexistent_at ? strtotime((string) $row->first_nonexistent_at) : null,
            lastNonexistentAt: $row->last_nonexistent_at ? strtotime((string) $row->last_nonexistent_at) : null,
            lastDeliveredAt: $row->last_delivered_at ? strtotime((string) $row->last_delivered_at) : null,
            humanConfirmedAt: $row->human_confirmed_at ? strtotime((string) $row->human_confirmed_at) : null,
            oidcVerifiedUntil: $row->oidc_verified_until ? strtotime((string) $row->oidc_verified_until) : null,
            impairedCount: (int) $row->impaired_count,
            firstImpairedAt: $row->first_impaired_at ? strtotime((string) $row->first_impaired_at) : null,
            lastImpairedAt: $row->last_impaired_at ? strtotime((string) $row->last_impaired_at) : null,
            impairedSuppressedUntil: isset($row->impaired_suppressed_until) && $row->impaired_suppressed_until ? strtotime((string) $row->impaired_suppressed_until) : null,
            escalationLevel: (int) $row->escalation_level,
            suppressedUntil: $row->suppressed_until ? strtotime((string) $row->suppressed_until) : null,
            reOptInRequired: (bool) $row->re_opt_in_required,
            isTombstone: (bool) $row->is_tombstone
        );
    }

    public function saveMemory(MailboxMemoryState $memory): void
    {
        $now = date('Y-m-d H:i:s');
        DB::table('ev_mailbox_memory')->updateOrInsert(
            ['exact_key' => $memory->exactKey],
            [
                'normalized_key' => $memory->normalizedKey,
                'domain' => $memory->domain,
                'nonexistent_obs_count' => $memory->nonexistentObsCount,
                'nonexistent_paths' => json_encode(array_values($memory->nonexistentPaths)),
                'first_nonexistent_at' => $this->ts($memory->firstNonexistentAt),
                'last_nonexistent_at' => $this->ts($memory->lastNonexistentAt),
                'last_delivered_at' => $this->ts($memory->lastDeliveredAt),
                'human_confirmed_at' => $this->ts($memory->humanConfirmedAt),
                'oidc_verified_until' => $this->ts($memory->oidcVerifiedUntil),
                'impaired_count' => $memory->impairedCount,
                'first_impaired_at' => $this->ts($memory->firstImpairedAt),
                'last_impaired_at' => $this->ts($memory->lastImpairedAt),
                'impaired_suppressed_until' => $this->ts($memory->impairedSuppressedUntil),
                'escalation_level' => $memory->escalationLevel,
                'suppressed_until' => $this->ts($memory->suppressedUntil),
                're_opt_in_required' => $memory->reOptInRequired,
                'is_tombstone' => $memory->isTombstone,
                'updated_at' => $now,
                'created_at' => $now,
            ]
        );
    }

    public function recordAssessment(
        VerificationDecision $decision,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        ?string $registryVersion = null
    ): void {
        DB::table('ev_assessments')->insert([
            'id' => $decision->assessmentId,
            'exact_key' => $exactKey,
            'normalized_key' => $normalizedKey,
            'domain' => strtolower($domain),
            'workflow' => $decision->workflow,
            'mode' => $decision->mode,
            'existence_state' => $decision->existenceState,
            'not_evaluated_reason' => $decision->notEvaluatedReason,
            'action' => $decision->action,
            'propensity' => $decision->propensity,
            'is_holdout' => $decision->isHoldout,
            'provider_family' => $decision->providerFamily,
            'registry_version' => $registryVersion,
            'account_id' => $decision->accountId,
            'email_version' => $decision->emailVersion,
            'risk_tags' => json_encode($decision->riskTags),
            'expires_at' => $this->ts($decision->expiresAtTimestamp),
            'created_at' => date('Y-m-d H:i:s'),
        ]);
    }

    public function recordEvidence(
        ?string $assessmentId,
        string $exactKey,
        string $normalizedKey,
        string $domain,
        EvidenceRecordData $evidence
    ): void {
        $observed = $evidence->observedAtTimestamp ?? time();
        $expires = $evidence->ttlSeconds !== null ? $observed + $evidence->ttlSeconds : null;

        DB::table('ev_evidence_records')->insert([
            'assessment_id' => $assessmentId,
            'exact_key' => $exactKey,
            'normalized_key' => $normalizedKey,
            'domain' => strtolower($domain),
            'stage' => $evidence->stage,
            'independence_group' => $evidence->independenceGroup,
            'evidence_class' => $evidence->evidenceClass,
            'polarity' => $evidence->polarity,
            'confidence' => $evidence->confidence,
            'raw_code' => $evidence->rawCode,
            'enhanced_status' => $evidence->enhancedStatus,
            'raw_excerpt' => $evidence->rawExcerpt !== null ? substr($evidence->rawExcerpt, 0, 512) : null,
            'probe_ip' => $evidence->probeIp,
            'provider_family' => $evidence->providerFamily,
            'is_voided' => $evidence->isVoided,
            'is_suspect_storm' => $evidence->isSuspectStorm,
            'observed_at' => date('Y-m-d H:i:s', $observed),
            'expires_at' => $this->ts($expires),
        ]);
    }

    public function voidNegativeEvidenceByProbeWindow(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp
    ): int {
        return DB::table('ev_evidence_records')
            ->where('probe_ip', $probeIp)
            ->where('provider_family', $providerFamily)
            ->where('polarity', 'NEGATIVE')
            ->where('is_voided', false)
            ->where('observed_at', '>=', date('Y-m-d H:i:s', $sinceTimestamp))
            ->update(['is_voided' => true]);
    }

    public function rollbackVoidedProbeObservations(
        string $probeIp,
        string $providerFamily,
        int $sinceTimestamp,
        int $minObsForConfirmed = 2
    ): int {
        $rows = DB::table('ev_evidence_records')
            ->where('probe_ip', $probeIp)
            ->where('provider_family', $providerFamily)
            ->where('polarity', 'NEGATIVE')
            ->where('is_voided', true)
            ->where('observed_at', '>=', date('Y-m-d H:i:s', $sinceTimestamp))
            ->selectRaw('exact_key, COUNT(*) as cnt')
            ->groupBy('exact_key')
            ->get();

        $rolledBack = 0;
        foreach ($rows as $row) {
            $exactKey = (string) $row->exact_key;
            $voidedCount = (int) $row->cnt;
            $memory = $this->findMemoryByExactKeys([$exactKey]);
            if ($memory === null) {
                continue;
            }

            $memory->nonexistentObsCount = max(0, $memory->nonexistentObsCount - $voidedCount);
            if ($memory->nonexistentObsCount < $minObsForConfirmed) {
                $memory->suppressedUntil = null;
                $memory->escalationLevel = 0;
                $memory->nonexistentPaths = array_values(array_filter(
                    $memory->nonexistentPaths,
                    static fn (string $p): bool => $p !== 'stage3_probe'
                ));
                if ($memory->nonexistentObsCount === 0) {
                    $memory->firstNonexistentAt = null;
                    $memory->lastNonexistentAt = null;
                    $memory->reOptInRequired = false;
                }
            }
            $this->saveMemory($memory);
            $rolledBack++;
        }

        return $rolledBack;
    }

    public function recordWebhookEvent(NormalizedEspEvent $event, ?string $exactKey, string $status, ?string $errorMessage = null): bool
    {
        // Bug #11: Only block duplicates if already successfully processed; allow retries of 'dlq' rows
        if ($this->hasWebhookEvent($event->espProvider, $event->espEventId)) {
            return false;
        }

        // Bug #8: Redact plaintext recipient recursively BEFORE JSON encoding (handles Unicode/slashes)
        $storedPayload = $status === 'dlq'
            ? $event->rawPayload
            : PayloadRedactor::redact($event->rawPayload, $event->recipient);

        // Bug #3: Guard varchar(64) assessment_id column against malformed or multi-id headers
        $safeAssessmentId = $event->assessmentId;
        if ($safeAssessmentId !== null && (strlen($safeAssessmentId) > 64 || str_contains($safeAssessmentId, ','))) {
            $safeAssessmentId = null;
        }

        $now = date('Y-m-d H:i:s');
        DB::table('ev_webhook_events')->updateOrInsert(
            [
                'esp_provider' => $event->espProvider,
                'esp_event_id' => $event->espEventId,
            ],
            [
                'event_type' => $event->eventType,
                'exact_key' => $exactKey,
                'message_id' => $event->messageId,
                'assessment_id' => $safeAssessmentId,
                'is_esp_suppressed' => $event->isEspSuppressed,
                'event_timestamp' => date('Y-m-d H:i:s', $event->eventTimestamp),
                'status' => $status,
                'error_message' => $errorMessage,
                'raw_payload' => json_encode($storedPayload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES),
                'created_at' => $now,
                'updated_at' => $now,
            ]
        );

        return true;
    }

    public function hasWebhookEvent(string $espProvider, string $espEventId): bool
    {
        return DB::table('ev_webhook_events')
            ->where('esp_provider', $espProvider)
            ->where('esp_event_id', $espEventId)
            ->where('status', '!=', 'dlq')
            ->exists();
    }

    public function incrementDomainMetric(
        string $domain,
        int $bucketHourTimestamp,
        string $field,
        int $delta = 1
    ): void {
        $allowed = ['sent_count', 'delivered_count', 'nonexistent_count', 'known_good_nonexistent_count', 'policy_reject_count'];
        if (!in_array($field, $allowed, true)) {
            return;
        }

        $bucketStr = date('Y-m-d H:00:00', $bucketHourTimestamp);
        $domain = strtolower($domain);
        $now = date('Y-m-d H:i:s');

        // Bug #10: Atomic insertOrIgnore + increment eliminates duplicate-key race & retry double-counting
        DB::table('ev_domain_metrics')->insertOrIgnore([
            'domain' => $domain,
            'bucket_hour' => $bucketStr,
            'sent_count' => 0,
            'delivered_count' => 0,
            'nonexistent_count' => 0,
            'known_good_nonexistent_count' => 0,
            'policy_reject_count' => 0,
            'storm_active' => false,
            'created_at' => $now,
            'updated_at' => $now,
        ]);

        if ($delta !== 0) {
            DB::table('ev_domain_metrics')
                ->where('domain', $domain)
                ->where('bucket_hour', $bucketStr)
                ->increment($field, $delta, ['updated_at' => $now]);
        }
    }

    public function getDomainStormWindowStats(string $domain, int $windowMinutes, int $nowTimestamp): array
    {
        $domain = strtolower($domain);
        $recentCutoff = date('Y-m-d H:00:00', $nowTimestamp - ($windowMinutes * 60));
        $baselineCutoff = date('Y-m-d H:00:00', $nowTimestamp - (14 * 86400));

        $recent = DB::table('ev_domain_metrics')
            ->where('domain', $domain)
            ->where('bucket_hour', '>=', $recentCutoff)
            ->get();

        $sent = 0;
        $delivered = 0;
        $nonexistent = 0;
        $knownGood = 0;
        $policy = 0;
        $stormActive = false;

        foreach ($recent as $row) {
            $sent += (int) $row->sent_count;
            $delivered += (int) $row->delivered_count;
            $nonexistent += (int) $row->nonexistent_count;
            $knownGood += (int) $row->known_good_nonexistent_count;
            $policy += (int) $row->policy_reject_count;
            if ((bool) $row->storm_active) {
                $stormActive = true;
            }
        }

        $hist = DB::table('ev_domain_metrics')
            ->where('domain', $domain)
            ->where('bucket_hour', '>=', $baselineCutoff)
            ->where('bucket_hour', '<', $recentCutoff)
            ->selectRaw('COALESCE(SUM(sent_count), 0) as s, COALESCE(SUM(nonexistent_count), 0) as n')
            ->first();

        $histSent = (int) ($hist->s ?? 0);
        $histNonexistent = (int) ($hist->n ?? 0);
        $baselineRate = $histSent > 0 ? ($histNonexistent / $histSent) : 0.02;

        return [
            'sent' => $sent,
            'delivered' => $delivered,
            'nonexistent' => $nonexistent,
            'known_good_nonexistent' => $knownGood,
            'policy_reject' => $policy,
            'baseline_rate' => $baselineRate,
            'storm_active' => $stormActive,
        ];
    }

    public function markDomainStormActive(string $domain, int $bucketHourTimestamp, bool $active): void
    {
        $bucketStr = date('Y-m-d H:00:00', $bucketHourTimestamp);
        DB::table('ev_domain_metrics')->updateOrInsert(
            ['domain' => strtolower($domain), 'bucket_hour' => $bucketStr],
            ['storm_active' => $active, 'updated_at' => date('Y-m-d H:i:s'), 'created_at' => date('Y-m-d H:i:s')]
        );
    }

    public function getCachedCatchAll(string $domain, int $nowTimestamp): ?bool
    {
        $val = Cache::get('ev:catchall:' . strtolower($domain));
        return is_bool($val) ? $val : null;
    }

    public function setCachedCatchAll(string $domain, bool $isCatchAll, int $expiresAtTimestamp): void
    {
        $ttl = max(60, $expiresAtTimestamp - time());
        Cache::put('ev:catchall:' . strtolower($domain), $isCatchAll, $ttl);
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
        DB::table('ev_canary_runs')->insert([
            'provider_family' => $providerFamily,
            'probe_ip' => $probeIp,
            'canary_id' => $canaryId,
            'passed' => $passed,
            'raw_code' => $rawCode,
            'enhanced_status' => $enhancedStatus,
            'raw_reply' => $rawReply !== null ? substr($rawReply, 0, 512) : null,
            'checked_at' => date('Y-m-d H:i:s', $checkedAt),
        ]);
    }

    public function getLastPassingCanaryTimestamp(string $providerFamily, string $probeIp): ?int
    {
        $ts = DB::table('ev_canary_runs')
            ->where('provider_family', $providerFamily)
            ->where('probe_ip', $probeIp)
            ->where('passed', true)
            ->max('checked_at');

        return $ts ? strtotime((string) $ts) : null;
    }

    public function isBreakerOpen(string $providerFamily, string $probeIp, int $nowTimestamp): bool
    {
        $until = Cache::get('ev:breaker:' . $providerFamily . ':' . $probeIp);
        return is_int($until) && $until > $nowTimestamp;
    }

    public function openBreaker(string $providerFamily, string $probeIp, int $untilTimestamp, string $reason): void
    {
        $ttl = max(60, $untilTimestamp - time());
        Cache::put('ev:breaker:' . $providerFamily . ':' . $probeIp, $untilTimestamp, $ttl);
    }

    public function getAccountEmailVersion(string $accountId): int
    {
        return (int) Cache::get('ev:acct_ver:' . $accountId, 1);
    }

    public function setAccountEmailVersion(string $accountId, int $version): void
    {
        Cache::put('ev:acct_ver:' . $accountId, $version, 86400 * 30);
    }

    public function incrementAccountEmailVersion(string $accountId): int
    {
        $key = 'ev:acct_ver:' . $accountId;
        // Bug #14: Initialize atomically with add() before atomic increment()
        Cache::add($key, 1, 86400 * 30);
        return (int) Cache::increment($key);
    }

    public function incrementHourlyUncertainCount(string $workflow, int $bucketHourTimestamp): int
    {
        $key = 'ev:hr_uncertain:' . $workflow . ':' . $bucketHourTimestamp;
        return (int) Cache::increment($key);
    }

    public function incrementHourlyTotalCount(string $workflow, int $bucketHourTimestamp): int
    {
        $key = 'ev:hr_total:' . $workflow . ':' . $bucketHourTimestamp;
        return (int) Cache::increment($key);
    }

    public function getHourlyUncertainShare(string $workflow, int $bucketHourTimestamp): float
    {
        $total = (int) Cache::get('ev:hr_total:' . $workflow . ':' . $bucketHourTimestamp, 0);
        if ($total === 0) {
            return 0.0;
        }
        $uncertain = (int) Cache::get('ev:hr_uncertain:' . $workflow . ':' . $bucketHourTimestamp, 0);
        return $uncertain / $total;
    }

    public function eraseMailboxData(array $exactKeys, array $normalizedKeys, bool $keepTombstone): int
    {
        $count = 0;
        if (count($exactKeys) > 0) {
            if ($keepTombstone) {
                $count += DB::table('ev_mailbox_memory')
                    ->whereIn('exact_key', $exactKeys)
                    ->whereNotNull('suppressed_until')
                    ->update([
                        'normalized_key' => '',
                        'domain' => '',
                        'is_tombstone' => true,
                        'updated_at' => date('Y-m-d H:i:s'),
                    ]);
                $count += DB::table('ev_mailbox_memory')
                    ->whereIn('exact_key', $exactKeys)
                    ->whereNull('suppressed_until')
                    ->delete();
            } else {
                $count += DB::table('ev_mailbox_memory')->whereIn('exact_key', $exactKeys)->delete();
            }

            DB::table('ev_evidence_records')
                ->whereIn('exact_key', $exactKeys)
                ->orWhereIn('normalized_key', $normalizedKeys)
                ->delete();

            DB::table('ev_assessments')
                ->whereIn('exact_key', $exactKeys)
                ->orWhereIn('normalized_key', $normalizedKeys)
                ->delete();

            // Bug #10: Erase webhook events & raw_payloads belonging to the erased mailbox
            DB::table('ev_webhook_events')
                ->whereIn('exact_key', $exactKeys)
                ->delete();
        }
        return $count;
    }

    public function pruneExpired(int $evidenceBeforeTs, int $assessmentsBeforeTs): array
    {
        $evDeleted = DB::table('ev_evidence_records')
            ->where('observed_at', '<', date('Y-m-d H:i:s', $evidenceBeforeTs))
            ->delete();

        $assDeleted = DB::table('ev_assessments')
            ->where('created_at', '<', date('Y-m-d H:i:s', $assessmentsBeforeTs))
            ->delete();

        $whDeleted = DB::table('ev_webhook_events')
            ->where('created_at', '<', date('Y-m-d H:i:s', $evidenceBeforeTs))
            ->delete();

        return [
            'evidence_pruned' => $evDeleted,
            'assessments_pruned' => $assDeleted,
            'webhooks_pruned' => $whDeleted,
        ];
    }

    public function getBaselineReportStats(): array
    {
        $total = DB::table('ev_assessments')->count();
        $states = DB::table('ev_assessments')
            ->selectRaw('existence_state, COUNT(*) as cnt')
            ->groupBy('existence_state')
            ->pluck('cnt', 'existence_state')
            ->all();

        $humanConfirmed = DB::table('ev_mailbox_memory')
            ->whereNotNull('human_confirmed_at')
            ->count();

        $mailbox51x = DB::table('ev_evidence_records')
            ->whereIn('evidence_class', ['MAILBOX_NONEXISTENT', 'MAILBOX_NONEXISTENT_DBEB', 'MAILBOX_NONEXISTENT_WEAK'])
            ->where('is_voided', false)
            ->where('is_suspect_storm', false)
            ->count();

        return [
            'total_assessments' => $total,
            'by_state' => $states,
            'human_confirmed_positives' => $humanConfirmed,
            'mailbox_level_51x_events' => $mailbox51x,
            'webhooks_processed' => DB::table('ev_webhook_events')->count(),
        ];
    }

    private function ts(?int $timestamp): ?string
    {
        return $timestamp !== null ? date('Y-m-d H:i:s', $timestamp) : null;
    }
}
