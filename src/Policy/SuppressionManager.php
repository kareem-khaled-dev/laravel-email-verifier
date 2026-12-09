<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Policy;

use THorizons\EmailVerifier\Data\MailboxMemoryState;

/**
 * Multi-observation suppression accumulator, escalating TTLs, and repeated
 * 5.2.x impairment escalator (resolves R01, R15).
 */
final class SuppressionManager
{
    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private array $config
    ) {
    }

    /**
     * Records a nonexistence observation and determines whether the corroboration
     * gate for CONFIRMED_NONEXISTENT has been met.
     *
     * @return bool True when corroborated (>=2 observations separated by time or distinct paths).
     */
    public function applyNonexistenceObservation(
        MailboxMemoryState $memory,
        string $sourcePath,
        int $observedAt,
        bool $isSuspectStorm
    ): bool {
        if ($isSuspectStorm) {
            return false;
        }

        $minObs = (int) ($this->config['min_observations_for_confirmed'] ?? 2);
        $minSepSeconds = ((int) ($this->config['min_separation_minutes'] ?? 30)) * 60;

        $prevLast = $memory->lastNonexistentAt;
        $isNewPath = !in_array($sourcePath, $memory->nonexistentPaths, true);

        if ($memory->firstNonexistentAt === null) {
            $memory->firstNonexistentAt = $observedAt;
        }

        $memory->nonexistentObsCount++;
        $memory->lastNonexistentAt = max($observedAt, $memory->lastNonexistentAt ?? $observedAt);
        if ($isNewPath) {
            $memory->nonexistentPaths[] = $sourcePath;
        }
        $memory->reOptInRequired = true;

        $timeSeparated = $prevLast !== null && ($observedAt - $prevLast) >= $minSepSeconds;
        $multiPath = count($memory->nonexistentPaths) >= 2;

        if ($memory->nonexistentObsCount >= $minObs && ($timeSeparated || $multiPath)) {
            // Bug #4: If the mailbox is ALREADY within an active suppression window, do NOT
            // escalate TTL or bump escalationLevel on a rapid burst of bounces.
            if ($memory->suppressedUntil !== null && $observedAt < $memory->suppressedUntil) {
                return true;
            }

            $ttls = (array) ($this->config['escalating_suppression_hours'] ?? [72, 336, 2160]);
            $idx = min($memory->escalationLevel, max(0, count($ttls) - 1));
            $ttlHours = (int) ($ttls[$idx] ?? 72);

            $memory->suppressedUntil = $observedAt + ($ttlHours * 3600);
            $memory->escalationLevel = min($memory->escalationLevel + 1, count($ttls));
            // Bug #6: A corroborated hard bounce supersedes any prior OIDC assertion
            $memory->oidcVerifiedUntil = null;
            return true;
        }

        return false;
    }

    /**
     * Records a 5.2.1 (disabled) or 5.2.2 (full) impairment and escalates to temporary
     * suppression after repeated failures over N days (resolves R15).
     */
    public function applyImpairedObservation(MailboxMemoryState $memory, int $observedAt): bool
    {
        $impCfg = (array) ($this->config['impaired_escalation'] ?? []);
        $maxFailures = (int) ($impCfg['max_52x_failures'] ?? 3);
        $windowSeconds = ((int) ($impCfg['window_days'] ?? 14)) * 86400;
        $suppressHours = (int) ($impCfg['temporary_suppression_hours'] ?? 168);

        if ($memory->firstImpairedAt === null || ($observedAt - $memory->firstImpairedAt) > $windowSeconds) {
            $memory->firstImpairedAt = $observedAt;
            $memory->impairedCount = 1;
        } else {
            $memory->impairedCount++;
        }
        $memory->lastImpairedAt = $observedAt;

        if ($memory->impairedCount >= $maxFailures) {
            // Bug #7: Keep 5.2.x impairment suppression strictly separate from nonexistence suppression.
            $memory->impairedSuppressedUntil = $observedAt + ($suppressHours * 3600);
            return true;
        }

        return false;
    }

    public function applyDeliveredObservation(MailboxMemoryState $memory, int $eventTimestamp): void
    {
        $memory->lastDeliveredAt = max($eventTimestamp, $memory->lastDeliveredAt ?? $eventTimestamp);

        // Bug #6: When remote MTA confirms delivery AFTER a previous bounce, clear stale bounce
        // timestamps and escalation level so future spans and re-subscribed users start clean.
        if ($memory->lastNonexistentAt === null || $eventTimestamp >= $memory->lastNonexistentAt) {
            $memory->suppressedUntil = null;
            $memory->nonexistentObsCount = 0;
            $memory->nonexistentPaths = [];
            $memory->firstNonexistentAt = null;
            $memory->lastNonexistentAt = null;
            $memory->escalationLevel = 0;
            $memory->impairedCount = 0;
            $memory->firstImpairedAt = null;
            $memory->lastImpairedAt = null;
            $memory->impairedSuppressedUntil = null;
            $memory->reOptInRequired = false;
        }
    }
}
