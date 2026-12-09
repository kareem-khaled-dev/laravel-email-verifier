<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Classification;

use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;

/**
 * Domain-level 5.1.1 storm detector (resolves R01).
 * Flags sudden domain-wide nonexistence spikes or known-good address bounces
 * as SUSPECT_DOMAIN_OUTAGE so genuine users are not mass-suppressed.
 */
final class DomainStormDetector
{
    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private VerificationStoreInterface $store,
        private array $config
    ) {
    }

    public function recordNonexistenceAndCheckStorm(
        string $domain,
        bool $wasRecentlyDelivered,
        int $nowTimestamp
    ): bool {
        if (!((bool) ($this->config['enabled'] ?? true))) {
            return false;
        }

        $bucketHour = $nowTimestamp - ($nowTimestamp % 3600);
        $this->store->incrementDomainMetric($domain, $bucketHour, 'nonexistent_count', 1);

        if ($wasRecentlyDelivered) {
            $this->store->incrementDomainMetric($domain, $bucketHour, 'known_good_nonexistent_count', 1);
        }

        return $this->isStormActive($domain, $nowTimestamp, true);
    }

    public function isStormActive(string $domain, int $nowTimestamp, bool $markIfTriggered = false): bool
    {
        if (!((bool) ($this->config['enabled'] ?? true))) {
            return false;
        }

        $windowMinutes = (int) ($this->config['window_minutes'] ?? 60);
        $stats = $this->store->getDomainStormWindowStats($domain, $windowMinutes, $nowTimestamp);

        if ($stats['storm_active']) {
            return true;
        }

        $knownGoodThreshold = (int) ($this->config['known_good_hit_threshold'] ?? 2);
        if ($stats['known_good_nonexistent'] >= $knownGoodThreshold) {
            if ($markIfTriggered) {
                $this->store->markDomainStormActive($domain, $nowTimestamp - ($nowTimestamp % 3600), true);
            }
            return true;
        }

        $minEvents = (int) ($this->config['min_events_in_window'] ?? 5);
        $multiplier = (float) ($this->config['rate_multiplier_threshold'] ?? 3.0);

        if ($stats['nonexistent'] >= $minEvents && $stats['sent'] > 0) {
            $currentRate = $stats['nonexistent'] / $stats['sent'];
            $baseline = max(0.01, (float) $stats['baseline_rate']);
            if ($currentRate >= ($baseline * $multiplier)) {
                if ($markIfTriggered) {
                    $this->store->markDomainStormActive($domain, $nowTimestamp - ($nowTimestamp % 3600), true);
                }
                return true;
            }
        }

        return false;
    }
}
