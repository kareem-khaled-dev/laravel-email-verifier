<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Console\Commands;

use Illuminate\Console\Command;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;

/**
 * GDPR retention cleanup command (resolves R24).
 */
final class PruneEvidenceCommand extends Command
{
    protected $signature = 'email-verifier:prune';
    protected $description = 'Prune expired raw evidence records and assessments according to GDPR retention config.';

    public function handle(VerificationStoreInterface $store): int
    {
        $now = time();
        $evDays = (int) config('email-verifier.retention.raw_evidence_days', 90);
        $assDays = (int) config('email-verifier.retention.assessments_days', 180);

        $result = $store->pruneExpired(
            $now - ($evDays * 86400),
            $now - ($assDays * 86400)
        );

        $whPruned = (int) ($result['webhooks_pruned'] ?? 0);
        $this->info("Pruned {$result['evidence_pruned']} evidence records, {$result['assessments_pruned']} assessments, and {$whPruned} webhook events.");
        return self::SUCCESS;
    }
}
