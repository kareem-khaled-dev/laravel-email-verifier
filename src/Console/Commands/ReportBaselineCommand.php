<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Console\Commands;

use Illuminate\Console\Command;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;

/**
 * Phase 0 baseline bounce-cause breakdown & Stage 3 Go/No-Go report (resolves R17, R20).
 */
final class ReportBaselineCommand extends Command
{
    protected $signature = 'email-verifier:report-baseline';
    protected $description = 'Display Phase 0 bounce-cause breakdown, human-confirmed sample sizing, and Stage 3 Go/No-Go readiness.';

    public function handle(VerificationStoreInterface $store): int
    {
        $stats = $store->getBaselineReportStats();
        $targetSamples = (int) config('email-verifier.calibration.target_sample_size_per_segment', 3000);
        $positives = (int) ($stats['human_confirmed_positives'] ?? 0);

        $this->info('=== Email Verifier Phase 0 Baseline Report ===');
        $this->line('Total assessments:         ' . (int) ($stats['total_assessments'] ?? 0));
        $this->line('Webhooks processed:        ' . (int) ($stats['webhooks_processed'] ?? 0));
        $this->line("Human-confirmed positives: {$positives} / {$targetSamples} (Rule-of-Three target for <0.1% FRR @ 95% CI)");

        $byState = (array) ($stats['by_state'] ?? []);
        if (count($byState) > 0) {
            $rows = [];
            foreach ($byState as $state => $count) {
                $rows[] = [$state, $count];
            }
            $this->table(['Existence State', 'Count'], $rows);
        }

        if ($positives < $targetSamples) {
            $this->warn('Stage 3 Go/No-Go: NOT READY — continue collecting Phase 0 baseline samples.');
        } else {
            $this->info('Stage 3 Go/No-Go: Sample size reached. Evaluate marginal 5.1.x bounce share before enabling Stage 3.');
        }

        return self::SUCCESS;
    }
}
