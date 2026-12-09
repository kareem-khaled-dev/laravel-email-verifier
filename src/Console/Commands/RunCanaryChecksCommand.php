<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Console\Commands;

use Illuminate\Console\Command;
use THorizons\EmailVerifier\Contracts\DnsResolverInterface;
use THorizons\EmailVerifier\Policy\CanaryHealthService;

/**
 * Scheduled Stage 3 positive-control canary runner (resolves R02 & Bug #7).
 */
final class RunCanaryChecksCommand extends Command
{
    protected $signature = 'email-verifier:canary-check {--probe-ip= : Override probe egress IP key}';
    protected $description = 'Run positive-control canary probes for configured providers, tripping breakers and rolling back voided suppressions on failure.';

    public function handle(CanaryHealthService $canaryService, DnsResolverInterface $dns): int
    {
        $canaries = (array) config('email-verifier.probe.canaries', []);
        if (count($canaries) === 0) {
            $this->info('No Stage 3 canaries configured in email-verifier.probe.canaries.');
            return self::SUCCESS;
        }

        $optIp = $this->option('probe-ip');
        $probeIp = is_string($optIp) && $optIp !== ''
            ? $optIp
            : (string) config('email-verifier.probe.egress_ip', 'default');

        $failures = 0;
        foreach ($canaries as $providerFamily => $canaryEmail) {
            $canaryEmail = trim((string) $canaryEmail);
            $atPos = strrpos($canaryEmail, '@');
            if ($atPos === false) {
                continue;
            }
            $domain = substr($canaryEmail, $atPos + 1);
            $dnsRes = $dns->resolve($domain, 3000);
            if (count($dnsRes->mxRecords) === 0) {
                $this->warn("Canary [{$providerFamily}] skipped: no routable MX for {$domain}.");
                continue;
            }

            $res = $canaryService->runCanary(
                canaryId: 'cfg_' . $providerFamily,
                canaryEmail: $canaryEmail,
                providerFamily: (string) $providerFamily,
                mxRecords: $dnsRes->mxRecords,
                probeIp: $probeIp
            );

            if ($res['passed']) {
                $this->info("[PASS] Canary {$providerFamily} ({$probeIp})");
            } else {
                $failures++;
                $this->error("[FAIL] Canary {$providerFamily} ({$probeIp}) — breaker tripped, voided {$res['voided_negatives']} evidence rows, rolled back {$res['rolled_back_mailboxes']} mailbox suppressions.");
            }
        }

        return $failures > 0 ? self::FAILURE : self::SUCCESS;
    }
}
