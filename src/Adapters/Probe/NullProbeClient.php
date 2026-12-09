<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Adapters\Probe;

use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\ProbeResult;

/**
 * Default Zero-SMTP probe client (safe out of the box when port 25 is blocked or Stage 3 is disabled).
 */
final class NullProbeClient implements ProbeClientInterface
{
    public function isEnabled(): bool
    {
        return false;
    }

    public function probe(
        CanonicalEmail $email,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): ProbeResult {
        return new ProbeResult(connected: false, errorReason: 'ZERO_SMTP_MODE');
    }

    public function probeCatchAll(
        string $domainAscii,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null
    ): ProbeResult {
        return new ProbeResult(connected: false, errorReason: 'ZERO_SMTP_MODE');
    }

    public function probeCanary(
        string $canaryEmail,
        string $providerFamily,
        array $mxRecords,
        ?string $probeIp = null
    ): ProbeResult {
        return new ProbeResult(connected: false, errorReason: 'ZERO_SMTP_MODE');
    }
}
