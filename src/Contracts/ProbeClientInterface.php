<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\ProbeResult;

interface ProbeClientInterface
{
    public function isEnabled(): bool;

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    public function probe(
        CanonicalEmail $email,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): ProbeResult;

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    public function probeCatchAll(
        string $domainAscii,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null
    ): ProbeResult;

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    public function probeCanary(
        string $canaryEmail,
        string $providerFamily,
        array $mxRecords,
        ?string $probeIp = null
    ): ProbeResult;
}
