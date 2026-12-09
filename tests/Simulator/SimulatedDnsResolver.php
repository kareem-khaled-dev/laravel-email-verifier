<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Simulator;

use THorizons\EmailVerifier\Contracts\DnsResolverInterface;
use THorizons\EmailVerifier\Data\DnsLookupResult;

final class SimulatedDnsResolver implements DnsResolverInterface
{
    /** @var array<string, DnsLookupResult> */
    private array $map = [];

    public function register(string $domain, DnsLookupResult $result): void
    {
        $this->map[strtolower($domain)] = $result;
    }

    public function resolve(string $domainAscii, int $deadlineMs): DnsLookupResult
    {
        $key = strtolower($domainAscii);
        if (isset($this->map[$key])) {
            return $this->map[$key];
        }

        return new DnsLookupResult(
            status: DnsLookupResult::STATUS_ROUTABLE_MX,
            mxRecords: [['host' => 'mx.' . $key, 'priority' => 10, 'ips' => ['93.184.216.34']]],
            ttlSeconds: 3600
        );
    }
}
