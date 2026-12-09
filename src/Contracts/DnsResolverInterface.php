<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\DnsLookupResult;

interface DnsResolverInterface
{
    public function resolve(string $domainAscii, int $deadlineMs): DnsLookupResult;
}
