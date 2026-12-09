<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class DnsLookupResult
{
    public const STATUS_ROUTABLE_MX = 'ROUTABLE_MX';
    public const STATUS_IMPLICIT_A = 'IMPLICIT_A';
    public const STATUS_NULL_MX = 'NULL_MX';
    public const STATUS_PRIVATE_MX = 'PRIVATE_MX';
    public const STATUS_NXDOMAIN_AUTHORITATIVE = 'NXDOMAIN_AUTHORITATIVE';
    public const STATUS_NXDOMAIN_RECURSIVE_UNCONFIRMED = 'NXDOMAIN_RECURSIVE_UNCONFIRMED';
    public const STATUS_NONSTANDARD_DNS = 'NONSTANDARD_DNS';
    public const STATUS_TRANSIENT_FAILURE = 'TRANSIENT_FAILURE';
    public const STATUS_DEADLINE_EXCEEDED = 'DEADLINE_EXCEEDED';

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    public function __construct(
        public string $status,
        public array $mxRecords = [],
        public ?int $ttlSeconds = null,
        public ?string $detail = null
    ) {
    }
}
