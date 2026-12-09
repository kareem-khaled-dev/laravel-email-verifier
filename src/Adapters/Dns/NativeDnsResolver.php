<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Adapters\Dns;

use THorizons\EmailVerifier\Contracts\DnsResolverInterface;
use THorizons\EmailVerifier\Data\DnsLookupResult;
use THorizons\EmailVerifier\Support\IpSafetyGuard;

/**
 * SSRF-hardened native PHP DNS resolver implementing Null MX (RFC 7505),
 * private-IP MX detection, implicit A/AAAA fallback, and safe transient-error
 * handling without RFC 8482-refused ANY queries (resolves R13, R21, Bugs #2 & #3).
 */
final class NativeDnsResolver implements DnsResolverInterface
{
    public function __construct(
        private bool $authoritativeNxdomainRequery = true,
        private int $positiveTtlSeconds = 3600,
        private int $nxdomainTtlSeconds = 1200
    ) {
    }

    public function resolve(string $domainAscii, int $deadlineMs): DnsLookupResult
    {
        $startedAt = microtime(true);

        if ($deadlineMs <= 0) {
            return new DnsLookupResult(DnsLookupResult::STATUS_DEADLINE_EXCEEDED);
        }

        $mxRaw = @dns_get_record($domainAscii, DNS_MX);

        if ($this->elapsedMs($startedAt) > $deadlineMs) {
            return new DnsLookupResult(DnsLookupResult::STATUS_DEADLINE_EXCEEDED);
        }

        if ($mxRaw === false) {
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_TRANSIENT_FAILURE,
                ttlSeconds: 60,
                detail: 'DNS_MX_LOOKUP_FAILED'
            );
        }

        if (is_array($mxRaw) && count($mxRaw) > 0) {
            // Check RFC 7505 Null MX: single record with priority 0 and target "." or ""
            if (count($mxRaw) === 1) {
                $target = trim((string) ($mxRaw[0]['target'] ?? ''));
                $pri = (int) ($mxRaw[0]['pri'] ?? -1);
                if ($pri === 0 && ($target === '' || $target === '.')) {
                    return new DnsLookupResult(
                        status: DnsLookupResult::STATUS_NULL_MX,
                        ttlSeconds: (int) ($mxRaw[0]['ttl'] ?? $this->positiveTtlSeconds),
                        detail: 'RFC7505_NULL_MX'
                    );
                }
            }

            usort($mxRaw, static fn (array $a, array $b): int => ((int) ($a['pri'] ?? 0)) <=> ((int) ($b['pri'] ?? 0)));

            $routable = [];
            $sawPrivateOnly = false;
            $sawNonStandard = false;
            $sawTransientHostLookupError = false;
            $minTtl = $this->positiveTtlSeconds;

            foreach ($mxRaw as $row) {
                if ($this->elapsedMs($startedAt) > $deadlineMs) {
                    return new DnsLookupResult(DnsLookupResult::STATUS_DEADLINE_EXCEEDED);
                }

                $host = rtrim((string) ($row['target'] ?? ''), '.');
                $pri = (int) ($row['pri'] ?? 10);
                if (isset($row['ttl'])) {
                    $minTtl = min($minTtl, max(300, (int) $row['ttl']));
                }

                if ($host === '') {
                    continue;
                }

                if (filter_var($host, FILTER_VALIDATE_IP) !== false) {
                    $sawNonStandard = true;
                    if (IpSafetyGuard::isPublicRoutableIp($host)) {
                        $routable[] = ['host' => $host, 'priority' => $pri, 'ips' => [$host]];
                    } else {
                        $sawPrivateOnly = true;
                    }
                    continue;
                }

                $ipResult = $this->resolveHostIps($host);
                if ($ipResult['transient_error']) {
                    $sawTransientHostLookupError = true;
                    continue;
                }

                $publicIps = [];
                $privateIps = [];
                foreach ($ipResult['ips'] as $ip) {
                    if (IpSafetyGuard::isPublicRoutableIp($ip)) {
                        $publicIps[] = $ip;
                    } else {
                        $privateIps[] = $ip;
                    }
                }

                if (count($publicIps) > 0) {
                    $routable[] = ['host' => $host, 'priority' => $pri, 'ips' => $publicIps];
                } elseif (count($privateIps) > 0) {
                    $sawPrivateOnly = true;
                }
            }

            if (count($routable) > 0) {
                return new DnsLookupResult(
                    status: DnsLookupResult::STATUS_ROUTABLE_MX,
                    mxRecords: $routable,
                    ttlSeconds: $minTtl
                );
            }

            if ($sawTransientHostLookupError) {
                return new DnsLookupResult(
                    status: DnsLookupResult::STATUS_TRANSIENT_FAILURE,
                    ttlSeconds: 60,
                    detail: 'MX_HOST_RESOLUTION_TRANSIENT_FAILURE'
                );
            }

            if ($sawPrivateOnly) {
                return new DnsLookupResult(
                    status: DnsLookupResult::STATUS_PRIVATE_MX,
                    ttlSeconds: 3600,
                    detail: 'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP'
                );
            }

            if ($sawNonStandard) {
                return new DnsLookupResult(
                    status: DnsLookupResult::STATUS_NONSTANDARD_DNS,
                    ttlSeconds: 3600,
                    detail: 'NONSTANDARD_MX_CONFIGURATION'
                );
            }

            // MX records were advertised, but none resolved to an address right now:
            // treat as transient failure, NEVER fall through to NULL_MX or NXDOMAIN (Bug #2).
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_TRANSIENT_FAILURE,
                ttlSeconds: 60,
                detail: 'MX_HOSTS_UNRESOLVED'
            );
        }

        // No MX records: check RFC 5321 implicit A/AAAA fallback
        $ipResult = $this->resolveHostIps($domainAscii);
        if ($this->elapsedMs($startedAt) > $deadlineMs) {
            return new DnsLookupResult(DnsLookupResult::STATUS_DEADLINE_EXCEEDED);
        }

        if ($ipResult['transient_error']) {
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_TRANSIENT_FAILURE,
                ttlSeconds: 60,
                detail: 'DNS_ADDRESS_LOOKUP_FAILED'
            );
        }

        $publicIps = array_values(array_filter(
            $ipResult['ips'],
            static fn (string $ip): bool => IpSafetyGuard::isPublicRoutableIp($ip)
        ));
        if (count($publicIps) > 0) {
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_IMPLICIT_A,
                mxRecords: [['host' => $domainAscii, 'priority' => 0, 'ips' => $publicIps]],
                ttlSeconds: $this->positiveTtlSeconds
            );
        }

        if (count($ipResult['ips']) > 0) {
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_PRIVATE_MX,
                ttlSeconds: 3600,
                detail: 'IMPLICIT_A_PRIVATE_IP'
            );
        }

        // Check standard SOA/NS records (never ANY, which resolvers refuse per RFC 8482 — Bug #3)
        $soaNs = @dns_get_record($domainAscii, DNS_SOA | DNS_NS);
        if ($soaNs === false) {
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_TRANSIENT_FAILURE,
                ttlSeconds: 60,
                detail: 'DNS_SOA_NS_LOOKUP_FAILED'
            );
        }

        if (is_array($soaNs) && count($soaNs) > 0) {
            // Domain exists without MX or A/AAAA records; do NOT mislabel as explicit RFC 7505 Null MX
            return new DnsLookupResult(
                status: DnsLookupResult::STATUS_NONSTANDARD_DNS,
                ttlSeconds: $this->nxdomainTtlSeconds,
                detail: 'DOMAIN_EXISTS_WITHOUT_MAIL_RECORDS'
            );
        }

        // Native PHP dns_get_record() uses the system recursive stub resolver and does not
        // expose RCODE=3 (NXDOMAIN) vs NOERROR/NODATA or authoritative AA=1 flags.
        // Return NXDOMAIN_RECURSIVE_UNCONFIRMED so genuine domains are never falsely hard-blocked (Bug #3).
        return new DnsLookupResult(
            status: DnsLookupResult::STATUS_NXDOMAIN_RECURSIVE_UNCONFIRMED,
            ttlSeconds: $this->nxdomainTtlSeconds,
            detail: $this->authoritativeNxdomainRequery
                ? 'NATIVE_RESOLVER_CANNOT_PROVE_AUTHORITATIVE_NXDOMAIN'
                : 'UNCONFIRMED_NXDOMAIN'
        );
    }

    /**
     * @return array{ips: string[], transient_error: bool}
     */
    private function resolveHostIps(string $host): array
    {
        $ips = [];
        $aRecords = @dns_get_record($host, DNS_A);
        $aaaaRecords = @dns_get_record($host, DNS_AAAA);

        if ($aRecords === false && $aaaaRecords === false) {
            return ['ips' => [], 'transient_error' => true];
        }

        if (is_array($aRecords)) {
            foreach ($aRecords as $record) {
                if (isset($record['ip']) && is_string($record['ip'])) {
                    $ips[] = $record['ip'];
                }
            }
        }
        if (is_array($aaaaRecords)) {
            foreach ($aaaaRecords as $record) {
                if (isset($record['ipv6']) && is_string($record['ipv6'])) {
                    $ips[] = $record['ipv6'];
                }
            }
        }

        return ['ips' => array_values(array_unique($ips)), 'transient_error' => false];
    }

    private function elapsedMs(float $startedAt): float
    {
        return (microtime(true) - $startedAt) * 1000.0;
    }
}
