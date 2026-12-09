<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Support;

/**
 * Post-resolution SSRF IP guard blocking loopback, private, link-local,
 * cloud metadata, CGNAT, multicast, and reserved ranges.
 */
final class IpSafetyGuard
{
    /** @var string[] */
    private const BLOCKED_V4_CIDRS = [
        '0.0.0.0/8',
        '10.0.0.0/8',
        '100.64.0.0/10',     // Carrier-grade NAT (RFC 6598)
        '127.0.0.0/8',       // Loopback
        '169.254.0.0/16',    // Link-local & cloud metadata (169.254.169.254)
        '172.16.0.0/12',     // Private (RFC 1918)
        '192.0.0.0/24',      // IETF Protocol Assignments
        '192.0.2.0/24',      // TEST-NET-1
        '192.168.0.0/16',    // Private (RFC 1918)
        '198.18.0.0/15',     // Benchmarking
        '198.51.100.0/24',   // TEST-NET-2
        '203.0.113.0/24',    // TEST-NET-3
        '224.0.0.0/4',       // Multicast
        '240.0.0.0/4',       // Reserved
    ];

    public static function isPublicRoutableIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) !== false) {
            foreach (self::BLOCKED_V4_CIDRS as $cidr) {
                if (self::ipv4InCidr($ip, $cidr)) {
                    return false;
                }
            }
            return true;
        }

        if (filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6) !== false) {
            return filter_var(
                $ip,
                FILTER_VALIDATE_IP,
                FILTER_FLAG_IPV6 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE
            ) !== false;
        }

        return false;
    }

    public static function isPrivateOrReservedIp(string $ip): bool
    {
        if (filter_var($ip, FILTER_VALIDATE_IP) === false) {
            return false;
        }

        return !self::isPublicRoutableIp($ip);
    }

    private static function ipv4InCidr(string $ip, string $cidr): bool
    {
        [$subnet, $bits] = explode('/', $cidr, 2);
        $ipLong = ip2long($ip);
        $subnetLong = ip2long($subnet);
        if ($ipLong === false || $subnetLong === false) {
            return false;
        }

        $mask = (int) $bits === 0 ? 0 : (~0 << (32 - (int) $bits));
        return ($ipLong & $mask) === ($subnetLong & $mask);
    }
}
