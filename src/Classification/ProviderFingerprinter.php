<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Classification;

/**
 * Infers mail provider or security gateway family from domain and MX host patterns.
 */
final class ProviderFingerprinter
{
    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    public function fingerprint(string $domainAscii, array $mxRecords = []): string
    {
        $domain = strtolower($domainAscii);

        if ($domain === 'privaterelay.appleid.com') {
            return 'apple_private_relay';
        }
        if ($domain === 'gmail.com' || $domain === 'googlemail.com') {
            return 'gmail';
        }
        if (in_array($domain, ['outlook.com', 'hotmail.com', 'live.com', 'msn.com'], true)) {
            return 'outlook';
        }
        if (in_array($domain, ['yahoo.com', 'ymail.com', 'aol.com'], true)) {
            return 'yahoo';
        }

        foreach ($mxRecords as $mx) {
            $host = strtolower($mx['host'] ?? '');
            if (str_contains($host, 'pphosted.com') || str_contains($host, 'proofpoint.com')) {
                return 'proofpoint';
            }
            if (str_contains($host, 'mimecast.com')) {
                return 'mimecast';
            }
            if (str_contains($host, 'barracudanetworks.com')) {
                return 'barracuda';
            }
            if (str_contains($host, 'protection.outlook.com')) {
                return 'microsoft_365';
            }
            if (str_contains($host, 'google.com') || str_contains($host, 'googlemail.com')) {
                return 'google_workspace';
            }
            if (str_contains($host, 'yahoodns.net')) {
                return 'yahoo';
            }
            if (str_contains($host, 'zoho.com') || str_contains($host, 'zoho.eu')) {
                return 'zoho';
            }
            if (str_contains($host, 'protonmail.ch')) {
                return 'proton';
            }
        }

        return 'custom';
    }
}
