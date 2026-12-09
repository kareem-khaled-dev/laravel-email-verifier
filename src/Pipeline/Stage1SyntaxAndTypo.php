<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Pipeline;

use THorizons\EmailVerifier\Data\CanonicalEmail;

/**
 * Stage 1: RFC ∩ ESP syntax boundary, advisory provider hints, typo suggestions,
 * typosquat MX risk detection, disposable and role-address tagging (resolves R19, R22).
 */
final class Stage1SyntaxAndTypo
{
    /** @var string[] */
    private const ROLE_LOCAL_PARTS = [
        'admin', 'administrator', 'billing', 'contact', 'hello', 'help', 'info',
        'marketing', 'noreply', 'no-reply', 'postmaster', 'abuse', 'sales',
        'security', 'support', 'team', 'webmaster',
    ];

    /** @var string[] */
    private array $commonDomains;

    /** @var string[] */
    private array $typosquatDomains;

    /** @var string[] */
    private array $disposableDomains;

    /**
     * @param array<string, bool> $espSyntaxCapabilities
     * @param string[] $commonDomains
     * @param string[] $typosquatDomains
     * @param string[] $disposableDomains
     */
    public function __construct(
        private array $espSyntaxCapabilities,
        array $commonDomains = [],
        array $typosquatDomains = [],
        array $disposableDomains = []
    ) {
        $this->commonDomains = array_map('strtolower', $commonDomains);
        $this->typosquatDomains = array_map('strtolower', $typosquatDomains);
        $this->disposableDomains = array_map('strtolower', $disposableDomains);
    }

    /**
     * @return array{
     *   valid_rfc: bool,
     *   sendable_by_esp: bool,
     *   esp_rejection_reason: ?string,
     *   typo_suggestion: ?string,
     *   is_typosquat: bool,
     *   is_disposable: bool,
     *   is_role: bool,
     *   provider_warnings: string[]
     * }
     */
    public function inspect(CanonicalEmail $email): array
    {
        $local = $email->localPart;
        $domain = $email->domainAscii;

        $isQuotedLocal = strlen($local) >= 2 && str_starts_with($local, '"') && str_ends_with($local, '"');
        $validRfc = $this->isValidRfcEmail($local, $domain, $isQuotedLocal);
        $sendableByEsp = true;
        $espRejectionReason = null;

        if ($validRfc) {
            $allowQuoted = (bool) ($this->espSyntaxCapabilities['allow_quoted_local_part'] ?? false);
            $allowSmtpUtf8 = (bool) ($this->espSyntaxCapabilities['allow_smtputf8'] ?? true);

            if ($isQuotedLocal && !$allowQuoted) {
                $sendableByEsp = false;
                $espRejectionReason = 'ESP_UNSUPPORTED_QUOTED_LOCAL_PART';
            } elseif ($email->hasNonAsciiLocalPart && !$allowSmtpUtf8) {
                $sendableByEsp = false;
                $espRejectionReason = 'ESP_UNSUPPORTED_SMTPUTF8';
            }
        }

        $isTyposquat = in_array($domain, $this->typosquatDomains, true);
        $typoSuggestion = $this->suggestDomainTypo($domain);
        $isDisposable = in_array($domain, $this->disposableDomains, true);
        $isRole = in_array(strtolower($local), self::ROLE_LOCAL_PARTS, true);
        $providerWarnings = $this->collectProviderWarnings($local, $domain);

        return [
            'valid_rfc' => $validRfc,
            'sendable_by_esp' => $sendableByEsp,
            'esp_rejection_reason' => $espRejectionReason,
            'typo_suggestion' => $typoSuggestion !== null ? $local . '@' . $typoSuggestion : null,
            'is_typosquat' => $isTyposquat,
            'is_disposable' => $isDisposable,
            'is_role' => $isRole,
            'provider_warnings' => $providerWarnings,
        ];
    }

    private function isValidRfcEmail(string $local, string $domain, bool $isQuotedLocal): bool
    {
        if (strlen($local) === 0 || strlen($local) > 64 || strlen($domain) === 0 || strlen($domain) > 253) {
            return false;
        }
        if (strlen($local) + 1 + strlen($domain) > 254) {
            return false;
        }

        // Validate domain labels (ASCII / Punycode A-labels)
        if (!str_contains($domain, '.') || str_starts_with($domain, '.') || str_ends_with($domain, '.')) {
            return false;
        }
        $labels = explode('.', $domain);
        foreach ($labels as $label) {
            if (strlen($label) === 0 || strlen($label) > 63) {
                return false;
            }
            if (preg_match('/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i', $label) !== 1) {
                return false;
            }
        }
        $tld = $labels[count($labels) - 1];
        if (strlen($tld) < 2) {
            return false;
        }

        if ($isQuotedLocal) {
            $inner = substr($local, 1, -1);
            return preg_match('/^([\x20-\x21\x23-\x5B\x5D-\x7E]|\\\\[\x20-\x7E])*$/', $inner) === 1;
        }

        if (str_starts_with($local, '.') || str_ends_with($local, '.') || str_contains($local, '..')) {
            return false;
        }

        // Dot-atom local part (allowing UTF-8 bytes >= 0x80 for RFC 6531 SMTPUTF8)
        return preg_match('/^[a-zA-Z0-9.!#$%&\'*+\/=?^_`{|}~\x80-\xFF-]+$/', $local) === 1;
    }

    /** @var string[] Known typo TLDs (never confuse legitimate ccTLDs like .ca, .de, .co.uk) */
    private const TYPO_TLDS = ['con', 'cmo', 'cm', 'om', 'ocm', 'copm', 'comm', 'xom', 'vom', 'cim', 'nte', 'ogr', 'rog'];

    private function suggestDomainTypo(string $domain): ?string
    {
        if (in_array($domain, $this->commonDomains, true)) {
            return null;
        }

        $inputParts = $this->splitSldAndTld($domain);
        if ($inputParts === null) {
            return null;
        }
        [$inputSld, $inputTld] = $inputParts;

        // Short SLDs (<= 3 chars like qq.com, me.com, vk.com, o2.pl) produce false typo matches
        // under Levenshtein <= 2; never auto-suggest unless explicitly listed in typosquat-mx-domains.json.
        if (strlen($inputSld) <= 3 && !in_array($domain, $this->typosquatDomains, true)) {
            return null;
        }

        $bestMatch = null;
        $bestDistance = PHP_INT_MAX;

        foreach ($this->commonDomains as $candidate) {
            $candParts = $this->splitSldAndTld($candidate);
            if ($candParts === null) {
                continue;
            }
            [$candSld, $candTld] = $candParts;

            // Case A: Exact same SLD, different TLD -> only flag if input TLD is a known typo TLD
            // (never flag legitimate ccTLD variants like hotmail.ca or yahoo.co.uk — Bug #4).
            if ($inputSld === $candSld) {
                if (
                    $candTld === 'com'
                    && (in_array($inputTld, self::TYPO_TLDS, true) || in_array($domain, $this->typosquatDomains, true))
                ) {
                    return $candidate;
                }
                continue;
            }

            // Case B: Different SLD -> require exact same TLD and conservative SLD edit distance
            if ($inputTld !== $candTld) {
                continue;
            }

            if (strlen($candSld) <= 3) {
                continue;
            }

            $sldDist = $this->damerauLevenshtein1Or2($inputSld, $candSld);
            $maxAllowed = strlen($candSld) >= 6 ? 2 : 1;

            if ($sldDist > 0 && $sldDist <= $maxAllowed && $sldDist < $bestDistance) {
                $bestDistance = $sldDist;
                $bestMatch = $candidate;
            }
        }

        return $bestMatch;
    }

    /**
     * @return array{0: string, 1: string}|null [sld, tld]
     */
    private function splitSldAndTld(string $domain): ?array
    {
        $labels = explode('.', $domain);
        $count = count($labels);
        if ($count < 2) {
            return null;
        }

        // Handle common 2-part public suffixes like .co.uk, .com.au, .co.jp
        if (
            $count >= 3
            && strlen($labels[$count - 1]) === 2
            && in_array($labels[$count - 2], ['co', 'com', 'org', 'net', 'ac', 'gov'], true)
        ) {
            return [$labels[$count - 3], $labels[$count - 2] . '.' . $labels[$count - 1]];
        }

        return [$labels[$count - 2], $labels[$count - 1]];
    }

    private function damerauLevenshtein1Or2(string $a, string $b): int
    {
        $dist = levenshtein($a, $b);
        if ($dist <= 1) {
            return $dist;
        }
        // Check single adjacent transposition (e.g., gamil -> gmail, hotmial -> hotmail)
        if ($dist === 2 && strlen($a) === strlen($b)) {
            $diffs = [];
            $len = strlen($a);
            for ($i = 0; $i < $len; $i++) {
                if ($a[$i] !== $b[$i]) {
                    $diffs[] = $i;
                }
            }
            if (
                count($diffs) === 2
                && ($diffs[1] === $diffs[0] + 1)
                && $a[$diffs[0]] === $b[$diffs[1]]
                && $a[$diffs[1]] === $b[$diffs[0]]
            ) {
                return 1;
            }
        }
        return $dist;
    }

    /**
     * Provider-specific rules emit advisory warnings ONLY, never hard rejections (R22).
     *
     * @return string[]
     */
    private function collectProviderWarnings(string $local, string $domain): array
    {
        $warnings = [];
        if ($domain === 'gmail.com') {
            $base = explode('+', $local, 2)[0];
            $noDots = str_replace('.', '', $base);
            if (strlen($noDots) < 6 || strlen($noDots) > 30) {
                $warnings[] = 'GMAIL_ADVISORY_LENGTH_RULE';
            }
        }
        return $warnings;
    }
}
