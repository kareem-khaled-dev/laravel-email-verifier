<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Support;

use THorizons\EmailVerifier\Data\CanonicalEmail;

/**
 * Canonicalizes email addresses using UTS #46 IDNA rules and generates
 * versioned dual HMAC-SHA256 keys (exact + normalized) with pepper rotation
 * support (resolves R22, R23).
 */
final class EmailCanonicalizer
{
    /**
     * @param array<string, string> $peppers Map of version => secret pepper.
     */
    public function __construct(
        private string $currentVersion,
        private array $peppers
    ) {
        if (!isset($this->peppers[$this->currentVersion])) {
            $this->peppers[$this->currentVersion] = 'default-dev-pepper';
        }
    }

    public function canonicalize(string $rawEmail): ?CanonicalEmail
    {
        $trimmed = trim($rawEmail);
        $atPos = strrpos($trimmed, '@');

        if ($atPos === false || $atPos === 0 || $atPos === strlen($trimmed) - 1) {
            return null;
        }

        $localPart = substr($trimmed, 0, $atPos);
        $domainRaw = substr($trimmed, $atPos + 1);
        $domainUnicode = function_exists('mb_strtolower')
            ? mb_strtolower($domainRaw, 'UTF-8')
            : strtolower($domainRaw);

        $hasMixedScript = $this->detectMixedScriptConfusable($domainUnicode);
        $domainAscii = $this->toAsciiDomain($domainUnicode);

        if ($domainAscii === null || $domainAscii === '') {
            return null;
        }

        $domainAscii = strtolower($domainAscii);
        $hasNonAsciiLocal = preg_match('/[^\x00-\x7F]/', $localPart) === 1;

        $exactCanonical = $localPart . '@' . $domainAscii;
        $normalizedLocal = function_exists('mb_strtolower')
            ? mb_strtolower($localPart, 'UTF-8')
            : strtolower($localPart);
        $normalizedCanonical = $normalizedLocal . '@' . $domainAscii;

        $exactKey = $this->hash($this->currentVersion, $exactCanonical);
        $normalizedKey = $this->hash($this->currentVersion, $normalizedCanonical);

        $exactLookupKeys = [];
        $normalizedLookupKeys = [];
        foreach (array_keys($this->peppers) as $version) {
            $exactLookupKeys[] = $this->hash((string) $version, $exactCanonical);
            $normalizedLookupKeys[] = $this->hash((string) $version, $normalizedCanonical);
        }

        return new CanonicalEmail(
            raw: $trimmed,
            localPart: $localPart,
            domainAscii: $domainAscii,
            domainUnicode: $domainUnicode,
            exactKey: $exactKey,
            normalizedKey: $normalizedKey,
            exactLookupKeys: array_values(array_unique($exactLookupKeys)),
            normalizedLookupKeys: array_values(array_unique($normalizedLookupKeys)),
            hasNonAsciiLocalPart: $hasNonAsciiLocal,
            hasMixedScriptConfusable: $hasMixedScript
        );
    }

    private function hash(string $version, string $value): string
    {
        $pepper = (string) ($this->peppers[$version] ?? '');
        return $version . ':' . hash_hmac('sha256', $value, $pepper);
    }

    private function toAsciiDomain(string $domain): ?string
    {
        if (preg_match('/[^\x00-\x7F]/', $domain) !== 1) {
            return $domain;
        }

        if (function_exists('idn_to_ascii')) {
            $variant = defined('INTL_IDNA_VARIANT_UTS46') ? INTL_IDNA_VARIANT_UTS46 : 1;
            $ascii = @idn_to_ascii($domain, IDNA_DEFAULT, $variant);
            if (is_string($ascii) && $ascii !== '') {
                return $ascii;
            }
            return null;
        }

        return null;
    }

    private function detectMixedScriptConfusable(string $domain): bool
    {
        $hasLatin = preg_match('/\p{Latin}/u', $domain) === 1;
        $hasCyrillic = preg_match('/\p{Cyrillic}/u', $domain) === 1;
        $hasGreek = preg_match('/\p{Greek}/u', $domain) === 1;

        $scripts = (int) $hasLatin + (int) $hasCyrillic + (int) $hasGreek;
        return $scripts > 1;
    }
}
