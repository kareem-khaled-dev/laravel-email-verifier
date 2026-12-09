<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

/**
 * Dual-key versioned canonical email representation (resolves R23).
 */
final class CanonicalEmail
{
    /**
     * @param string[] $exactLookupKeys All active pepper-versioned exact keys for reads.
     * @param string[] $normalizedLookupKeys All active pepper-versioned normalized keys for analytics.
     */
    public function __construct(
        public string $raw,
        public string $localPart,
        public string $domainAscii,
        public string $domainUnicode,
        public string $exactKey,
        public string $normalizedKey,
        public array $exactLookupKeys = [],
        public array $normalizedLookupKeys = [],
        public bool $hasNonAsciiLocalPart = false,
        public bool $hasMixedScriptConfusable = false
    ) {
    }
}
