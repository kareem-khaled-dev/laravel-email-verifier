<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class MailboxMemoryState
{
    /**
     * @param string[] $nonexistentPaths
     */
    public function __construct(
        public string $exactKey,
        public string $normalizedKey,
        public string $domain,
        public int $nonexistentObsCount = 0,
        public array $nonexistentPaths = [],
        public ?int $firstNonexistentAt = null,
        public ?int $lastNonexistentAt = null,
        public ?int $lastDeliveredAt = null,
        public ?int $humanConfirmedAt = null,
        public ?int $oidcVerifiedUntil = null,
        public int $impairedCount = 0,
        public ?int $firstImpairedAt = null,
        public ?int $lastImpairedAt = null,
        public ?int $impairedSuppressedUntil = null,
        public int $escalationLevel = 0,
        public ?int $suppressedUntil = null,
        public bool $reOptInRequired = false,
        public bool $isTombstone = false
    ) {
    }
}
