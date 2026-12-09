<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Support;

/**
 * Strips account-specific identifiers from shared singleflight cache payloads
 * and re-scopes them exclusively to the requesting account/version (resolves Bug #9).
 */
final class PendingDecisionScoper
{
    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public static function stripAccountFields(array $payload): array
    {
        unset($payload['account_id'], $payload['email_version']);
        return $payload;
    }

    /**
     * @param array<string, mixed> $sharedPayload
     * @return array<string, mixed>
     */
    public static function scopeToAccount(array $sharedPayload, string $accountId, int $emailVersion): array
    {
        $scoped = self::stripAccountFields($sharedPayload);
        $scoped['account_id'] = $accountId;
        $scoped['email_version'] = $emailVersion;
        return $scoped;
    }
}
