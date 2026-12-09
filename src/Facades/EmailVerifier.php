<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Facades;

use Illuminate\Support\Facades\Facade;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Data\VerificationDecision;

/**
 * @method static VerificationDecision evaluateSync(string $email, string $workflow, ?string $accountId = null, int $emailVersion = 1, ?int $nowTimestamp = null)
 * @method static VerificationDecision evaluateAsync(string $email, string $workflow, ?string $accountId = null, int $emailVersion = 1, ?int $nowTimestamp = null, ?string $pinnedProbeIp = null, ?string $pinnedMailFrom = null)
 * @method static bool recordOidcAssertion(string $email, string $idp, array $claims, ?int $nowTimestamp = null)
 * @method static bool recordHumanConfirmation(string $email, ?string $accountId = null, array $telemetry = [], ?int $nowTimestamp = null)
 * @method static void requestUserOverride(string $email, ?string $accountId = null)
 *
 * @see \THorizons\EmailVerifier\EmailVerifierManager
 */
final class EmailVerifier extends Facade
{
    protected static function getFacadeAccessor(): string
    {
        return EmailVerifierInterface::class;
    }
}
