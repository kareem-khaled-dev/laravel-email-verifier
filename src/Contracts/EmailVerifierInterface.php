<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\VerificationDecision;

interface EmailVerifierInterface
{
    public function evaluateSync(
        string $email,
        string $workflow,
        ?string $accountId = null,
        int $emailVersion = 1,
        ?int $nowTimestamp = null
    ): VerificationDecision;

    public function evaluateAsync(
        string $email,
        string $workflow,
        ?string $accountId = null,
        int $emailVersion = 1,
        ?int $nowTimestamp = null,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): VerificationDecision;

    /**
     * @param array<string, mixed> $claims
     */
    public function recordOidcAssertion(string $email, string $idp, array $claims, ?int $nowTimestamp = null): bool;

    /**
     * @param array<string, mixed> $telemetry
     */
    public function recordHumanConfirmation(string $email, ?string $accountId = null, array $telemetry = [], ?int $nowTimestamp = null): bool;

    public function requestUserOverride(string $email, ?string $accountId = null): void;
}
