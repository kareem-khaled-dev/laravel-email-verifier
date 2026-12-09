<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\NormalizedEspEvent;

interface EspAdapterInterface
{
    public function name(): string;

    /**
     * @param array<string, string|string[]> $headers
     */
    public function verifySignature(string $rawBody, array $headers): bool;

    /**
     * @param array<string, mixed> $payload
     */
    public function parseEvent(string $rawBody, array $payload = []): NormalizedEspEvent;

    public function removeFromSuppressionList(string $email): bool;
}
