<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Contracts;

use THorizons\EmailVerifier\Data\ReplyClassification;

interface ReplyClassifierInterface
{
    public function classify(
        string $providerFamily,
        ?int $basicCode,
        ?string $enhancedCode,
        ?string $rawText
    ): ReplyClassification;

    public function version(): string;
}
