<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Attributes;

use Attribute;

#[Attribute(Attribute::TARGET_CLASS)]
final class VerificationWorkflow
{
    public function __construct(
        public string $workflow
    ) {
    }
}
