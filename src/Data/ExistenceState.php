<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

/**
 * Explicit mailbox existence and deliverability states (resolves R27).
 * Implemented as string constants for PHP 8.0+ compatibility.
 */
final class ExistenceState
{
    public const CONFIRMED_EXISTENT = 'CONFIRMED_EXISTENT';
    public const PROBABLE_EXISTENT = 'PROBABLE_EXISTENT';
    public const UNCERTAIN = 'UNCERTAIN';
    public const NOT_EVALUATED = 'NOT_EVALUATED';
    public const DELIVERABILITY_IMPAIRED = 'DELIVERABILITY_IMPAIRED';
    public const UNDELIVERABLE_BY_SENDER = 'UNDELIVERABLE_BY_SENDER';
    public const CONFIRMED_NONEXISTENT = 'CONFIRMED_NONEXISTENT';

    /**
     * @return string[]
     */
    public static function all(): array
    {
        return [
            self::CONFIRMED_EXISTENT,
            self::PROBABLE_EXISTENT,
            self::UNCERTAIN,
            self::NOT_EVALUATED,
            self::DELIVERABILITY_IMPAIRED,
            self::UNDELIVERABLE_BY_SENDER,
            self::CONFIRMED_NONEXISTENT,
        ];
    }
}
