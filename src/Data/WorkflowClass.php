<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class WorkflowClass
{
    public const CRITICAL_SECURITY = 'critical_security';
    public const ACCOUNT_SIGNUP = 'account_signup';
    public const TRANSACTIONAL_STD = 'transactional_std';
    public const MARKETING_BULK = 'marketing_bulk';

    /**
     * @return string[]
     */
    public static function all(): array
    {
        return [
            self::CRITICAL_SECURITY,
            self::ACCOUNT_SIGNUP,
            self::TRANSACTIONAL_STD,
            self::MARKETING_BULK,
        ];
    }
}
