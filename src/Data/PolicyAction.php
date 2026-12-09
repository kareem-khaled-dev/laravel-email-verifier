<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Data;

final class PolicyAction
{
    public const ALLOW_SEND = 'ALLOW_SEND';
    public const PROCEED_TO_ASYNC = 'PROCEED_TO_ASYNC';
    public const CHALLENGE_TYPO = 'CHALLENGE_TYPO';
    public const CHALLENGE_TYPOSQUAT = 'CHALLENGE_TYPOSQUAT';
    public const CHALLENGE_PENDING_USER = 'CHALLENGE_PENDING_USER';
    public const OFFER_OAUTH = 'OFFER_OAUTH';
    public const DEFER_AND_NOTIFY_USER = 'DEFER_AND_NOTIFY_USER';
    public const REQUIRE_RE_OPT_IN = 'REQUIRE_RE_OPT_IN';
    public const REQUIRE_2FA_FOR_RECOVERY = 'REQUIRE_2FA_FOR_RECOVERY';
    public const SUPPRESS_TEMPORARY = 'SUPPRESS_TEMPORARY';
    public const SUPPRESS_HARD = 'SUPPRESS_HARD';
}
