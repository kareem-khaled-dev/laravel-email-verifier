<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Classification;

use THorizons\EmailVerifier\Data\CanonicalEmail;

/**
 * Per-IdP OIDC email-claim trust evaluator (resolves R08).
 * Prevents nOAuth Microsoft Entra spoofing and flags unregistered Apple Private Relay domains.
 */
final class OidcTrustEvaluator
{
    public const OUTCOME_TRUSTED_CONFIRMED = 'TRUSTED_CONFIRMED';
    public const OUTCOME_TRUSTED_PROBABLE = 'TRUSTED_PROBABLE';
    public const OUTCOME_UNTRUSTED = 'UNTRUSTED';
    public const OUTCOME_UNDELIVERABLE_RELAY = 'UNDELIVERABLE_RELAY';

    /**
     * @param array<string, mixed> $oidcConfig
     */
    public function __construct(
        private array $oidcConfig
    ) {
    }

    /**
     * @param array<string, mixed> $claims
     */
    public function evaluate(CanonicalEmail $email, string $idp, array $claims): string
    {
        $idpKey = strtolower($idp);
        $providers = (array) ($this->oidcConfig['providers'] ?? []);

        if ($email->domainAscii === 'privaterelay.appleid.com' || $idpKey === 'apple' || $idpKey === 'apple_private_relay') {
            $registered = (array) ($providers['apple_private_relay']['registered_sending_domains'] ?? []);
            if ($email->domainAscii === 'privaterelay.appleid.com' && count($registered) === 0) {
                return self::OUTCOME_UNDELIVERABLE_RELAY;
            }
            $verified = (bool) ($claims['email_verified'] ?? false);
            return $verified ? self::OUTCOME_TRUSTED_CONFIRMED : self::OUTCOME_UNTRUSTED;
        }

        if ($idpKey === 'google') {
            $cfg = (array) ($providers['google'] ?? []);
            $verified = (bool) ($claims['email_verified'] ?? false);
            if (($cfg['require_email_verified'] ?? true) && !$verified) {
                return self::OUTCOME_UNTRUSTED;
            }

            if ($email->domainAscii === 'gmail.com' || $email->domainAscii === 'googlemail.com') {
                return self::OUTCOME_TRUSTED_CONFIRMED;
            }

            $hd = isset($claims['hd']) ? strtolower((string) $claims['hd']) : '';
            if ($hd !== '' && $hd === $email->domainAscii) {
                return self::OUTCOME_TRUSTED_CONFIRMED;
            }

            // Consumer Google account backed by a non-Gmail external mailbox:
            // external mailbox could later be deleted while email_verified stays true.
            return self::OUTCOME_TRUSTED_PROBABLE;
        }

        if ($idpKey === 'microsoft' || $idpKey === 'microsoft_entra' || $idpKey === 'entra') {
            $cfg = (array) ($providers['microsoft_entra'] ?? []);
            $requireEdov = (bool) ($cfg['require_xms_edov'] ?? true);
            $xmsEdov = $claims['xms_edov'] ?? false;
            $hasVerifiedDomainSignal = ($xmsEdov === true || $xmsEdov === 1 || $xmsEdov === '1' || $xmsEdov === 'true');

            if ($requireEdov && !$hasVerifiedDomainSignal) {
                return self::OUTCOME_UNTRUSTED;
            }

            return self::OUTCOME_TRUSTED_CONFIRMED;
        }

        // Generic OIDC providers are untrusted by default (R08).
        return self::OUTCOME_UNTRUSTED;
    }

    public function assertionTtlSeconds(): int
    {
        $days = (int) ($this->oidcConfig['assertion_ttl_days'] ?? 30);
        return max(1, $days) * 86400;
    }
}
