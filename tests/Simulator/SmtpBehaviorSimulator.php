<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Simulator;

use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\ProbeResult;

/**
 * Deterministic SMTP behavior simulator reproducing real-world server quirks
 * for CI regression testing (resolves R26):
 * - Greylisting keyed on (probe_ip, mail_from, recipient)
 * - Catch-all / deferred gateways (250 to both random and real)
 * - Fake harvest-defense 5.1.1 (fails positive-control canary)
 * - M365 550 5.1.10 & DBEB 550 5.4.1
 * - Yahoo 554 no-account replies
 * - Tarpits / connection timeouts
 */
final class SmtpBehaviorSimulator implements ProbeClientInterface
{
    public bool $enabled = true;

    /** @var array<string, ProbeResult> */
    private array $recipientResponses = [];

    /** @var array<string, bool> */
    private array $catchAllDomains = [];

    /** @var array<string, bool> */
    private array $greylistDomains = [];

    /** @var array<string, int> */
    private array $greylistSeenTuples = [];

    /** @var array<string, ProbeResult> */
    private array $canaryResponses = [];

    public function setRecipientResponse(string $email, ProbeResult $result): void
    {
        $this->recipientResponses[strtolower($email)] = $result;
    }

    public function setCatchAll(string $domain, bool $isCatchAll): void
    {
        $this->catchAllDomains[strtolower($domain)] = $isCatchAll;
    }

    public function enableGreylist(string $domain): void
    {
        $this->greylistDomains[strtolower($domain)] = true;
    }

    public function setCanaryResponse(string $canaryEmail, ProbeResult $result): void
    {
        $this->canaryResponses[strtolower($canaryEmail)] = $result;
    }

    public function isEnabled(): bool
    {
        return $this->enabled;
    }

    public function probe(
        CanonicalEmail $email,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): ProbeResult {
        $addr = strtolower($email->localPart . '@' . $email->domainAscii);
        $probeIp = $pinnedProbeIp ?? '198.51.100.10';
        $mailFrom = $pinnedMailFrom ?? 'verify-probe@probe.example.net';

        if (!empty($this->greylistDomains[strtolower($email->domainAscii)])) {
            $tuple = $probeIp . '|' . $mailFrom . '|' . $addr;
            $seen = $this->greylistSeenTuples[$tuple] ?? 0;
            $this->greylistSeenTuples[$tuple] = $seen + 1;
            if ($seen === 0) {
                return new ProbeResult(
                    connected: true,
                    smtpCode: 451,
                    enhancedStatus: '4.7.1',
                    rawReply: '451 4.7.1 Greylisted, please try again later',
                    probeIp: $probeIp,
                    mailFrom: $mailFrom
                );
            }
            return new ProbeResult(
                connected: true,
                smtpCode: 250,
                enhancedStatus: '2.1.5',
                rawReply: '250 2.1.5 Ok (greylist passed)',
                probeIp: $probeIp,
                mailFrom: $mailFrom
            );
        }

        if (isset($this->recipientResponses[$addr])) {
            return $this->recipientResponses[$addr];
        }

        return new ProbeResult(
            connected: true,
            smtpCode: 250,
            enhancedStatus: '2.1.5',
            rawReply: '250 2.1.5 Recipient OK',
            probeIp: $probeIp,
            mailFrom: $mailFrom
        );
    }

    public function probeCatchAll(
        string $domainAscii,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null
    ): ProbeResult {
        $isCatchAll = $this->catchAllDomains[strtolower($domainAscii)] ?? false;
        return new ProbeResult(
            connected: true,
            smtpCode: $isCatchAll ? 250 : 550,
            enhancedStatus: $isCatchAll ? '2.1.5' : '5.1.1',
            rawReply: $isCatchAll ? '250 2.1.5 Ok' : '550 5.1.1 User unknown',
            probeIp: $pinnedProbeIp ?? '198.51.100.10',
            isCatchAll: $isCatchAll
        );
    }

    public function probeCanary(
        string $canaryEmail,
        string $providerFamily,
        array $mxRecords,
        ?string $probeIp = null
    ): ProbeResult {
        $key = strtolower($canaryEmail);
        if (isset($this->canaryResponses[$key])) {
            return $this->canaryResponses[$key];
        }

        return new ProbeResult(
            connected: true,
            smtpCode: 250,
            enhancedStatus: '2.1.5',
            rawReply: '250 2.1.5 Canary OK',
            probeIp: $probeIp ?? '198.51.100.10'
        );
    }
}
