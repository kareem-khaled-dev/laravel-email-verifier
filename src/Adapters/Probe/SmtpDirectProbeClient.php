<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Adapters\Probe;

use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\ProbeResult;
use THorizons\EmailVerifier\Support\IpSafetyGuard;

/**
 * Opt-in direct SMTP prober implementing the R12/R29 protocol contract:
 * - Post-resolution SSRF IP pinning (connects directly to validated IPv4 literal)
 * - Waits for full multiline 220 banner (anti-early-talker)
 * - EHLO with clean HELO fallback
 * - Opportunistic / required STARTTLS
 * - Multiline reply accumulation with 4 KB buffer cap
 * - Single RCPT TO per session followed by RSET and QUIT (no PIPELINING)
 */
final class SmtpDirectProbeClient implements ProbeClientInterface
{
    /**
     * @param array<string, mixed> $config
     */
    public function __construct(
        private array $config
    ) {
    }

    public function isEnabled(): bool
    {
        return true;
    }

    public function probe(
        CanonicalEmail $email,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null,
        ?string $pinnedMailFrom = null
    ): ProbeResult {
        return $this->executeSmtpCheck(
            recipient: $email->localPart . '@' . $email->domainAscii,
            mxRecords: $mxRecords,
            pinnedProbeIp: $pinnedProbeIp,
            pinnedMailFrom: $pinnedMailFrom
        );
    }

    public function probeCatchAll(
        string $domainAscii,
        string $providerFamily,
        array $mxRecords,
        ?string $pinnedProbeIp = null
    ): ProbeResult {
        $randomLocal = 'ev-neg-ctrl-' . bin2hex(random_bytes(8));
        $result = $this->executeSmtpCheck(
            recipient: $randomLocal . '@' . $domainAscii,
            mxRecords: $mxRecords,
            pinnedProbeIp: $pinnedProbeIp,
            pinnedMailFrom: null
        );
        // Bug #5 & #1: Only classify catch-all when RCPT stage was reached with 250/251
        if ($result->reachedRecipientStage() && ($result->smtpCode === 250 || $result->smtpCode === 251)) {
            $result->isCatchAll = true;
        }
        return $result;
    }

    public function probeCanary(
        string $canaryEmail,
        string $providerFamily,
        array $mxRecords,
        ?string $probeIp = null
    ): ProbeResult {
        return $this->executeSmtpCheck(
            recipient: $canaryEmail,
            mxRecords: $mxRecords,
            pinnedProbeIp: $probeIp,
            pinnedMailFrom: null
        );
    }

    /**
     * @param array<int, array{host: string, priority: int, ips: string[]}> $mxRecords
     */
    private function executeSmtpCheck(
        string $recipient,
        array $mxRecords,
        ?string $pinnedProbeIp,
        ?string $pinnedMailFrom
    ): ProbeResult {
        $ipv4Only = (bool) ($this->config['ipv4_only'] ?? true);
        $maxHosts = max(1, (int) ($this->config['max_mx_hosts'] ?? 2));
        $connectTimeout = (float) ($this->config['connect_timeout_seconds'] ?? 2);
        $readTimeout = (float) ($this->config['read_timeout_seconds'] ?? 2.5);
        $maxSession = (float) ($this->config['max_session_seconds'] ?? 8);
        $maxBytes = (int) ($this->config['max_response_bytes'] ?? 4096);
        $helo = (string) ($this->config['helo_domain'] ?? 'probe.localhost');
        $mailFrom = $pinnedMailFrom ?? (string) ($this->config['mail_from'] ?? 'verify-probe@probe.localhost');
        $allowInvalidTls = (bool) ($this->config['allow_invalid_tls_certs'] ?? true);

        $startedAt = microtime(true);
        $tried = 0;

        foreach ($mxRecords as $mx) {
            if ($tried >= $maxHosts || (microtime(true) - $startedAt) >= $maxSession) {
                break;
            }

            $targetIp = $this->selectSafeIp((array) ($mx['ips'] ?? []), $ipv4Only);
            if ($targetIp === null) {
                continue;
            }

            $tried++;
            $contextOptions = [
                'ssl' => [
                    'verify_peer' => !$allowInvalidTls,
                    'verify_peer_name' => !$allowInvalidTls,
                    'allow_self_signed' => $allowInvalidTls,
                    'peer_name' => (string) ($mx['host'] ?? $targetIp),
                ],
            ];
            if ($pinnedProbeIp !== null && filter_var($pinnedProbeIp, FILTER_VALIDATE_IP) !== false) {
                $contextOptions['socket'] = ['bindto' => $pinnedProbeIp . ':0'];
            }

            $context = stream_context_create($contextOptions);
            $remote = str_contains($targetIp, ':') ? 'tcp://[' . $targetIp . ']:25' : 'tcp://' . $targetIp . ':25';
            $errno = 0;
            $errstr = '';
            $socket = @stream_socket_client($remote, $errno, $errstr, $connectTimeout, STREAM_CLIENT_CONNECT, $context);
            if (!is_resource($socket)) {
                continue;
            }

            $sec = (int) floor($readTimeout);
            $usec = (int) (($readTimeout - $sec) * 1000000);
            stream_set_timeout($socket, $sec, $usec);

            try {
                // 1. Wait for full 220 banner (never early-talk)
                $banner = $this->readResponse($socket, $maxBytes);
                if ($banner['code'] !== 220) {
                    $this->sendQuit($socket);
                    return $this->buildResult(true, $banner, $pinnedProbeIp, $mailFrom, false, 'BANNER', 'PRE_RCPT_REJECTION:BANNER');
                }

                // 2. EHLO with clean HELO fallback
                $ehlo = $this->command($socket, 'EHLO ' . $helo, $maxBytes);
                $supportsStartTls = false;
                if ($ehlo['code'] === 500 || $ehlo['code'] === 502) {
                    $heloResp = $this->command($socket, 'HELO ' . $helo, $maxBytes);
                    if ($heloResp['code'] !== 250) {
                        $this->sendQuit($socket);
                        return $this->buildResult(true, $heloResp, $pinnedProbeIp, $mailFrom, false, 'EHLO', 'PRE_RCPT_REJECTION:HELO');
                    }
                } elseif ($ehlo['code'] === 250) {
                    $supportsStartTls = str_contains(strtoupper($ehlo['raw']), 'STARTTLS');
                } else {
                    $this->sendQuit($socket);
                    return $this->buildResult(true, $ehlo, $pinnedProbeIp, $mailFrom, false, 'EHLO', 'PRE_RCPT_REJECTION:EHLO');
                }

                // 3. Opportunistic STARTTLS
                $tlsUsed = false;
                if ($supportsStartTls && function_exists('stream_socket_enable_crypto')) {
                    $startTls = $this->command($socket, 'STARTTLS', $maxBytes);
                    if ($startTls['code'] === 220) {
                        $cryptoOk = @stream_socket_enable_crypto($socket, true, STREAM_CRYPTO_METHOD_TLS_CLIENT);
                        if ($cryptoOk === true) {
                            $tlsUsed = true;
                            $this->command($socket, 'EHLO ' . $helo, $maxBytes);
                        }
                    }
                }

                // 4. MAIL FROM (Bug #1: rejections here are sender/probe-health errors, NEVER recipient nonexistence)
                $fromResp = $this->command($socket, 'MAIL FROM:<' . $mailFrom . '>', $maxBytes);
                if ($fromResp['code'] !== 250) {
                    $this->sendQuit($socket);
                    return $this->buildResult(true, $fromResp, $pinnedProbeIp, $mailFrom, $tlsUsed, 'MAIL_FROM', 'PRE_RCPT_REJECTION:MAIL_FROM');
                }

                // 5. Single RCPT TO (never multiple per session)
                $rcptResp = $this->command($socket, 'RCPT TO:<' . $recipient . '>', $maxBytes);

                // 6. Clean RSET + QUIT (never DATA)
                @fwrite($socket, "RSET\r\n");
                $this->sendQuit($socket);

                return $this->buildResult(true, $rcptResp, $pinnedProbeIp, $mailFrom, $tlsUsed, 'RCPT', null);
            } finally {
                if (is_resource($socket)) {
                    @fclose($socket);
                }
            }
        }

        return new ProbeResult(
            connected: false,
            probeIp: $pinnedProbeIp,
            mailFrom: $mailFrom,
            errorReason: 'CONNECTION_FAILED_OR_TIMEOUT',
            stageReached: 'CONNECT'
        );
    }

    /**
     * @param string[] $ips
     */
    private function selectSafeIp(array $ips, bool $ipv4Only): ?string
    {
        foreach ($ips as $ip) {
            if ($ipv4Only && filter_var($ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4) === false) {
                continue;
            }
            if (IpSafetyGuard::isPublicRoutableIp($ip)) {
                return $ip;
            }
        }
        return null;
    }

    /**
     * @param resource $socket
     * @return array{code: ?int, enhanced: ?string, raw: string}
     */
    private function command($socket, string $cmd, int $maxBytes): array
    {
        @fwrite($socket, $cmd . "\r\n");
        return $this->readResponse($socket, $maxBytes);
    }

    /**
     * Reads full RFC 5321 multiline SMTP replies up to $maxBytes.
     *
     * @param resource $socket
     * @return array{code: ?int, enhanced: ?string, raw: string}
     */
    private function readResponse($socket, int $maxBytes): array
    {
        $buffer = '';
        $code = null;
        while (!feof($socket) && strlen($buffer) < $maxBytes) {
            $line = @fgets($socket, 1024);
            if ($line === false) {
                break;
            }
            $buffer .= $line;
            if (preg_match('/^(\d{3})([\s-])/', $line, $m) === 1) {
                $code = (int) $m[1];
                if ($m[2] === ' ') {
                    break;
                }
            } else {
                break;
            }
        }

        $trimmed = trim(substr($buffer, 0, $maxBytes));
        $enhanced = null;
        if (preg_match('/\b([245]\.\d{1,3}\.\d{1,3})\b/', $trimmed, $em) === 1) {
            $enhanced = $em[1];
        }

        return [
            'code' => $code,
            'enhanced' => $enhanced,
            'raw' => $trimmed,
        ];
    }

    /**
     * @param resource $socket
     */
    private function sendQuit($socket): void
    {
        @fwrite($socket, "QUIT\r\n");
    }

    /**
     * @param array{code: ?int, enhanced: ?string, raw: string} $resp
     */
    private function buildResult(
        bool $connected,
        array $resp,
        ?string $probeIp,
        string $mailFrom,
        bool $tlsUsed,
        string $stageReached = 'RCPT',
        ?string $errorReason = null
    ): ProbeResult {
        return new ProbeResult(
            connected: $connected,
            smtpCode: $resp['code'],
            enhancedStatus: $resp['enhanced'],
            rawReply: $resp['raw'],
            probeIp: $probeIp,
            mailFrom: $mailFrom,
            tlsUsed: $tlsUsed,
            errorReason: $errorReason,
            stageReached: $stageReached
        );
    }
}
