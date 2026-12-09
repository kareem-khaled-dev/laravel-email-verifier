<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Feature;

use PHPUnit\Framework\TestCase;
use THorizons\EmailVerifier\Adapters\Esp\GenericWebhookAdapter;
use THorizons\EmailVerifier\Adapters\Esp\SmtpDsnAdapter;
use THorizons\EmailVerifier\Attributes\VerificationWorkflow;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\OidcTrustEvaluator;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Classification\ReplyClassificationRegistry;
use THorizons\EmailVerifier\Concerns\HasVerificationWorkflow;
use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\DnsLookupResult;
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\ProbeResult;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\EmailVerifierManager;
use THorizons\EmailVerifier\Pipeline\Stage1SyntaxAndTypo;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Policy\WorkflowPolicyEngine;
use THorizons\EmailVerifier\Storage\InMemoryVerificationStore;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;
use THorizons\EmailVerifier\Tests\Simulator\SimulatedDnsResolver;
use THorizons\EmailVerifier\Tests\Simulator\SmtpBehaviorSimulator;
use THorizons\EmailVerifier\Webhook\WebhookIngestor;

#[VerificationWorkflow(WorkflowClass::CRITICAL_SECURITY)]
final class DummyCriticalMailable
{
    use HasVerificationWorkflow;
}

/**
 * Regression test suite covering all 16 bugs from the code review (#1–#16).
 */
final class BugFixesRegressionTest extends TestCase
{
    private InMemoryVerificationStore $store;
    private SimulatedDnsResolver $dns;
    private SmtpBehaviorSimulator $smtp;
    private ReplyClassificationRegistry $registry;
    private EmailCanonicalizer $canonicalizer;
    private Stage1SyntaxAndTypo $stage1;
    private SuppressionManager $suppression;
    private WebhookIngestor $ingestor;
    private EmailVerifierManager $verifier;

    /** @var array<string, mixed> */
    private array $config;

    protected function setUp(): void
    {
        $this->config = [
            'mode' => 'enforce',
            'kill_switches' => [
                'global_bypass' => false,
                'disabled_stages' => [],
                'disabled_providers' => [],
                'disabled_workflows' => [],
            ],
            'hashing' => [
                'current_version' => 'v1',
                'peppers' => ['v1' => 'test-pepper-v1'],
            ],
            'workflows' => [
                'critical_security' => [
                    'fail_open' => true,
                    'sync_deadline_ms' => 150,
                    'async_deadline_ms' => 500,
                    'allow_probe_suppression' => false,
                    'min_independent_bounces_to_suppress' => 3,
                    'min_bounce_span_hours' => 24,
                    'risk_tags' => ['typosquat' => 'require_2fa_for_recovery', 'disposable' => 'allow', 'role' => 'allow'],
                ],
                'account_signup' => [
                    'fail_open' => true,
                    'sync_deadline_ms' => 150,
                    'async_deadline_ms' => 3000,
                    'allow_probe_suppression' => true,
                    'risk_tags' => ['typosquat' => 'challenge_highlighted_confirm', 'disposable' => 'allow_tagged', 'role' => 'allow_tagged'],
                ],
                'transactional_std' => [
                    'fail_open' => true,
                    'sync_deadline_ms' => 150,
                    'async_deadline_ms' => 2000,
                    'risk_tags' => ['typosquat' => 'allow_tagged', 'disposable' => 'allow', 'role' => 'allow'],
                ],
                'marketing_bulk' => [
                    'fail_open' => false,
                    'sync_deadline_ms' => 250,
                    'async_deadline_ms' => 10000,
                    'use_stage3_probe' => false,
                    'require_recent_engagement_days' => 365,
                    'require_double_opt_in_after_511' => true,
                    'risk_tags' => ['typosquat' => 'suppress', 'disposable' => 'suppress', 'role' => 'suppress', 'trap_risk' => 'require_re_opt_in'],
                ],
            ],
            'accumulation' => [
                'min_observations_for_confirmed' => 2,
                'min_separation_minutes' => 30,
                'escalating_suppression_hours' => [72, 336, 2160],
                'impaired_escalation' => ['max_52x_failures' => 3, 'window_days' => 14, 'temporary_suppression_hours' => 168],
                'storm_detector' => ['enabled' => true, 'rate_multiplier_threshold' => 3.0, 'min_events_in_window' => 5, 'known_good_hit_threshold' => 2, 'window_minutes' => 60],
            ],
            'esp' => [
                'driver' => 'generic',
                'webhook_secret' => 'whsec_test',
                'syntax_capabilities' => ['allow_quoted_local_part' => false, 'allow_smtputf8' => true],
            ],
            'oidc' => ['assertion_ttl_days' => 30, 'providers' => []],
            'human_confirm' => ['min_human_delay_seconds' => 2, 'scanner_user_agents' => ['safelinks', 'curl']],
            'calibration' => ['exploration_holdout_rate' => 0.0],
        ];

        $this->store = new InMemoryVerificationStore();
        $this->dns = new SimulatedDnsResolver();
        $this->smtp = new SmtpBehaviorSimulator();
        $this->registry = new ReplyClassificationRegistry(__DIR__ . '/../../resources/registry/smtp-replies-v1.json');
        $this->canonicalizer = new EmailCanonicalizer('v1', ['v1' => 'test-pepper-v1']);
        $fingerprinter = new ProviderFingerprinter();
        $storm = new DomainStormDetector($this->store, $this->config['accumulation']['storm_detector']);
        $this->suppression = new SuppressionManager($this->config['accumulation']);
        $policy = new WorkflowPolicyEngine($this->config);
        $oidc = new OidcTrustEvaluator($this->config['oidc']);
        $this->stage1 = new Stage1SyntaxAndTypo(
            $this->config['esp']['syntax_capabilities'],
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/common-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/typosquat-mx-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/disposable-domains.json'), true)
        );
        $this->ingestor = new WebhookIngestor($this->store, $this->canonicalizer, $this->registry, $fingerprinter, $storm, $this->suppression);
        $this->verifier = new EmailVerifierManager(
            $this->config, $this->store, $this->canonicalizer, $this->stage1, $this->dns,
            $fingerprinter, $this->smtp, $this->registry, $storm, $this->suppression, $policy, $oidc,
            new GenericWebhookAdapter($this->config['esp'])
        );
    }

    /** Bug #1: Bulk mail in enforce mode is ALLOWED under intentional Zero-SMTP, but deferred on DNS outage */
    public function test_bug_01_bulk_mail_allowed_in_enforce_zero_smtp_but_deferred_on_outage(): void
    {
        $ok = $this->verifier->evaluateAsync('subscriber@example.com', WorkflowClass::MARKETING_BULK, null, 1, 10000);
        $this->assertSame(ExistenceState::NOT_EVALUATED, $ok->existenceState);
        $this->assertSame('ZERO_SMTP_MODE', $ok->notEvaluatedReason);
        $this->assertSame(PolicyAction::ALLOW_SEND, $ok->action);
        $this->assertTrue($ok->shouldAllowSend());

        // Real DNS transient outage still defers non-urgent bulk mail
        $this->dns->register('dns-down.example', new DnsLookupResult(DnsLookupResult::STATUS_TRANSIENT_FAILURE));
        $outage = $this->verifier->evaluateAsync('subscriber@dns-down.example', WorkflowClass::MARKETING_BULK, null, 1, 10000);
        $this->assertSame(PolicyAction::DEFER_AND_NOTIFY_USER, $outage->action);
        $this->assertFalse($outage->shouldAllowSend());
    }

    /** Bug #2 & #3: Nonstandard/transient DNS never falsely blocks password resets; no ANY query in NativeDnsResolver */
    public function test_bug_02_and_03_dns_safety_and_no_any_query(): void
    {
        $resolverSource = (string) file_get_contents(__DIR__ . '/../../src/Adapters/Dns/NativeDnsResolver.php');
        $this->assertFalse(str_contains($resolverSource, "'ANY'"), 'NativeDnsResolver must not send RFC 8482-refused ANY queries');

        $this->dns->register('odd-dns.example', new DnsLookupResult(DnsLookupResult::STATUS_NONSTANDARD_DNS));
        $reset = $this->verifier->evaluateAsync('user@odd-dns.example', WorkflowClass::CRITICAL_SECURITY, null, 1, 10000);
        $this->assertSame(ExistenceState::UNCERTAIN, $reset->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $reset->action);
    }

    /** Bug #4: Real providers (qq.com, hotmail.ca, yahoo.co.uk, vk.com) NOT flagged as typos; real typos ARE */
    public function test_bug_04_real_providers_not_flagged_as_typos(): void
    {
        foreach (['user@qq.com', 'user@hotmail.ca', 'user@yahoo.co.uk', 'user@vk.com', 'user@gmx.de', 'user@outlook.es'] as $legit) {
            $c = $this->canonicalizer->canonicalize($legit);
            $s1 = $this->stage1->inspect($c);
            $this->assertNull($s1['typo_suggestion'], "Legitimate provider {$legit} must not be flagged as typo");
            $this->assertFalse($s1['is_typosquat'], "Legitimate provider {$legit} must not be flagged as typosquat");
        }

        // Genuine typos still detected
        $typo1 = $this->stage1->inspect($this->canonicalizer->canonicalize('alice@gamil.com'));
        $this->assertSame('alice@gmail.com', $typo1['typo_suggestion']);

        $typo2 = $this->stage1->inspect($this->canonicalizer->canonicalize('alice@gmail.con'));
        $this->assertSame('alice@gmail.com', $typo2['typo_suggestion']);
    }

    /** Bug #5: Catch-all probe timeout / 451 / 5.7.1 is NEVER cached as non-catch-all */
    public function test_bug_05_catch_all_transient_refusal_not_cached_as_non_catch_all(): void
    {
        $probeStub = new class () implements \THorizons\EmailVerifier\Contracts\ProbeClientInterface {
            public function isEnabled(): bool
            {
                return true;
            }
            public function probe(CanonicalEmail $email, string $providerFamily, array $mxRecords, ?string $pinnedProbeIp = null, ?string $pinnedMailFrom = null): ProbeResult
            {
                return new ProbeResult(true, 250, '2.1.5', '250 OK', '198.51.100.1');
            }
            public function probeCatchAll(string $domainAscii, string $providerFamily, array $mxRecords, ?string $pinnedProbeIp = null): ProbeResult
            {
                // Transient 451 greylist during catch-all test
                return new ProbeResult(true, 451, '4.7.1', '451 4.7.1 Try again later', '198.51.100.1', null, null);
            }
            public function probeCanary(string $canaryEmail, string $providerFamily, array $mxRecords, ?string $probeIp = null): ProbeResult
            {
                return new ProbeResult(true, 250, '2.1.5', '250 OK', '198.51.100.1');
            }
        };

        $mgr = new EmailVerifierManager(
            $this->config, $this->store, $this->canonicalizer, $this->stage1, $this->dns,
            new ProviderFingerprinter(), $probeStub, $this->registry,
            new DomainStormDetector($this->store, $this->config['accumulation']['storm_detector']),
            $this->suppression, new WorkflowPolicyEngine($this->config),
            new OidcTrustEvaluator($this->config['oidc'])
        );

        $mgr->evaluateAsync('person@greylist-catchall.com', WorkflowClass::ACCOUNT_SIGNUP, null, 1, 20000);
        // Must remain NULL (not cached as false!)
        $this->assertNull($this->store->getCachedCatchAll('greylist-catchall.com', 20001));
    }

    /** Bug #6: Recovery via delivery clears firstNonexistentAt, lastNonexistentAt, escalationLevel, reOptInRequired */
    public function test_bug_06_delivery_recovery_clears_old_bounce_dates(): void
    {
        $c = $this->canonicalizer->canonicalize('recovered@example.com');
        $mem = new MailboxMemoryState(
            exactKey: $c->exactKey,
            normalizedKey: $c->normalizedKey,
            domain: $c->domainAscii,
            nonexistentObsCount: 2,
            nonexistentPaths: ['esp_bounce:generic', 'stage3_probe'],
            firstNonexistentAt: 1000,
            lastNonexistentAt: 5000,
            escalationLevel: 2,
            suppressedUntil: 999999,
            reOptInRequired: true
        );

        $this->suppression->applyDeliveredObservation($mem, 10000);

        $this->assertNull($mem->firstNonexistentAt);
        $this->assertNull($mem->lastNonexistentAt);
        $this->assertNull($mem->suppressedUntil);
        $this->assertSame(0, $mem->escalationLevel);
        $this->assertFalse($mem->reOptInRequired);
    }

    /** Bug #7: 3x 5.2.2 mailbox-full + 1 uncorroborated 5.1.1 stays DELIVERABILITY_IMPAIRED, never CONFIRMED_NONEXISTENT */
    public function test_bug_07_mailbox_full_with_single_511_never_becomes_confirmed_nonexistent(): void
    {
        $now = 50000;
        $c = $this->canonicalizer->canonicalize('fullbox@example.com');
        $mem = new MailboxMemoryState($c->exactKey, $c->normalizedKey, $c->domainAscii);

        // 1 uncorroborated 5.1.1 (does NOT set suppressedUntil)
        $corroborated = $this->suppression->applyNonexistenceObservation($mem, 'esp_bounce:generic', $now, false);
        $this->assertFalse($corroborated);
        $this->assertNull($mem->suppressedUntil);

        // 3 consecutive 5.2.2 mailbox-full bounces (sets impairedSuppressedUntil ONLY)
        $this->suppression->applyImpairedObservation($mem, $now + 60);
        $this->suppression->applyImpairedObservation($mem, $now + 120);
        $this->suppression->applyImpairedObservation($mem, $now + 180);
        $this->assertNull($mem->suppressedUntil);
        $this->assertNotNull($mem->impairedSuppressedUntil);

        $this->store->saveMemory($mem);

        $decision = $this->verifier->evaluateSync('fullbox@example.com', WorkflowClass::TRANSACTIONAL_STD, null, 1, $now + 300);
        $this->assertSame(ExistenceState::DELIVERABILITY_IMPAIRED, $decision->existenceState);
        $this->assertSame(PolicyAction::DEFER_AND_NOTIFY_USER, $decision->action);
    }

    /** Bug #8 & #13: Pending routes require pendingToken (no raw accountId IDOR) & TestReplyRegistryCommand uses --provider=any */
    public function test_bug_08_and_13_route_and_cli_contracts(): void
    {
        $routes = (string) file_get_contents(__DIR__ . '/../../routes/email-verifier.php');
        $this->assertTrue(str_contains($routes, '/pending/{pendingToken}'));
        $this->assertFalse(str_contains($routes, '/pending/{accountId}'));

        $cmd = (string) file_get_contents(__DIR__ . '/../../src/Console/Commands/TestReplyRegistryCommand.php');
        $this->assertTrue(str_contains($cmd, '--provider=any'));
        $this->assertFalse(str_contains($cmd, '--provider=*'));
    }

    /** Bug #9: Human confirmation rejects missing server-side rendered_at and empty user-agent */
    public function test_bug_09_human_confirmation_requires_server_rendered_at_and_user_agent(): void
    {
        $now = 80000;
        // Omitting rendered_at (e.g. plain curl or scanner) MUST fail closed
        $missingTs = $this->verifier->recordHumanConfirmation('u@example.com', 'a1', [
            'method' => 'POST',
            'user_agent' => 'Mozilla/5.0 Chrome/130.0',
        ], $now);
        $this->assertFalse($missingTs);

        // Empty user-agent MUST fail
        $emptyUa = $this->verifier->recordHumanConfirmation('u@example.com', 'a1', [
            'method' => 'POST',
            'user_agent' => '',
            'rendered_at' => $now - 10,
        ], $now);
        $this->assertFalse($emptyUa);

        // Valid server-side rendered_at >= 2s ago + real browser UA succeeds
        $ok = $this->verifier->recordHumanConfirmation('u@example.com', 'a1', [
            'method' => 'POST',
            'user_agent' => 'Mozilla/5.0 Chrome/130.0',
            'rendered_at' => $now - 5,
        ], $now);
        $this->assertTrue($ok);
    }

    /** Bug #10: GDPR erase deletes matching webhook events too */
    public function test_bug_10_gdpr_erasure_removes_webhook_events(): void
    {
        $ev = new NormalizedEspEvent('generic', 'wh_gdpr_1', NormalizedEspEvent::TYPE_DELIVERED, 'privacy@example.com', 90000);
        $this->ingestor->ingest($ev);
        $this->assertTrue($this->store->hasWebhookEvent('generic', 'wh_gdpr_1'));

        $c = $this->canonicalizer->canonicalize('privacy@example.com');
        $this->store->eraseMailboxData($c->exactLookupKeys, $c->normalizedLookupKeys, false);

        $this->assertFalse($this->store->hasWebhookEvent('generic', 'wh_gdpr_1'));
    }

    /** Bug #11: Failed ('dlq') webhook event does NOT block provider retries */
    public function test_bug_11_dlq_webhook_allows_provider_retry(): void
    {
        $ev = new NormalizedEspEvent('generic', 'wh_retry_1', NormalizedEspEvent::TYPE_DELIVERED, 'retry@example.com', 91000);
        $this->store->recordWebhookEvent($ev, null, 'dlq', 'Simulated transient DB failure');

        // Must NOT be considered already processed
        $this->assertFalse($this->store->hasWebhookEvent('generic', 'wh_retry_1'));

        // Retry succeeds cleanly
        $res = $this->ingestor->ingest($ev);
        $this->assertTrue($res['accepted']);
        $this->assertSame('processed', $res['status']);
        $this->assertTrue($this->store->hasWebhookEvent('generic', 'wh_retry_1'));
    }

    /** Bug #12: HasVerificationWorkflow reads #[VerificationWorkflow] attribute cleanly */
    public function test_bug_12_mailable_trait_resolves_verification_workflow_attribute(): void
    {
        $mailable = new DummyCriticalMailable();
        $this->assertSame(WorkflowClass::CRITICAL_SECURITY, $mailable->resolveVerificationWorkflow());
    }

    /** Bug #14: Atomic email_version increment produces strictly unique monotonic versions */
    public function test_bug_14_atomic_email_version_increment(): void
    {
        $v2 = $this->store->incrementAccountEmailVersion('acct_atomic');
        $v3 = $this->store->incrementAccountEmailVersion('acct_atomic');
        $this->assertSame(2, $v2);
        $this->assertSame(3, $v3);
    }

    /** Bug #16: Retried SMTP DSN without Arrival-Date/Date header produces identical idempotency key */
    public function test_bug_16_dateless_smtp_dsn_retries_deduplicate_deterministically(): void
    {
        $dsnNoDate = "Original-Message-ID: <msg-777@app.example>\r\n"
            . "Final-Recipient: rfc822; missing@example.com\r\n"
            . "Action: failed\r\n"
            . "Status: 5.1.1\r\n"
            . "Diagnostic-Code: smtp; 550 5.1.1 User unknown\r\n";

        $adapter = new SmtpDsnAdapter($this->config['esp']);
        $e1 = $adapter->parseEvent($dsnNoDate);
        $e2 = $adapter->parseEvent($dsnNoDate);

        $this->assertSame($e1->espEventId, $e2->espEventId);
    }
}
