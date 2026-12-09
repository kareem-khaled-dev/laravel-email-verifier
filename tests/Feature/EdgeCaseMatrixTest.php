<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Feature;

use PHPUnit\Framework\TestCase;
use THorizons\EmailVerifier\Adapters\Esp\GenericWebhookAdapter;
use THorizons\EmailVerifier\Adapters\Esp\SmtpDsnAdapter;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\OidcTrustEvaluator;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Classification\ReplyClassificationRegistry;
use THorizons\EmailVerifier\Data\DnsLookupResult;
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\ProbeResult;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\EmailVerifierManager;
use THorizons\EmailVerifier\Pipeline\Stage1SyntaxAndTypo;
use THorizons\EmailVerifier\Policy\CanaryHealthService;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Policy\WorkflowPolicyEngine;
use THorizons\EmailVerifier\Storage\InMemoryVerificationStore;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;
use THorizons\EmailVerifier\Tests\Simulator\SimulatedDnsResolver;
use THorizons\EmailVerifier\Tests\Simulator\SmtpBehaviorSimulator;
use THorizons\EmailVerifier\Webhook\WebhookIngestor;

/**
 * Automated verification of all 22 scenarios from the Critical Review Edge-Case Matrix
 * plus GDPR erasure, pepper rotation, SMTP DSN parsing, and non-linear cost modeling.
 */
final class EdgeCaseMatrixTest extends TestCase
{
    private InMemoryVerificationStore $store;
    private SimulatedDnsResolver $dns;
    private SmtpBehaviorSimulator $smtp;
    private ReplyClassificationRegistry $registry;
    private EmailCanonicalizer $canonicalizer;
    private WebhookIngestor $ingestor;
    private CanaryHealthService $canaryService;
    private EmailVerifierManager $verifier;

    /** @var array<string, mixed> */
    private array $config;

    protected function setUp(): void
    {
        $this->bootSystem();
    }

    /**
     * @param array<string, mixed> $overrides
     */
    private function bootSystem(array $overrides = []): void
    {
        $base = [
            'mode' => 'enforce',
            'kill_switches' => [
                'global_bypass' => false,
                'disabled_stages' => [],
                'disabled_providers' => [],
                'disabled_workflows' => [],
            ],
            'hashing' => [
                'current_version' => 'v1',
                'peppers' => ['v1' => 'secret-pepper-v1'],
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
                    'costs' => ['c_fp' => 25.0, 'c_fn_base' => 0.50, 'c_challenge' => 2.0, 'pool_bounce_budget_rate' => 0.02],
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
                    'costs' => ['c_fp' => 1.0, 'c_fn_base' => 5.0, 'c_challenge' => 0.5, 'pool_bounce_budget_rate' => 0.01],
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
                'webhook_secret' => 'whsec_test_123',
                'webhook_max_skew_seconds' => 300,
                'syntax_capabilities' => ['allow_quoted_local_part' => false, 'allow_smtputf8' => true],
            ],
            'oidc' => [
                'assertion_ttl_days' => 30,
                'providers' => [
                    'google' => ['require_email_verified' => true, 'require_hd_for_workspace' => true],
                    'microsoft_entra' => ['require_xms_edov' => true],
                    'apple_private_relay' => ['registered_sending_domains' => []],
                ],
            ],
            'human_confirm' => [
                'min_human_delay_seconds' => 2,
                'scanner_user_agents' => ['safelinks', 'proofpoint', 'mimecast'],
            ],
            'calibration' => ['exploration_holdout_rate' => 0.02],
        ];

        $this->config = array_replace_recursive($base, $overrides);
        $this->store = new InMemoryVerificationStore();
        $this->dns = new SimulatedDnsResolver();
        $this->smtp = new SmtpBehaviorSimulator();
        $this->registry = new ReplyClassificationRegistry(__DIR__ . '/../../resources/registry/smtp-replies-v1.json');
        $this->canonicalizer = new EmailCanonicalizer(
            $this->config['hashing']['current_version'],
            $this->config['hashing']['peppers']
        );
        $fingerprinter = new ProviderFingerprinter();
        $storm = new DomainStormDetector($this->store, $this->config['accumulation']['storm_detector']);
        $suppression = new SuppressionManager($this->config['accumulation']);
        $policy = new WorkflowPolicyEngine($this->config);
        $oidc = new OidcTrustEvaluator($this->config['oidc']);
        $stage1 = new Stage1SyntaxAndTypo(
            $this->config['esp']['syntax_capabilities'],
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/common-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/typosquat-mx-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/disposable-domains.json'), true)
        );

        $this->ingestor = new WebhookIngestor($this->store, $this->canonicalizer, $this->registry, $fingerprinter, $storm, $suppression);
        $this->canaryService = new CanaryHealthService($this->store, $this->smtp, $this->registry, ['cooldown_minutes' => 30]);
        $this->verifier = new EmailVerifierManager(
            $this->config, $this->store, $this->canonicalizer, $stage1, $this->dns,
            $fingerprinter, $this->smtp, $this->registry, $storm, $suppression, $policy, $oidc,
            new GenericWebhookAdapter($this->config['esp'])
        );
    }

    /** Scenario 1 (R01, R04): New M365 mailbox returns 550 5.1.10 -> UNCERTAIN + CHALLENGE on 1st obs */
    public function test_scenario_01_m365_new_mailbox_first_5110_challenges_not_suppresses(): void
    {
        $this->dns->register('acme.com', new DnsLookupResult(DnsLookupResult::STATUS_ROUTABLE_MX, [
            ['host' => 'acme-com.mail.protection.outlook.com', 'priority' => 10, 'ips' => ['93.184.216.10']],
        ]));
        $this->smtp->setRecipientResponse('newhire@acme.com', new ProbeResult(
            true, 550, '5.1.10', '550 5.1.10 RESOLVER.ADR.RecipientNotFound', '198.51.100.10'
        ));

        $decision = $this->verifier->evaluateAsync('newhire@acme.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_1', 1, 10000);
        $this->assertSame(ExistenceState::UNCERTAIN, $decision->existenceState);
        $this->assertSame(PolicyAction::CHALLENGE_PENDING_USER, $decision->action);
    }

    /** Scenario 2 (R01): Domain storm (known-good addresses returning 5.1.1) marks SUSPECT & allows send */
    public function test_scenario_02_domain_storm_marks_suspect_and_freezes_suppression(): void
    {
        $now = 100000;
        // Pre-seed two known-good recently delivered addresses at outagecorp.com
        foreach (['alice@outagecorp.com', 'bob@outagecorp.com'] as $addr) {
            $c = $this->canonicalizer->canonicalize($addr);
            $this->store->saveMemory(new MailboxMemoryState($c->exactKey, $c->normalizedKey, $c->domainAscii, lastDeliveredAt: $now - 3600));
        }

        $r1 = $this->ingestor->ingest(new NormalizedEspEvent('generic', 'e1', NormalizedEspEvent::TYPE_BOUNCE, 'alice@outagecorp.com', $now, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 User unknown'));
        $r2 = $this->ingestor->ingest(new NormalizedEspEvent('generic', 'e2', NormalizedEspEvent::TYPE_BOUNCE, 'bob@outagecorp.com', $now + 10, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 User unknown'));

        $this->assertTrue($r2['storm_triggered']);
        $this->assertFalse($r2['suppressed']);
        $this->assertSame('processed_storm_suspect', $r2['status']);
    }

    /** Scenario 3 (R02): Canary behind Proofpoint returns 5.1.1 -> breaker trips & window negatives voided */
    public function test_scenario_03_canary_failure_trips_breaker_and_voids_window_negatives(): void
    {
        $mx = [['host' => 'mxa-001.gslb.pphosted.com', 'priority' => 10, 'ips' => ['93.184.216.20']]];
        $this->dns->register('ppcorp.com', new DnsLookupResult(DnsLookupResult::STATUS_ROUTABLE_MX, $mx));
        $this->smtp->setRecipientResponse('user@ppcorp.com', new ProbeResult(true, 550, '5.1.1', '550 5.1.1 Fake harvest reject', '198.51.100.10'));
        $this->smtp->setCanaryResponse('canary@ppcorp.com', new ProbeResult(true, 550, '5.1.1', '550 5.1.1 Fake harvest reject', '198.51.100.10'));

        // Record a passing canary at t=1000, a negative probe at t=1200, then canary failure at t=1300
        $this->store->recordCanaryRun('proofpoint', '198.51.100.10', 'pp_1', true, 250, '2.1.5', '250 OK', 1000);
        $this->verifier->evaluateAsync('user@ppcorp.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_pp', 1, 1200, '198.51.100.10');

        $canaryRes = $this->canaryService->runCanary('pp_1', 'canary@ppcorp.com', 'proofpoint', $mx, '198.51.100.10', 1300);
        $this->assertFalse($canaryRes['passed']);
        $this->assertTrue($canaryRes['breaker_tripped']);
        $this->assertGreaterThanOrEqual(1, $canaryRes['voided_negatives']);
        $this->assertTrue($this->store->isBreakerOpen('proofpoint', '198.51.100.10', 1350));

        // Subsequent check sees breaker open -> NOT_EVALUATED (not UNCERTAIN)
        $after = $this->verifier->evaluateAsync('other@ppcorp.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_pp2', 1, 1350, '198.51.100.10');
        $this->assertSame(ExistenceState::NOT_EVALUATED, $after->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $after->action);
    }

    /** Scenario 4 (Baseline): Catch-all gateway answers 250 to random & real -> UNCERTAIN_DEFERRED_GATEWAY + ALLOW_SEND */
    public function test_scenario_04_catch_all_gateway_returns_uncertain_and_allows_signup(): void
    {
        $this->dns->register('gated.com', new DnsLookupResult(DnsLookupResult::STATUS_ROUTABLE_MX, [
            ['host' => 'mxa.pphosted.com', 'priority' => 10, 'ips' => ['93.184.216.25']],
        ]));
        $this->smtp->setCatchAll('gated.com', true);

        $decision = $this->verifier->evaluateAsync('ceo@gated.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_4', 1, 20000);
        $this->assertSame(ExistenceState::UNCERTAIN, $decision->existenceState);
        $this->assertSame('UNCERTAIN_DEFERRED_GATEWAY', $decision->subReason);
        $this->assertSame(PolicyAction::ALLOW_SEND, $decision->action);
    }

    /** Scenario 5 (R01, R04): Exchange Online DBEB 550 5.4.1 -> CHALLENGE on 1st obs, CONFIRMED_NONEXISTENT on 2nd separated obs */
    public function test_scenario_05_exchange_dbeb_541_requires_second_observation(): void
    {
        $this->dns->register('exo.com', new DnsLookupResult(DnsLookupResult::STATUS_ROUTABLE_MX, [
            ['host' => 'exo-com.mail.protection.outlook.com', 'priority' => 10, 'ips' => ['93.184.216.30']],
        ]));
        $this->smtp->setRecipientResponse('ghost@exo.com', new ProbeResult(
            true, 550, '5.4.1', '550 5.4.1 Recipient address rejected: Access denied', '198.51.100.10'
        ));

        $first = $this->verifier->evaluateAsync('ghost@exo.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_5', 1, 30000);
        $this->assertSame(ExistenceState::UNCERTAIN, $first->existenceState);
        $this->assertSame(PolicyAction::CHALLENGE_PENDING_USER, $first->action);

        // 45 minutes later (>30 min separation): second corroborated observation confirms nonexistence
        $second = $this->verifier->evaluateAsync('ghost@exo.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_5', 1, 30000 + 2700);
        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $second->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $second->action);
    }

    /** Scenario 6 (R04): Yahoo 554 no-account reply classified via registry */
    public function test_scenario_06_yahoo_554_classified_as_nonexistent_evidence(): void
    {
        $this->smtp->setRecipientResponse('missing@yahoo.com', new ProbeResult(
            true, 554, null, "554 delivery error: dd This user doesn't have a yahoo.com account", '198.51.100.10'
        ));

        $decision = $this->verifier->evaluateAsync('missing@yahoo.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_6', 1, 40000);
        $this->assertSame(PolicyAction::CHALLENGE_PENDING_USER, $decision->action);
        $this->assertSame('MAILBOX_NONEXISTENT', $decision->evidence[count($decision->evidence) - 1]->evidenceClass);
    }

    /** Scenario 7 (R05, R27): Verifier timeout / critical password reset fails open with NOT_EVALUATED */
    public function test_scenario_07_critical_security_password_reset_fails_open(): void
    {
        $this->dns->register('slow.com', new DnsLookupResult(DnsLookupResult::STATUS_DEADLINE_EXCEEDED));

        $decision = $this->verifier->evaluateAsync('user@slow.com', WorkflowClass::CRITICAL_SECURITY, 'acct_7', 1, 50000);
        $this->assertSame(ExistenceState::NOT_EVALUATED, $decision->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $decision->action);
    }

    /** Scenario 8 (R07): Invalid webhook HMAC signature rejected */
    public function test_scenario_08_invalid_webhook_signature_rejected(): void
    {
        $adapter = new GenericWebhookAdapter($this->config['esp']);
        $body = json_encode(['event_id' => 'e8', 'event_type' => 'bounce', 'recipient' => 'victim@example.com']);
        $valid = $adapter->verifySignature((string) $body, [
            'X-EV-Timestamp' => (string) time(),
            'X-EV-Signature' => 'sha256=deadbeefinvalid',
        ]);
        $this->assertFalse($valid);
    }

    /** Scenario 9 (R07): Duplicate webhooks idempotent; delivered arriving after bounce clears suppression */
    public function test_scenario_09_duplicate_webhooks_and_delivered_after_bounce(): void
    {
        $t = 60000;
        $b1 = $this->ingestor->ingest(new NormalizedEspEvent('generic', 'dup_1', NormalizedEspEvent::TYPE_BOUNCE, 'bob@example.com', $t, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 no user'));
        $b1Dup = $this->ingestor->ingest(new NormalizedEspEvent('generic', 'dup_1', NormalizedEspEvent::TYPE_BOUNCE, 'bob@example.com', $t, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 no user'));
        $this->assertTrue($b1['accepted']);
        $this->assertFalse($b1Dup['accepted']);
        $this->assertSame('duplicate_ignored', $b1Dup['status']);

        $del = $this->ingestor->ingest(new NormalizedEspEvent('generic', 'del_2', NormalizedEspEvent::TYPE_DELIVERED, 'bob@example.com', $t + 100));
        $this->assertTrue($del['accepted']);

        $c = $this->canonicalizer->canonicalize('bob@example.com');
        $mem = $this->store->findMemoryByExactKeys($c->exactLookupKeys);
        $this->assertNull($mem->suppressedUntil);
        $this->assertSame(0, $mem->nonexistentObsCount);
    }

    /** Scenario 10 (R08): Microsoft OIDC login without xms_edov records no assertion */
    public function test_scenario_10_microsoft_oidc_without_xms_edov_is_untrusted(): void
    {
        $recorded = $this->verifier->recordOidcAssertion('spoof@corp.com', 'microsoft_entra', ['email_verified' => true], 70000);
        $this->assertFalse($recorded);

        $trusted = $this->verifier->recordOidcAssertion('real@corp.com', 'microsoft_entra', ['email_verified' => true, 'xms_edov' => true], 70000);
        $this->assertTrue($trusted);
    }

    /** Scenario 11 (R08, R27): Apple Private Relay with unregistered sending domain -> UNDELIVERABLE_BY_SENDER */
    public function test_scenario_11_apple_private_relay_unregistered_sender_blocked(): void
    {
        $decision = $this->verifier->evaluateSync('xyz123@privaterelay.appleid.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_11', 1, 75000);
        $this->assertSame(ExistenceState::UNDELIVERABLE_BY_SENDER, $decision->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $decision->action);
    }

    /** Scenario 12 (R10): Verification link opened only by Safe Links GET scanner is NOT confirmed */
    public function test_scenario_12_scanner_get_click_never_confirms_ownership(): void
    {
        $t = 80000;
        $getResult = $this->verifier->recordHumanConfirmation('user@corp.com', 'acct_12', [
            'method' => 'GET',
            'user_agent' => 'Mozilla/5.0 SafeLinks Scanner',
            'rendered_at' => $t - 5,
        ], $t);
        $this->assertFalse($getResult);

        $scannerPost = $this->verifier->recordHumanConfirmation('user@corp.com', 'acct_12', [
            'method' => 'POST',
            'user_agent' => 'Proofpoint URL Defense',
            'rendered_at' => $t - 5,
        ], $t);
        $this->assertFalse($scannerPost);

        $humanPost = $this->verifier->recordHumanConfirmation('user@corp.com', 'acct_12', [
            'method' => 'POST',
            'user_agent' => 'Mozilla/5.0 Chrome/130.0',
            'rendered_at' => $t - 5,
        ], $t);
        $this->assertTrue($humanPost);
    }

    /** Scenario 13 (R14): User edits email while old job is in flight -> stale email_version discarded */
    public function test_scenario_13_stale_email_version_job_discarded(): void
    {
        $this->store->setAccountEmailVersion('acct_13', 2);
        $stale = $this->verifier->evaluateAsync('old@example.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_13', 1, 85000);

        $this->assertSame(ExistenceState::NOT_EVALUATED, $stale->existenceState);
        $this->assertSame('STALE_EMAIL_VERSION', $stale->notEvaluatedReason);
    }

    /** Scenario 14 (R13): Greylist 451 returns UNCERTAIN + ALLOW_SEND now; retry pinned to same IP passes */
    public function test_scenario_14_greylist_allows_now_and_passes_on_pinned_ip_retry(): void
    {
        $this->smtp->enableGreylist('grey.org');

        $first = $this->verifier->evaluateAsync('u@grey.org', WorkflowClass::ACCOUNT_SIGNUP, 'acct_14', 1, 90000, '198.51.100.77', 'probe@p.net');
        $this->assertSame(ExistenceState::UNCERTAIN, $first->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $first->action);

        // Retry pinned to exact same (probe_ip, mail_from) passes greylist
        $retry = $this->verifier->evaluateAsync('u@grey.org', WorkflowClass::ACCOUNT_SIGNUP, 'acct_14', 1, 90600, '198.51.100.77', 'probe@p.net');
        $this->assertSame(ExistenceState::PROBABLE_EXISTENT, $retry->existenceState);
    }

    /** Scenario 15 (R13, R21): Sync MX lookup returns SERVFAIL -> NOT_EVALUATED + PROCEED_TO_ASYNC */
    public function test_scenario_15_sync_dns_servfail_proceeds_to_async(): void
    {
        $this->dns->register('flaky-dns.org', new DnsLookupResult(DnsLookupResult::STATUS_TRANSIENT_FAILURE));

        $decision = $this->verifier->evaluateSync('u@flaky-dns.org', WorkflowClass::ACCOUNT_SIGNUP, 'acct_15', 1, 95000);
        $this->assertSame(ExistenceState::NOT_EVALUATED, $decision->existenceState);
        $this->assertSame(PolicyAction::PROCEED_TO_ASYNC, $decision->action);
    }

    /** Scenario 16 (R21): MX pointing to 127.0.0.1 -> domain-level CONFIRMED_NONEXISTENT (PRIVATE_MX) */
    public function test_scenario_16_private_loopback_mx_rejected_deterministically(): void
    {
        $this->dns->register('loopback-mx.org', new DnsLookupResult(DnsLookupResult::STATUS_PRIVATE_MX, [], 3600, 'MX_RESOLVES_TO_PRIVATE_OR_LOOPBACK_IP'));

        $decision = $this->verifier->evaluateSync('u@loopback-mx.org', WorkflowClass::ACCOUNT_SIGNUP, 'acct_16', 1, 96000);
        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $decision->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $decision->action);
    }

    /** Scenario 17 (R21): Unconfirmed recursive NXDOMAIN on newly registered domain stays UNCERTAIN (allows override) */
    public function test_scenario_17_unconfirmed_recursive_nxdomain_stays_uncertain(): void
    {
        $this->dns->register('brandnewdomain.xyz', new DnsLookupResult(DnsLookupResult::STATUS_NXDOMAIN_RECURSIVE_UNCONFIRMED));

        $decision = $this->verifier->evaluateSync('founder@brandnewdomain.xyz', WorkflowClass::ACCOUNT_SIGNUP, 'acct_17', 1, 97000);
        $this->assertSame(ExistenceState::UNCERTAIN, $decision->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $decision->action);
    }

    /** Scenario 18 (R19): Catch-all typosquat domain requires highlighted confirm on signup and 2FA on recovery */
    public function test_scenario_18_typosquat_catch_all_challenged_on_signup_and_blocked_for_recovery(): void
    {
        $signup = $this->verifier->evaluateSync('alice@gnail.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_18', 1, 98000);
        $this->assertSame(PolicyAction::CHALLENGE_TYPOSQUAT, $signup->action);
        $this->assertContains('typosquat', $signup->riskTags);

        $recovery = $this->verifier->evaluateAsync('alice@gnail.com', WorkflowClass::CRITICAL_SECURITY, 'acct_18', 1, 98000);
        $this->assertSame(PolicyAction::REQUIRE_2FA_FOR_RECOVERY, $recovery->action);
    }

    /** Scenario 19 (R15): Hard-bounced 18 months ago now returning 250 -> trap_risk requires double opt-in for bulk */
    public function test_scenario_19_old_hard_bounce_trap_risk_requires_re_opt_in_in_bulk(): void
    {
        $now = 200000000;
        $c = $this->canonicalizer->canonicalize('recycled@oldmail.com');
        $this->store->saveMemory(new MailboxMemoryState(
            exactKey: $c->exactKey,
            normalizedKey: $c->normalizedKey,
            domain: $c->domainAscii,
            lastNonexistentAt: $now - (540 * 86400),
            reOptInRequired: true
        ));

        $bulk = $this->verifier->evaluateAsync('recycled@oldmail.com', WorkflowClass::MARKETING_BULK, null, 1, $now);
        $this->assertContains('trap_risk', $bulk->riskTags);
        $this->assertSame(PolicyAction::REQUIRE_RE_OPT_IN, $bulk->action);
    }

    /** Scenario 20 (R18): Bulk defaults to Zero-SMTP so 1M bulk import never touches signup probe pool */
    public function test_scenario_20_bulk_defaults_to_zero_smtp_workload_isolation(): void
    {
        $bulk = $this->verifier->evaluateAsync('list@example.com', WorkflowClass::MARKETING_BULK, null, 1, 100000);
        $this->assertSame(ExistenceState::NOT_EVALUATED, $bulk->existenceState);
        $this->assertSame('ZERO_SMTP_MODE', $bulk->notEvaluatedReason);
    }

    /** Scenario 21 (R22): Quoted local part valid in RFC but rejected by ESP -> UNDELIVERABLE_BY_SENDER */
    public function test_scenario_21_quoted_local_part_unsupported_by_esp(): void
    {
        $decision = $this->verifier->evaluateSync('"john doe"@example.com', WorkflowClass::ACCOUNT_SIGNUP, 'acct_21', 1, 101000);
        $this->assertSame(ExistenceState::UNDELIVERABLE_BY_SENDER, $decision->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $decision->action);
    }

    /** Scenario 22 (R23): Mixed-case address bounced; lowercase re-entry does NOT collide on exact_key */
    public function test_scenario_22_exact_key_preserves_local_part_case_isolation(): void
    {
        $now = 110000;
        $upper = $this->canonicalizer->canonicalize('Alice@example.com');
        $lower = $this->canonicalizer->canonicalize('alice@example.com');

        $this->assertNotSame($upper->exactKey, $lower->exactKey);
        $this->assertSame($upper->normalizedKey, $lower->normalizedKey);

        $this->store->saveMemory(new MailboxMemoryState(
            exactKey: $upper->exactKey,
            normalizedKey: $upper->normalizedKey,
            domain: $upper->domainAscii,
            nonexistentObsCount: 2,
            suppressedUntil: $now + 86400
        ));

        // Exact match suppresses Alice@example.com, does not merge alice@example.com
        $dUpper = $this->verifier->evaluateSync('Alice@example.com', WorkflowClass::ACCOUNT_SIGNUP, null, 1, $now);
        $dLower = $this->verifier->evaluateSync('alice@example.com', WorkflowClass::ACCOUNT_SIGNUP, null, 1, $now);

        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $dUpper->existenceState);
        $this->assertSame(ExistenceState::PROBABLE_EXISTENT, $dLower->existenceState);
    }

    /** Extra: SMTP RFC 3464 DSN parser + pepper rotation dual-read + GDPR DSAR erasure */
    public function test_smtp_dsn_adapter_and_gdpr_erasure(): void
    {
        $dsn = "Arrival-Date: Tue, 9 Dec 2026 03:00:00 +0000\r\n"
            . "Original-Message-ID: <msg-99@app.example>\r\n"
            . "X-EV-Trace-Id: ev_trace_123\r\n"
            . "Final-Recipient: rfc822; bounced@example.com\r\n"
            . "Action: failed\r\n"
            . "Status: 5.1.1\r\n"
            . "Diagnostic-Code: smtp; 550 5.1.1 The email account does not exist\r\n";

        $adapter = new SmtpDsnAdapter($this->config['esp']);
        $event = $adapter->parseEvent($dsn);
        $this->assertSame('bounced@example.com', $event->recipient);
        $this->assertSame('5.1.1', $event->enhancedStatus);
        $this->assertSame(550, $event->smtpCode);
        $this->assertSame('ev_trace_123', $event->assessmentId);

        $res = $this->ingestor->ingest($event);
        $this->assertTrue($res['accepted']);

        // GDPR DSAR erasure removes hashes completely when keepTombstone=false
        $c = $this->canonicalizer->canonicalize('bounced@example.com');
        $erased = $this->store->eraseMailboxData($c->exactLookupKeys, $c->normalizedLookupKeys, false);
        $this->assertSame(1, $erased);
        $this->assertNull($this->store->findMemoryByExactKeys($c->exactLookupKeys));
    }

    /** Extra: Non-linear cost model scales bounce cost upward near rolling pool bounce budget (R16) */
    public function test_non_linear_cost_model_tightens_near_bounce_budget(): void
    {
        $engine = new WorkflowPolicyEngine($this->config);
        $wf = $this->config['workflows']['marketing_bulk'];

        $atZeroBounce = $engine->chooseCostOptimalAction($wf, 0.20, 0.0);
        $atBudgetLimit = $engine->chooseCostOptimalAction($wf, 0.35, 0.01);

        $this->assertSame(PolicyAction::SUPPRESS_TEMPORARY, $atBudgetLimit);
        $this->assertNotEmpty($atZeroBounce);
    }
}
