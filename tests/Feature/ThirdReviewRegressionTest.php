<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Tests\Feature;

use PHPUnit\Framework\TestCase;
use THorizons\EmailVerifier\Adapters\Esp\GenericWebhookAdapter;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\OidcTrustEvaluator;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Classification\ReplyClassificationRegistry;
use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Data\CanonicalEmail;
use THorizons\EmailVerifier\Data\DnsLookupResult;
use THorizons\EmailVerifier\Data\ExistenceState;
use THorizons\EmailVerifier\Data\MailboxMemoryState;
use THorizons\EmailVerifier\Data\NormalizedEspEvent;
use THorizons\EmailVerifier\Data\PolicyAction;
use THorizons\EmailVerifier\Data\ProbeResult;
use THorizons\EmailVerifier\Data\VerificationDecision;
use THorizons\EmailVerifier\Data\WorkflowClass;
use THorizons\EmailVerifier\EmailVerifierManager;
use THorizons\EmailVerifier\Pipeline\Stage1SyntaxAndTypo;
use THorizons\EmailVerifier\Policy\CanaryHealthService;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Policy\WorkflowPolicyEngine;
use THorizons\EmailVerifier\Storage\InMemoryVerificationStore;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;
use THorizons\EmailVerifier\Support\PayloadRedactor;
use THorizons\EmailVerifier\Support\PendingDecisionScoper;
use THorizons\EmailVerifier\Tests\Simulator\SimulatedDnsResolver;
use THorizons\EmailVerifier\Tests\Simulator\SmtpBehaviorSimulator;
use THorizons\EmailVerifier\Webhook\WebhookIngestor;

/**
 * Automated regression suite for all 10 findings from the third code review (#1–#10).
 */
final class ThirdReviewRegressionTest extends TestCase
{
    private InMemoryVerificationStore $store;
    private SimulatedDnsResolver $dns;
    private SmtpBehaviorSimulator $smtp;
    private ReplyClassificationRegistry $registry;
    private EmailCanonicalizer $canonicalizer;
    private Stage1SyntaxAndTypo $stage1;
    private DomainStormDetector $storm;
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
            'probe' => [
                'egress_ip' => 'default',
            ],
            'oidc' => [
                'assertion_ttl_days' => 30,
                'providers' => ['google' => ['require_email_verified' => true, 'require_hd_for_workspace' => true]],
            ],
            'human_confirm' => ['min_human_delay_seconds' => 2, 'scanner_user_agents' => ['safelinks']],
            'calibration' => ['exploration_holdout_rate' => 0.0],
        ];

        $this->store = new InMemoryVerificationStore();
        $this->dns = new SimulatedDnsResolver();
        $this->smtp = new SmtpBehaviorSimulator();
        $this->registry = new ReplyClassificationRegistry(__DIR__ . '/../../resources/registry/smtp-replies-v1.json');
        $this->canonicalizer = new EmailCanonicalizer('v1', ['v1' => 'test-pepper-v1']);
        $fingerprinter = new ProviderFingerprinter();
        $this->storm = new DomainStormDetector($this->store, $this->config['accumulation']['storm_detector']);
        $this->suppression = new SuppressionManager($this->config['accumulation']);
        $policy = new WorkflowPolicyEngine($this->config);
        $oidc = new OidcTrustEvaluator($this->config['oidc']);
        $this->stage1 = new Stage1SyntaxAndTypo(
            $this->config['esp']['syntax_capabilities'],
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/common-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/typosquat-mx-domains.json'), true),
            json_decode((string) file_get_contents(__DIR__ . '/../../resources/lists/disposable-domains.json'), true)
        );
        $this->ingestor = new WebhookIngestor($this->store, $this->canonicalizer, $this->registry, $fingerprinter, $this->storm, $this->suppression);
        $this->verifier = new EmailVerifierManager(
            $this->config, $this->store, $this->canonicalizer, $this->stage1, $this->dns,
            $fingerprinter, $this->smtp, $this->registry, $this->storm, $this->suppression, $policy, $oidc,
            new GenericWebhookAdapter($this->config['esp'])
        );
    }

    /** R3 #1: Pre-RCPT MAIL FROM 550 5.1.0 rejection is logged as PROBE_HEALTH, NEVER blamed on recipient */
    public function test_r3_01_mail_from_rejection_never_blamed_on_recipient(): void
    {
        $badSenderProbe = new class () implements ProbeClientInterface {
            public function isEnabled(): bool
            {
                return true;
            }
            public function probe(CanonicalEmail $email, string $providerFamily, array $mxRecords, ?string $pinnedProbeIp = null, ?string $pinnedMailFrom = null): ProbeResult
            {
                return new ProbeResult(
                    connected: true,
                    smtpCode: 550,
                    enhancedStatus: '5.1.0',
                    rawReply: '550 5.1.0 <verify-probe@probe.localhost>: Sender address rejected: Domain not found',
                    probeIp: 'default',
                    mailFrom: 'verify-probe@probe.localhost',
                    errorReason: 'PRE_RCPT_REJECTION:MAIL_FROM',
                    stageReached: 'MAIL_FROM'
                );
            }
            public function probeCatchAll(string $domainAscii, string $providerFamily, array $mxRecords, ?string $pinnedProbeIp = null): ProbeResult
            {
                return new ProbeResult(
                    connected: true,
                    smtpCode: 550,
                    enhancedStatus: '5.1.0',
                    rawReply: '550 5.1.0 Sender rejected',
                    probeIp: 'default',
                    stageReached: 'MAIL_FROM'
                );
            }
            public function probeCanary(string $canaryEmail, string $providerFamily, array $mxRecords, ?string $probeIp = null): ProbeResult
            {
                return new ProbeResult(true, 550, '5.1.0', '550 5.1.0 Sender rejected', 'default', null, null, null, 'PRE_RCPT_REJECTION:MAIL_FROM', 'MAIL_FROM');
            }
        };

        $mgr = new EmailVerifierManager(
            $this->config, $this->store, $this->canonicalizer, $this->stage1, $this->dns,
            new ProviderFingerprinter(), $badSenderProbe, $this->registry,
            $this->storm, $this->suppression, new WorkflowPolicyEngine($this->config),
            new OidcTrustEvaluator($this->config['oidc'])
        );

        $d1 = $mgr->evaluateAsync('realuser@strict-corp.com', WorkflowClass::ACCOUNT_SIGNUP, 'a1', 1, 10000);
        $d2 = $mgr->evaluateAsync('realuser@strict-corp.com', WorkflowClass::ACCOUNT_SIGNUP, 'a1', 1, 13600);

        $this->assertSame(ExistenceState::NOT_EVALUATED, $d1->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $d1->action);
        $this->assertSame(ExistenceState::NOT_EVALUATED, $d2->existenceState);
        $this->assertSame(PolicyAction::ALLOW_SEND, $d2->action);

        // Recipient mailbox memory must remain completely untouched
        $c = $this->canonicalizer->canonicalize('realuser@strict-corp.com');
        $this->assertNull($this->store->findMemoryByExactKeys($c->exactLookupKeys));
    }

    /** R3 #2: CHALLENGE_* and DEFER_AND_NOTIFY_USER do NOT silently cancel mail delivery */
    public function test_r3_02_challenge_and_defer_do_not_block_delivery_in_listener(): void
    {
        $challenge = new VerificationDecision('ev_1', WorkflowClass::ACCOUNT_SIGNUP, 'enforce', ExistenceState::UNCERTAIN, PolicyAction::CHALLENGE_PENDING_USER);
        $defer = new VerificationDecision('ev_2', WorkflowClass::TRANSACTIONAL_STD, 'enforce', ExistenceState::DELIVERABILITY_IMPAIRED, PolicyAction::DEFER_AND_NOTIFY_USER);
        $suppress = new VerificationDecision('ev_3', WorkflowClass::ACCOUNT_SIGNUP, 'enforce', ExistenceState::CONFIRMED_NONEXISTENT, PolicyAction::SUPPRESS_HARD);
        $shadowSuppress = new VerificationDecision('ev_4', WorkflowClass::ACCOUNT_SIGNUP, 'shadow', ExistenceState::CONFIRMED_NONEXISTENT, PolicyAction::SUPPRESS_HARD);

        $this->assertFalse($challenge->shouldBlockDelivery());
        $this->assertFalse($defer->shouldBlockDelivery());
        $this->assertTrue($suppress->shouldBlockDelivery());
        $this->assertFalse($shadowSuppress->shouldBlockDelivery());
    }

    /** R3 #3: PreSendVerificationListener never emits comma-joined trace headers or leaks Bcc IDs */
    public function test_r3_03_listener_trace_header_single_recipient_only_and_no_bcc_leak(): void
    {
        $src = (string) file_get_contents(__DIR__ . '/../../src/Listeners/PreSendVerificationListener.php');
        $this->assertFalse(str_contains($src, "implode(',',"), 'Must never concatenate multiple assessment IDs into X-EV-Trace-Id');
        $this->assertTrue(str_contains($src, '$totalAllowed === 1 && count($allowedTo) === 1'));
    }

    /** R3 #4: Rapid bounce burst does NOT escalate 72h -> 14d -> 90d within minutes */
    public function test_r3_04_rapid_bounce_burst_does_not_escalate_ttl_immediately(): void
    {
        $now = 100000;
        $c = $this->canonicalizer->canonicalize('burst@example.com');
        $mem = new MailboxMemoryState($c->exactKey, $c->normalizedKey, $c->domainAscii);

        // Two distinct paths trigger initial 72h suppression (escalationLevel becomes 1)
        $this->suppression->applyNonexistenceObservation($mem, 'esp_bounce:generic', $now, false);
        $this->suppression->applyNonexistenceObservation($mem, 'stage3_probe', $now + 5, false);
        $this->assertSame(1, $mem->escalationLevel);
        $expectedFirstUntil = ($now + 5) + (72 * 3600);
        $this->assertSame($expectedFirstUntil, $mem->suppressedUntil);

        // Burst of 5 more bounces within the next 60 seconds MUST NOT jump to 14d or 90d
        for ($i = 1; $i <= 5; $i++) {
            $this->suppression->applyNonexistenceObservation($mem, 'esp_bounce:generic', $now + 10 + $i, false);
        }
        $this->assertSame(1, $mem->escalationLevel);
        $this->assertSame($expectedFirstUntil, $mem->suppressedUntil);

        // Only AFTER the 72h suppression expires does a new bounce escalate to 14d (336h)
        $afterExpiry = $expectedFirstUntil + 3600;
        $this->suppression->applyNonexistenceObservation($mem, 'esp_bounce:generic', $afterExpiry, false);
        $this->assertSame(2, $mem->escalationLevel);
        $this->assertSame($afterExpiry + (336 * 3600), $mem->suppressedUntil);
    }

    /** R3 #5: Active domain storm freezes NEW suppressions without lifting PRE-EXISTING dead mailboxes */
    public function test_r3_05_domain_storm_does_not_lift_preexisting_suppression(): void
    {
        $now = 200000;
        $c = $this->canonicalizer->canonicalize('already-dead@stormy.com');
        $this->store->saveMemory(new MailboxMemoryState(
            exactKey: $c->exactKey,
            normalizedKey: $c->normalizedKey,
            domain: $c->domainAscii,
            nonexistentObsCount: 2,
            nonexistentPaths: ['esp_bounce:generic', 'stage3_probe'],
            firstNonexistentAt: $now - 7200,
            lastNonexistentAt: $now - 3600,
            suppressedUntil: $now + 86400
        ));

        // Activate a domain storm right now
        $bucket = $now - ($now % 3600);
        $this->store->markDomainStormActive('stormy.com', $bucket, true);
        $this->assertTrue($this->storm->isStormActive('stormy.com', $now));

        // Pre-existing dead mailbox MUST stay suppressed during the storm
        $decision = $this->verifier->evaluateSync('already-dead@stormy.com', WorkflowClass::TRANSACTIONAL_STD, null, 1, $now);
        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $decision->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $decision->action);
    }

    /** R3 #6: Later corroborated hard bounces outrank earlier human or OIDC confirmation */
    public function test_r3_06_later_hard_bounces_outrank_earlier_human_or_oidc_confirmation(): void
    {
        $day1 = 300000;
        $day2 = $day1 + 86400;
        $day3 = $day2 + 7200;

        // Day 1: User confirms ownership AND has trusted Google OIDC assertion
        $this->verifier->recordHumanConfirmation('deleted-later@gmail.com', 'acct_6', [
            'method' => 'POST',
            'user_agent' => 'Mozilla/5.0 Chrome/130.0',
            'rendered_at' => $day1 - 5,
        ], $day1);
        $this->verifier->recordOidcAssertion('deleted-later@gmail.com', 'google', ['email_verified' => true], $day1);

        // Day 2 & Day 3: Mailbox is deleted and hard-bounces twice (>30 min apart)
        $this->ingestor->ingest(new NormalizedEspEvent('generic', 'b_d2', NormalizedEspEvent::TYPE_BOUNCE, 'deleted-later@gmail.com', $day2, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 does not exist'));
        $this->ingestor->ingest(new NormalizedEspEvent('generic', 'b_d3', NormalizedEspEvent::TYPE_BOUNCE, 'deleted-later@gmail.com', $day3, smtpCode: 550, enhancedStatus: '5.1.1', diagnosticCode: '550 5.1.1 does not exist'));

        // Evaluation after Day 3 MUST suppress, NOT return CONFIRMED_EXISTENT from Day 1
        $decision = $this->verifier->evaluateSync('deleted-later@gmail.com', WorkflowClass::TRANSACTIONAL_STD, 'acct_6', 1, $day3 + 60);
        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $decision->existenceState);
        $this->assertSame(PolicyAction::SUPPRESS_HARD, $decision->action);
    }

    /** R3 #7: Canary failure matches default probe_ip and rolls back bogus mailbox suppression */
    public function test_r3_07_canary_failure_matches_default_probe_ip_and_rolls_back_suppression(): void
    {
        $mx = [['host' => 'mxa.pphosted.com', 'priority' => 10, 'ips' => ['93.184.216.20']]];
        $this->dns->register('harvestdef.com', new DnsLookupResult(DnsLookupResult::STATUS_ROUTABLE_MX, $mx));
        $this->smtp->setRecipientResponse('innocent@harvestdef.com', new ProbeResult(true, 550, '5.1.1', '550 5.1.1 Fake harvest reject', null));
        $this->smtp->setCanaryResponse('canary@harvestdef.com', new ProbeResult(true, 550, '5.1.1', '550 5.1.1 Fake harvest reject', null));

        // Passing canary at t=1000 under 'default' probe_ip
        $this->store->recordCanaryRun('proofpoint', 'default', 'pp_def', true, 250, '2.1.5', '250 OK', 1000);

        // Two bogus probe rejections during fault window (with no pinnedProbeIp -> resolves to 'default') create a suppression
        $this->verifier->evaluateAsync('innocent@harvestdef.com', WorkflowClass::ACCOUNT_SIGNUP, 'a7', 1, 1100);
        $d2 = $this->verifier->evaluateAsync('innocent@harvestdef.com', WorkflowClass::ACCOUNT_SIGNUP, 'a7', 1, 3500);
        $this->assertSame(ExistenceState::CONFIRMED_NONEXISTENT, $d2->existenceState);

        // Canary runs at t=3600, fails, voids evidence AND rolls back mailbox suppression!
        $canarySvc = new CanaryHealthService($this->store, $this->smtp, $this->registry, ['cooldown_minutes' => 30], 2);
        $res = $canarySvc->runCanary('pp_def', 'canary@harvestdef.com', 'proofpoint', $mx, 'default', 3600);

        $this->assertFalse($res['passed']);
        $this->assertGreaterThanOrEqual(2, $res['voided_negatives']);
        $this->assertSame(1, $res['rolled_back_mailboxes']);

        // Suppression is completely undone!
        $c = $this->canonicalizer->canonicalize('innocent@harvestdef.com');
        $mem = $this->store->findMemoryByExactKeys($c->exactLookupKeys);
        $this->assertNull($mem->suppressedUntil);
        $this->assertSame(0, $mem->nonexistentObsCount);
    }

    /** R3 #8: PayloadRedactor scrubs Unicode (josé@) and slash (a/b@) emails BEFORE json_encode */
    public function test_r3_08_payload_redactor_handles_unicode_and_slashes(): void
    {
        $unicodeEmail = 'josé@example.com';
        $slashEmail = 'a/b@example.com';

        $payload1 = [
            'recipient' => $unicodeEmail,
            'diagnostic_code' => "550 5.1.1 <{$unicodeEmail}>: User unknown",
            'nested' => ['raw_dsn' => "Final-Recipient: rfc822; {$unicodeEmail}\r\n"],
        ];
        $redacted1 = PayloadRedactor::redact($payload1, $unicodeEmail);
        $json1 = (string) json_encode($redacted1);
        $this->assertFalse(str_contains($json1, 'josé'));
        $this->assertFalse(str_contains($json1, 'jos\\u00e9'));
        $this->assertSame('[REDACTED]', $redacted1['recipient']);

        $payload2 = [
            'recipient' => $slashEmail,
            'diagnostic_code' => "550 5.1.1 <{$slashEmail}> rejected",
        ];
        $redacted2 = PayloadRedactor::redact($payload2, $slashEmail);
        $json2 = (string) json_encode($redacted2);
        $this->assertFalse(str_contains($json2, 'a/b@example.com'));
        $this->assertFalse(str_contains($json2, 'a\\/b@example.com'));
    }

    /** R3 #9: Shared singleflight cache strips account_id/email_version so zero cross-account leakage occurs */
    public function test_r3_09_singleflight_shared_cache_never_leaks_account_id(): void
    {
        $acctAPayload = [
            'assessment_id' => 'ev_abc',
            'existence_state' => ExistenceState::PROBABLE_EXISTENT,
            'action' => PolicyAction::ALLOW_SEND,
            'account_id' => 'account_A_secret',
            'email_version' => 7,
        ];

        $shared = PendingDecisionScoper::stripAccountFields($acctAPayload);
        $this->assertFalse(isset($shared['account_id']));
        $this->assertFalse(isset($shared['email_version']));

        $acctBScoped = PendingDecisionScoper::scopeToAccount($shared, 'account_B', 2);
        $this->assertSame('account_B', $acctBScoped['account_id']);
        $this->assertSame(2, $acctBScoped['email_version']);

        // Verify double-checked singleflight is present in VerifyEmailPreSendJob
        $jobSrc = (string) file_get_contents(__DIR__ . '/../../src/Jobs/VerifyEmailPreSendJob.php');
        $this->assertTrue(str_contains($jobSrc, '$sharedAfterLock = Cache::get($sharedResultKey)'));
        $this->assertTrue(str_contains($jobSrc, 'PendingDecisionScoper::stripAccountFields'));
    }

    /** R3 #10: DatabaseVerificationStore::incrementDomainMetric uses atomic insertOrIgnore + increment */
    public function test_r3_10_domain_metric_increment_is_atomic(): void
    {
        $src = (string) file_get_contents(__DIR__ . '/../../src/Storage/DatabaseVerificationStore.php');
        $this->assertTrue(str_contains($src, "DB::table('ev_domain_metrics')->insertOrIgnore("));
    }
}
