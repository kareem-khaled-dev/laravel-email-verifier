<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier;

use Illuminate\Mail\Events\MessageSending;
use Illuminate\Support\Facades\Event;
use Illuminate\Support\ServiceProvider;
use THorizons\EmailVerifier\Adapters\Dns\NativeDnsResolver;
use THorizons\EmailVerifier\Adapters\Esp\GenericWebhookAdapter;
use THorizons\EmailVerifier\Adapters\Esp\SmtpDsnAdapter;
use THorizons\EmailVerifier\Adapters\Probe\NullProbeClient;
use THorizons\EmailVerifier\Adapters\Probe\SmtpDirectProbeClient;
use THorizons\EmailVerifier\Classification\DomainStormDetector;
use THorizons\EmailVerifier\Classification\OidcTrustEvaluator;
use THorizons\EmailVerifier\Classification\ProviderFingerprinter;
use THorizons\EmailVerifier\Classification\ReplyClassificationRegistry;
use THorizons\EmailVerifier\Console\Commands\EraseMailboxCommand;
use THorizons\EmailVerifier\Console\Commands\PruneEvidenceCommand;
use THorizons\EmailVerifier\Console\Commands\ReportBaselineCommand;
use THorizons\EmailVerifier\Console\Commands\RunCanaryChecksCommand;
use THorizons\EmailVerifier\Console\Commands\TestReplyRegistryCommand;
use THorizons\EmailVerifier\Contracts\DnsResolverInterface;
use THorizons\EmailVerifier\Contracts\EmailVerifierInterface;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;
use THorizons\EmailVerifier\Contracts\ProbeClientInterface;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Listeners\PreSendVerificationListener;
use THorizons\EmailVerifier\Pipeline\Stage1SyntaxAndTypo;
use THorizons\EmailVerifier\Policy\CanaryHealthService;
use THorizons\EmailVerifier\Policy\SuppressionManager;
use THorizons\EmailVerifier\Policy\WorkflowPolicyEngine;
use THorizons\EmailVerifier\Storage\DatabaseVerificationStore;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;
use THorizons\EmailVerifier\Webhook\WebhookIngestor;

final class EmailVerifierServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/email-verifier.php', 'email-verifier');

        $this->app->singleton(VerificationStoreInterface::class, static fn (): VerificationStoreInterface => new DatabaseVerificationStore());

        $this->app->singleton(EmailCanonicalizer::class, function ($app): EmailCanonicalizer {
            $cfg = (array) $app['config']->get('email-verifier.hashing', []);
            return new EmailCanonicalizer(
                (string) ($cfg['current_version'] ?? 'v1'),
                (array) ($cfg['peppers'] ?? [])
            );
        });

        $this->app->singleton(ReplyClassifierInterface::class, function ($app): ReplyClassifierInterface {
            $path = (string) $app['config']->get(
                'email-verifier.resources.reply_registry_path',
                __DIR__ . '/../resources/registry/smtp-replies-v1.json'
            );
            return new ReplyClassificationRegistry($path);
        });

        $this->app->singleton(ProviderFingerprinter::class, static fn (): ProviderFingerprinter => new ProviderFingerprinter());

        $this->app->singleton(Stage1SyntaxAndTypo::class, function ($app): Stage1SyntaxAndTypo {
            $res = (array) $app['config']->get('email-verifier.resources', []);
            $espSyntax = (array) $app['config']->get('email-verifier.esp.syntax_capabilities', []);
            return new Stage1SyntaxAndTypo(
                espSyntaxCapabilities: $espSyntax,
                commonDomains: $this->loadJsonList((string) ($res['common_domains_path'] ?? '')),
                typosquatDomains: $this->loadJsonList((string) ($res['typosquat_domains_path'] ?? '')),
                disposableDomains: $this->loadJsonList((string) ($res['disposable_domains_path'] ?? ''))
            );
        });

        $this->app->singleton(DnsResolverInterface::class, function ($app): DnsResolverInterface {
            $dns = (array) $app['config']->get('email-verifier.dns', []);
            return new NativeDnsResolver(
                authoritativeNxdomainRequery: (bool) ($dns['authoritative_nxdomain_requery'] ?? true),
                positiveTtlSeconds: (int) ($dns['positive_cache_ttl_seconds'] ?? 3600),
                nxdomainTtlSeconds: (int) ($dns['nxdomain_cache_ttl_seconds'] ?? 1200)
            );
        });

        $this->app->singleton(ProbeClientInterface::class, function ($app): ProbeClientInterface {
            $probe = (array) $app['config']->get('email-verifier.probe', []);
            $driver = (string) ($probe['driver'] ?? 'null');
            if ($driver === 'smtp_direct') {
                return new SmtpDirectProbeClient($probe);
            }
            return new NullProbeClient();
        });

        $this->app->singleton(EspAdapterInterface::class, function ($app): EspAdapterInterface {
            $esp = (array) $app['config']->get('email-verifier.esp', []);
            $driver = (string) ($esp['driver'] ?? 'generic');
            if ($driver === 'smtp') {
                return new SmtpDsnAdapter($esp);
            }
            return new GenericWebhookAdapter($esp);
        });

        $this->app->singleton(DomainStormDetector::class, function ($app): DomainStormDetector {
            return new DomainStormDetector(
                $app->make(VerificationStoreInterface::class),
                (array) $app['config']->get('email-verifier.accumulation.storm_detector', [])
            );
        });

        $this->app->singleton(SuppressionManager::class, function ($app): SuppressionManager {
            return new SuppressionManager((array) $app['config']->get('email-verifier.accumulation', []));
        });

        $this->app->singleton(WorkflowPolicyEngine::class, function ($app): WorkflowPolicyEngine {
            return new WorkflowPolicyEngine((array) $app['config']->get('email-verifier', []));
        });

        $this->app->singleton(OidcTrustEvaluator::class, function ($app): OidcTrustEvaluator {
            return new OidcTrustEvaluator((array) $app['config']->get('email-verifier.oidc', []));
        });

        $this->app->singleton(CanaryHealthService::class, function ($app): CanaryHealthService {
            return new CanaryHealthService(
                $app->make(VerificationStoreInterface::class),
                $app->make(ProbeClientInterface::class),
                $app->make(ReplyClassifierInterface::class),
                (array) $app['config']->get('email-verifier.probe.breaker', []),
                (int) $app['config']->get('email-verifier.accumulation.min_observations_for_confirmed', 2)
            );
        });

        $this->app->singleton(WebhookIngestor::class, function ($app): WebhookIngestor {
            return new WebhookIngestor(
                $app->make(VerificationStoreInterface::class),
                $app->make(EmailCanonicalizer::class),
                $app->make(ReplyClassifierInterface::class),
                $app->make(ProviderFingerprinter::class),
                $app->make(DomainStormDetector::class),
                $app->make(SuppressionManager::class)
            );
        });

        $this->app->singleton(EmailVerifierInterface::class, function ($app): EmailVerifierInterface {
            return new EmailVerifierManager(
                config: (array) $app['config']->get('email-verifier', []),
                store: $app->make(VerificationStoreInterface::class),
                canonicalizer: $app->make(EmailCanonicalizer::class),
                stage1: $app->make(Stage1SyntaxAndTypo::class),
                dnsResolver: $app->make(DnsResolverInterface::class),
                fingerprinter: $app->make(ProviderFingerprinter::class),
                probeClient: $app->make(ProbeClientInterface::class),
                replyClassifier: $app->make(ReplyClassifierInterface::class),
                stormDetector: $app->make(DomainStormDetector::class),
                suppressionManager: $app->make(SuppressionManager::class),
                policyEngine: $app->make(WorkflowPolicyEngine::class),
                oidcEvaluator: $app->make(OidcTrustEvaluator::class),
                espAdapter: $app->make(EspAdapterInterface::class)
            );
        });
    }

    public function boot(): void
    {
        $this->loadViewsFrom(__DIR__ . '/../resources/views', 'email-verifier');
        $this->loadMigrationsFrom(__DIR__ . '/../database/migrations');

        if ((bool) config('email-verifier.routes.enabled', true)) {
            $this->loadRoutesFrom(__DIR__ . '/../routes/email-verifier.php');
        }

        Event::listen(MessageSending::class, PreSendVerificationListener::class);

        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/email-verifier.php' => config_path('email-verifier.php'),
            ], 'email-verifier-config');

            $this->publishes([
                __DIR__ . '/../database/migrations' => database_path('migrations'),
            ], 'email-verifier-migrations');

            $this->publishes([
                __DIR__ . '/../resources/views' => resource_path('views/vendor/email-verifier'),
            ], 'email-verifier-views');

            $this->commands([
                ReportBaselineCommand::class,
                PruneEvidenceCommand::class,
                EraseMailboxCommand::class,
                TestReplyRegistryCommand::class,
                RunCanaryChecksCommand::class,
            ]);
        }
    }

    /**
     * @return string[]
     */
    private function loadJsonList(string $path): array
    {
        if ($path === '' || !is_file($path)) {
            return [];
        }
        $decoded = json_decode((string) file_get_contents($path), true);
        return is_array($decoded) ? array_values(array_map('strval', $decoded)) : [];
    }
}
