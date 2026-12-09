<?php

return [
    /*
    |--------------------------------------------------------------------------
    | Operating Mode & Multi-Level Kill Switches (R05, R26)
    |--------------------------------------------------------------------------
    | 'shadow'  => Collects empirical bounce/delivery telemetry without blocking.
    | 'enforce' => Enforces configured workflow policies on pre-send checks.
    */
    'mode' => env('EV_MODE', 'shadow'),

    'kill_switches' => [
        'global_bypass' => (bool) env('EV_GLOBAL_BYPASS', false),
        'disabled_stages' => array_values(array_filter(explode(',', (string) env('EV_DISABLED_STAGES', 'stage3_probe,stage4_enrichment')))),
        'disabled_providers' => array_values(array_filter(explode(',', (string) env('EV_DISABLED_PROVIDERS', '')))),
        'disabled_workflows' => array_values(array_filter(explode(',', (string) env('EV_DISABLED_WORKFLOWS', '')))),
    ],

    /*
    |--------------------------------------------------------------------------
    | Versioned Keyed Hashing (R23, R24)
    |--------------------------------------------------------------------------
    | HMAC-SHA256 hashes are pseudonymous personal data under GDPR.
    | Keep prior peppers during rotation so reads check both versions cleanly.
    */
    'hashing' => [
        'current_version' => env('EV_PEPPER_VERSION', 'v1'),
        'peppers' => [
            'v1' => env('EV_PEPPER_V1', env('APP_KEY', 'change-me-in-production')),
            // 'v2' => env('EV_PEPPER_V2'),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Workflow Profiles & Developer-Configurable Error Costs (R05, R15, R16, R19, R27)
    |--------------------------------------------------------------------------
    | Customize error costs (c_fp vs c_fn_base), fail-open deadlines, risk-tag
    | handling, and mailer routing per use case.
    */
    'workflows' => [
        'critical_security' => [
            'fail_open' => true,
            'sync_deadline_ms' => (int) env('EV_CRITICAL_SYNC_MS', 150),
            'async_deadline_ms' => (int) env('EV_CRITICAL_ASYNC_MS', 500),
            'allow_probe_suppression' => false,
            'min_independent_bounces_to_suppress' => 3,
            'min_bounce_span_hours' => 24,
            'mailer' => env('EV_CRITICAL_MAILER', null),
            'costs' => [
                'c_fp' => (float) env('EV_CRITICAL_C_FP', 100.0),
                'c_fn_base' => (float) env('EV_CRITICAL_C_FN', 0.25),
                'c_challenge' => (float) env('EV_CRITICAL_C_CHALLENGE', 10.0),
                'pool_bounce_budget_rate' => (float) env('EV_CRITICAL_MAX_BOUNCE_RATE', 0.05),
            ],
            'risk_tags' => [
                'typosquat' => 'require_2fa_for_recovery',
                'disposable' => 'allow',
                'role' => 'allow',
                'trap_risk' => 'allow',
            ],
        ],

        'account_signup' => [
            'fail_open' => true,
            'sync_deadline_ms' => (int) env('EV_SIGNUP_SYNC_MS', 150),
            'async_deadline_ms' => (int) env('EV_SIGNUP_ASYNC_MS', 3000),
            'pending_timeout_seconds' => (int) env('EV_SIGNUP_PENDING_TIMEOUT_SEC', 15),
            'allow_probe_suppression' => true,
            'single_probe_negative_action' => 'challenge_pending_user',
            'decision_ttl_seconds' => 300,
            'costs' => [
                'c_fp' => (float) env('EV_SIGNUP_C_FP', 25.0),
                'c_fn_base' => (float) env('EV_SIGNUP_C_FN', 0.50),
                'c_challenge' => (float) env('EV_SIGNUP_C_CHALLENGE', 2.0),
                'pool_bounce_budget_rate' => (float) env('EV_SIGNUP_MAX_BOUNCE_RATE', 0.02),
            ],
            'uncertain_routing' => [
                'mailer' => env('EV_VERIFY_MAILER', null),
                'max_uncertain_share_per_hour' => (float) env('EV_SIGNUP_UNCERTAIN_CAP', 0.15),
            ],
            'risk_tags' => [
                'typosquat' => 'challenge_highlighted_confirm',
                'disposable' => env('EV_SIGNUP_DISPOSABLE_POLICY', 'allow_tagged'),
                'role' => 'allow_tagged',
                'trap_risk' => 'allow_tagged',
            ],
        ],

        'transactional_std' => [
            'fail_open' => true,
            'sync_deadline_ms' => (int) env('EV_TX_SYNC_MS', 150),
            'async_deadline_ms' => (int) env('EV_TX_ASYNC_MS', 2000),
            'allow_probe_suppression' => true,
            'costs' => [
                'c_fp' => (float) env('EV_TX_C_FP', 15.0),
                'c_fn_base' => (float) env('EV_TX_C_FN', 0.50),
                'c_challenge' => (float) env('EV_TX_C_CHALLENGE', 5.0),
                'pool_bounce_budget_rate' => (float) env('EV_TX_MAX_BOUNCE_RATE', 0.02),
            ],
            'risk_tags' => [
                'typosquat' => 'allow_tagged',
                'disposable' => 'allow',
                'role' => 'allow',
                'trap_risk' => 'allow_tagged',
            ],
        ],

        'marketing_bulk' => [
            'fail_open' => false,
            'sync_deadline_ms' => (int) env('EV_BULK_SYNC_MS', 250),
            'async_deadline_ms' => (int) env('EV_BULK_ASYNC_MS', 10000),
            'allow_probe_suppression' => true,
            'use_stage3_probe' => (bool) env('EV_BULK_USE_STAGE3', false),
            'require_recent_engagement_days' => (int) env('EV_BULK_ENGAGEMENT_DAYS', 365),
            'require_double_opt_in_after_511' => true,
            'costs' => [
                'c_fp' => (float) env('EV_BULK_C_FP', 1.0),
                'c_fn_base' => (float) env('EV_BULK_C_FN', 5.0),
                'c_challenge' => (float) env('EV_BULK_C_CHALLENGE', 0.5),
                'pool_bounce_budget_rate' => (float) env('EV_BULK_MAX_BOUNCE_RATE', 0.01),
            ],
            'risk_tags' => [
                'typosquat' => 'suppress',
                'disposable' => 'suppress',
                'role' => 'suppress',
                'trap_risk' => 'require_re_opt_in',
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Evidence Accumulation, Escalating TTLs & Storm Detector (R01, R15)
    |--------------------------------------------------------------------------
    */
    'accumulation' => [
        'min_observations_for_confirmed' => 2,
        'min_separation_minutes' => 30,
        'escalating_suppression_hours' => [72, 336, 2160], // 3d -> 14d -> 90d
        'impaired_escalation' => [
            'max_52x_failures' => 3,
            'window_days' => 14,
            'temporary_suppression_hours' => 168,
        ],
        'storm_detector' => [
            'enabled' => true,
            'rate_multiplier_threshold' => 3.0,
            'min_events_in_window' => 5,
            'known_good_hit_threshold' => 2,
            'window_minutes' => 60,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Mail / ESP Ingestion & Syntax Capabilities (R07, R22)
    |--------------------------------------------------------------------------
    | Supported drivers out of the box: 'generic' (signed JSON webhooks) and
    | 'smtp' (RFC 3464 DSN / raw SMTP bounce parser).
    */
    'esp' => [
        'driver' => env('EV_ESP_DRIVER', 'generic'),
        'webhook_secret' => env('EV_ESP_WEBHOOK_SECRET', ''),
        'webhook_signature_header' => env('EV_ESP_SIGNATURE_HEADER', 'X-EV-Signature'),
        'webhook_timestamp_header' => env('EV_ESP_TIMESTAMP_HEADER', 'X-EV-Timestamp'),
        'webhook_allowed_ips' => array_values(array_filter(explode(',', (string) env('EV_ESP_ALLOWED_IPS', '')))),
        'webhook_max_skew_seconds' => 300,
        'bidirectional_suppression_sync' => (bool) env('EV_ESP_SUPPRESSION_SYNC', false),
        'generic_field_map' => [
            'event_id' => 'event_id',
            'event_type' => 'event_type',
            'recipient' => 'recipient',
            'timestamp' => 'timestamp',
            'message_id' => 'message_id',
            'assessment_id' => 'metadata.assessment_id',
            'diagnostic_code' => 'diagnostic_code',
            'smtp_code' => 'smtp_code',
            'enhanced_status' => 'enhanced_status',
            'is_esp_suppressed' => 'is_esp_suppressed',
        ],
        'syntax_capabilities' => [
            'allow_quoted_local_part' => (bool) env('EV_ESP_ALLOW_QUOTED_LOCAL', false),
            'allow_smtputf8' => (bool) env('EV_ESP_ALLOW_SMTPUTF8', true),
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | DNS, Abuse Controls & OIDC Trust Table (R06, R08, R21)
    |--------------------------------------------------------------------------
    */
    'dns' => [
        'timeout_ms' => (int) env('EV_DNS_TIMEOUT_MS', 1500),
        'authoritative_nxdomain_requery' => (bool) env('EV_DNS_AUTH_REQUERY', true),
        'nxdomain_cache_ttl_seconds' => 1200,
        'servfail_max_cache_seconds' => 60,
        'positive_cache_ttl_seconds' => 3600,
    ],

    'abuse' => [
        'max_signups_per_ip_per_minute' => (int) env('EV_MAX_SIGNUPS_PER_IP', 10),
        'max_probes_per_domain_per_hour' => (int) env('EV_MAX_PROBES_PER_DOMAIN', 50),
        'uniform_unauthenticated_errors' => (bool) env('EV_UNIFORM_UNAUTH_ERRORS', true),
    ],

    'oidc' => [
        'assertion_ttl_days' => 30,
        'providers' => [
            'google' => [
                'require_email_verified' => true,
                'require_hd_for_workspace' => true,
            ],
            'microsoft_entra' => [
                'require_xms_edov' => true,
            ],
            'apple_private_relay' => [
                'registered_sending_domains' => array_values(array_filter(explode(',', (string) env('EV_APPLE_RELAY_DOMAINS', '')))),
            ],
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Stage 3 Isolated SMTP Probe Configuration (Opt-In, Zero-SMTP Default)
    |--------------------------------------------------------------------------
    | Drivers: 'null' (Zero-SMTP default), 'smtp_direct' (opt-in direct IPv4
    | SMTP prober on dedicated port-25 hosts), or 'http_worker' (isolated worker).
    */
    'probe' => [
        'driver' => env('EV_PROBE_DRIVER', 'null'),
        'egress_ip' => env('EV_PROBE_EGRESS_IP', 'default'),
        'helo_domain' => env('EV_PROBE_HELO_DOMAIN', 'probe.localhost'),
        'mail_from' => env('EV_PROBE_MAIL_FROM', 'verify-probe@probe.localhost'),
        'ipv4_only' => (bool) env('EV_PROBE_IPV4_ONLY', true),
        'connect_timeout_seconds' => 2,
        'read_timeout_seconds' => 2.5,
        'max_session_seconds' => 8,
        'max_mx_hosts' => 2,
        'max_response_bytes' => 4096,
        'allow_invalid_tls_certs' => true,
        'worker_url' => env('EV_PROBE_WORKER_URL', ''),
        'worker_token' => env('EV_PROBE_WORKER_TOKEN', ''),
        'queues' => [
            'signup' => env('EV_QUEUE_SIGNUP', 'ev-signup-priority'),
            'bulk' => env('EV_QUEUE_BULK', 'ev-bulk-low'),
        ],
        'enabled_providers' => array_values(array_filter(explode(',', (string) env('EV_PROBE_ENABLED_PROVIDERS', '')))),
        'canaries' => [
            // 'gmail' => 'canary-gmail@yourdomain.example',
            // 'proofpoint' => 'canary-pp@yourdomain.example',
        ],
        'breaker' => [
            'min_sample_size' => 30,
            'policy_reject_rate_threshold' => 0.05,
            'window_minutes' => 15,
            'cooldown_minutes' => 30,
        ],
    ],

    /*
    |--------------------------------------------------------------------------
    | Routes, Calibration Holdout & GDPR Retention (R03, R10, R11, R17, R24)
    |--------------------------------------------------------------------------
    */
    'routes' => [
        'enabled' => (bool) env('EV_ROUTES_ENABLED', true),
        'prefix' => env('EV_ROUTE_PREFIX', 'email-verifier'),
        'middleware' => ['api'],
        'web_middleware' => ['web'],
    ],

    'human_confirm' => [
        'min_human_delay_seconds' => 2,
        'scanner_user_agents' => [
            'safelinks',
            'proofpoint',
            'mimecast',
            'barracuda',
            'fireeye',
            'headlesschrome',
            'curl',
            'python-requests',
        ],
    ],

    'calibration' => [
        'exploration_holdout_rate' => (float) env('EV_HOLDOUT_RATE', 0.02),
        'target_sample_size_per_segment' => 3000,
    ],

    'retention' => [
        'raw_evidence_days' => (int) env('EV_RETENTION_EVIDENCE_DAYS', 90),
        'assessments_days' => (int) env('EV_RETENTION_ASSESSMENTS_DAYS', 180),
        'aggregates_days' => (int) env('EV_RETENTION_AGGREGATES_DAYS', 730),
        'keep_suppression_tombstone_on_erasure' => (bool) env('EV_ERASURE_KEEP_TOMBSTONE', true),
    ],

    'resources' => [
        'reply_registry_path' => __DIR__ . '/../resources/registry/smtp-replies-v1.json',
        'common_domains_path' => __DIR__ . '/../resources/lists/common-domains.json',
        'typosquat_domains_path' => __DIR__ . '/../resources/lists/typosquat-mx-domains.json',
        'disposable_domains_path' => __DIR__ . '/../resources/lists/disposable-domains.json',
    ],
];
