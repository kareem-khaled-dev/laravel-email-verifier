<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Console\Commands;

use Illuminate\Console\Command;
use THorizons\EmailVerifier\Contracts\ReplyClassifierInterface;

final class TestReplyRegistryCommand extends Command
{
    // Bug #13: Use '=any' instead of '=*' (in Laravel Artisan, '=*' declares an array option!)
    protected $signature = 'email-verifier:test-reply {raw : Raw SMTP/DSN reply string} {--provider=any : Provider family (gmail, microsoft_365, yahoo, custom, or any)}';
    protected $description = 'Inspect how a raw SMTP or DSN bounce reply is classified by the versioned Reply-Classification Registry.';

    public function handle(ReplyClassifierInterface $classifier): int
    {
        $raw = (string) $this->argument('raw');
        $opt = $this->option('provider');
        $provider = is_string($opt) && $opt !== '' && strtolower($opt) !== 'any' ? $opt : '*';

        $res = $classifier->classify($provider, null, null, $raw);

        $this->table(
            ['Registry Version', 'Rule ID', 'Evidence Class', 'Polarity', 'Confidence'],
            [[$res->registryVersion, $res->ruleId, $res->evidenceClass, $res->polarity, $res->confidence]]
        );

        return self::SUCCESS;
    }
}
