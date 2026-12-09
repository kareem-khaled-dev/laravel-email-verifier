<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Console\Commands;

use Illuminate\Console\Command;
use THorizons\EmailVerifier\Contracts\VerificationStoreInterface;
use THorizons\EmailVerifier\Support\EmailCanonicalizer;

/**
 * GDPR DSAR erasure command deleting exact & normalized HMAC hashes (resolves R24).
 */
final class EraseMailboxCommand extends Command
{
    protected $signature = 'email-verifier:erase {email : Email address to erase from pseudonymous tables}';
    protected $description = 'Erase pseudonymous email hashes across evidence, assessment, and memory tables (GDPR DSAR).';

    public function handle(VerificationStoreInterface $store, EmailCanonicalizer $canonicalizer): int
    {
        $email = (string) $this->argument('email');
        $canonical = $canonicalizer->canonicalize($email);
        if ($canonical === null) {
            $this->error('Invalid email address format.');
            return self::FAILURE;
        }

        $keepTombstone = (bool) config('email-verifier.retention.keep_suppression_tombstone_on_erasure', true);
        $erased = $store->eraseMailboxData($canonical->exactLookupKeys, $canonical->normalizedLookupKeys, $keepTombstone);

        $this->info("Completed GDPR erasure for mailbox (memory records affected: {$erased}, tombstone retained: " . ($keepTombstone ? 'yes' : 'no') . ').');
        return self::SUCCESS;
    }
}
