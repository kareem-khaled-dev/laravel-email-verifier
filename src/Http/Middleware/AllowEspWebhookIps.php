<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Http\Middleware;

use Closure;
use Illuminate\Http\Request;

final class AllowEspWebhookIps
{
    /**
     * @return mixed
     */
    public function handle(Request $request, Closure $next)
    {
        $allowed = (array) config('email-verifier.esp.webhook_allowed_ips', []);
        if (count($allowed) > 0 && !in_array((string) $request->ip(), $allowed, true)) {
            return response()->json(['error' => 'Source IP not allowed.'], 403);
        }

        return $next($request);
    }
}
