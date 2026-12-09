<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Http\Middleware;

use Closure;
use Illuminate\Http\Request;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;

final class VerifyEspWebhookSignature
{
    public function __construct(
        private EspAdapterInterface $adapter
    ) {
    }

    /**
     * @return mixed
     */
    public function handle(Request $request, Closure $next)
    {
        $rawBody = (string) $request->getContent();
        $headers = $request->headers->all();

        if (!$this->adapter->verifySignature($rawBody, $headers)) {
            return response()->json(['error' => 'Invalid webhook signature or stale timestamp.'], 401);
        }

        return $next($request);
    }
}
