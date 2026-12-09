<?php

declare(strict_types=1);

namespace THorizons\EmailVerifier\Http\Controllers;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Throwable;
use THorizons\EmailVerifier\Contracts\EspAdapterInterface;
use THorizons\EmailVerifier\Webhook\WebhookIngestor;

final class WebhookController
{
    public function __construct(
        private EspAdapterInterface $adapter,
        private WebhookIngestor $ingestor
    ) {
    }

    public function handle(Request $request): JsonResponse
    {
        try {
            $rawBody = (string) $request->getContent();
            $payload = is_array($request->all()) ? $request->all() : [];
            $event = $this->adapter->parseEvent($rawBody, $payload);
            $result = $this->ingestor->ingest($event);

            return response()->json($result, $result['status'] === 'dlq' ? 422 : 200);
        } catch (Throwable $e) {
            return response()->json(['accepted' => false, 'error' => $e->getMessage()], 400);
        }
    }
}
