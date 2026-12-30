# ADORBEE Webhook Security

A small, dependency-free Node.js toolkit for HMAC webhook verification, timestamp checks, and replay protection.

> Status: early development (v0.1.0). Review the limitations below before using this in production.

## What it provides

- HMAC-SHA256 signatures over the timestamp, nonce, and exact raw request body.
- Constant-time comparison of the supplied and expected signature digests.
- Timestamp freshness checks with a configurable tolerance.
- A replay-store interface so applications can reject a nonce that has already been used.
- An in-memory replay store for local development and tests.
- No third-party runtime dependencies.

## Requirements

- Node.js 20 or newer.

## Installation

The repository can be cloned directly:

```bash
git clone https://github.com/adorbeeholdingllc-beep/adorbee-webhook-security.git
cd adorbee-webhook-security
npm test
```

The package is not yet published to npm.

## Quick example

The sender and receiver must use the same secret and signing format. Generate a secret with at least 32 random bytes and store it outside source control.

```js
import {
  createWebhookSignature,
  InMemoryReplayStore,
  verifyWebhook
} from "./src/index.js";

const secret = process.env.WEBHOOK_SECRET;
const timestamp = String(Math.floor(Date.now() / 1000));
const nonce = "event_1234567890abcdef";
const rawBody = Buffer.from('{"event":"order.created"}');

const signature = createWebhookSignature({
  secret,
  timestamp,
  nonce,
  rawBody
});

const replayStore = new InMemoryReplayStore();

const result = await verifyWebhook({
  secret,
  timestamp,
  nonce,
  signature,
  rawBody,
  replayStore,
  replayKeyPrefix: "orders",
  toleranceSeconds: 300
});

if (!result.valid) {
  console.error("Webhook rejected:", result.reason);
} else {
  console.log("Webhook signature is valid");
}
```

In a real HTTP server, read the timestamp, nonce, and signature from headers and pass the exact raw request bytes as `rawBody`. Do not parse and re-serialize JSON before verification.

## Signing format

The HMAC-SHA256 input is the UTF-8 timestamp, a line feed, the nonce, another line feed, and the exact raw request body:

```text
timestamp + "\n" + nonce + "\n" + rawBody
```

The signature header value is:

```text
sha256=<64 lowercase hexadecimal characters>
```

The timestamp must be a 10-digit Unix timestamp in seconds. The nonce must contain 16-128 safe ASCII characters.

## Replay store contract

A production replay store must implement:

```js
await replayStore.consume(key, expiresAtMs)
```

It must atomically store a key if it does not already exist, return `true` for the first request, and return `false` for every duplicate until expiry. A Redis implementation can use an atomic `SET key value NX PX ...` operation. Use a separate key prefix for each integration or endpoint.

**The included `InMemoryReplayStore` is process-local. It does not protect a multi-instance deployment and loses its state on restart. Do not use it as the production replay store.**

## Important limitations

- This is a generic signing format, not a drop-in verifier for Stripe, GitHub, Shopify, or other providers. Each provider can define a different signature construction and header format. Use that provider's official specification or SDK.
- This package does not provide an HTTP server, authentication, authorization, rate limiting, request-size limits, persistence, or business-action approval.
- A valid signature proves possession of the shared secret and integrity of the signed bytes. It does not prove that the requested business action is safe or authorized.
- Treat replay-store errors as verification failures. Do not execute the business action if the replay store is unavailable.

See [SECURITY.md](./SECURITY.md) before production use.

## Development

```bash
npm test
```

Tests use Node.js's built-in test runner. There are no third-party runtime dependencies.

## License

MIT. See [LICENSE](./LICENSE).
