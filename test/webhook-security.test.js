import test from "node:test";
import assert from "node:assert/strict";
import {
  createWebhookSignature,
  InMemoryReplayStore,
  verifyWebhook
} from "../src/index.js";

const secret = "test-secret-with-at-least-32-bytes-long";
const rawBody = Buffer.from(JSON.stringify({ event: "order.created", id: 123 }));
const nonce = "nonce_123456789012345";
const timestamp = String(Math.floor(Date.now() / 1000));

function signedRequest(overrides = {}) {
  const values = { secret, timestamp, nonce, rawBody, ...overrides };
  const generatedSignature = createWebhookSignature(values);
  return {
    ...values,
    signature: overrides.signature ?? generatedSignature,
    replayStore: overrides.replayStore ?? new InMemoryReplayStore()
  };
}

test("accepts a valid signed webhook once", async () => {
  const request = signedRequest();
  assert.deepEqual(await verifyWebhook(request), { valid: true });
});

test("rejects a modified body", async () => {
  const request = signedRequest();
  request.rawBody = Buffer.from(rawBody.toString("utf8") + " ");
  assert.equal((await verifyWebhook(request)).reason, "invalid_signature");
});

test("rejects an invalid signature", async () => {
  const request = signedRequest({ signature: "sha256=" + "0".repeat(64) });
  assert.equal((await verifyWebhook(request)).reason, "invalid_signature");
});

test("rejects a timestamp outside the allowed window", async () => {
  const oldTimestamp = String(Math.floor(Date.now() / 1000) - 600);
  const request = signedRequest({ timestamp: oldTimestamp });
  assert.equal((await verifyWebhook(request)).reason, "timestamp_out_of_tolerance");
});

test("rejects a repeated nonce", async () => {
  const request = signedRequest();
  assert.deepEqual(await verifyWebhook(request), { valid: true });
  assert.equal((await verifyWebhook(request)).reason, "replay_detected");
});

test("scopes replay keys by endpoint prefix", async () => {
  const request = signedRequest();
  assert.deepEqual(await verifyWebhook({ ...request, replayKeyPrefix: "orders" }), { valid: true });
  assert.deepEqual(await verifyWebhook({ ...request, replayKeyPrefix: "billing" }), { valid: true });
});

test("rejects a secret shorter than 32 bytes", async () => {
  const request = signedRequest();
  request.secret = "too-short";
  assert.equal((await verifyWebhook(request)).reason, "invalid_configuration");
});

test("fails closed when the replay store is unavailable", async () => {
  const request = signedRequest({
    replayStore: { async consume() { throw new Error("store unavailable"); } }
  });
  assert.equal((await verifyWebhook(request)).reason, "replay_store_error");
});
