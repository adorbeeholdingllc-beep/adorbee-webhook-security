import { createHmac, timingSafeEqual } from "node:crypto";

const DEFAULT_TOLERANCE_SECONDS = 300;
const MAX_TOLERANCE_SECONDS = 3600;
const SIGNATURE_PREFIX = "sha256=";

function toBodyBuffer(rawBody) {
  if (typeof rawBody === "string") return Buffer.from(rawBody, "utf8");
  if (rawBody instanceof Uint8Array) return Buffer.from(rawBody);
  throw new TypeError("rawBody must be a string or Uint8Array");
}

function validateSigningInputs({ secret, timestamp, nonce, rawBody }) {
  if (typeof secret !== "string" || Buffer.byteLength(secret, "utf8") < 32) {
    throw new TypeError("secret must contain at least 32 UTF-8 bytes");
  }
  if (typeof timestamp !== "string" || !/^\d{10}$/.test(timestamp)) {
    throw new TypeError("timestamp must be a 10-digit Unix timestamp in seconds");
  }
  if (typeof nonce !== "string" || !/^[A-Za-z0-9._~-]{16,128}$/.test(nonce)) {
    throw new TypeError("nonce must be 16-128 safe ASCII characters");
  }
  return toBodyBuffer(rawBody);
}

function calculateDigest({ secret, timestamp, nonce, rawBody }) {
  const body = validateSigningInputs({ secret, timestamp, nonce, rawBody });
  return createHmac("sha256", Buffer.from(secret, "utf8"))
    .update(timestamp, "utf8")
    .update("\n", "utf8")
    .update(nonce, "utf8")
    .update("\n", "utf8")
    .update(body)
    .digest();
}

/**
 * Create the signature for this package's documented signing format.
 *
 * The signed bytes are: timestamp + LF + nonce + LF + exact raw request body.
 * This is a generic format and is not automatically compatible with a provider's
 * proprietary webhook signature scheme.
 */
export function createWebhookSignature({ secret, timestamp, nonce, rawBody }) {
  const digest = calculateDigest({ secret, timestamp, nonce, rawBody });
  return SIGNATURE_PREFIX + digest.toString("hex");
}

/**
 * Verify a webhook and atomically consume its nonce to prevent replay.
 *
 * replayStore.consume(key, expiresAtMs) must atomically return true only the
 * first time a key is stored, and false when that key already exists.
 */
export async function verifyWebhook({
  secret,
  timestamp,
  nonce,
  signature,
  rawBody,
  replayStore,
  replayKeyPrefix = "default",
  toleranceSeconds = DEFAULT_TOLERANCE_SECONDS,
  nowMs = Date.now()
}) {
  if (
    typeof secret !== "string" ||
    Buffer.byteLength(secret, "utf8") < 32 ||
    !replayStore ||
    typeof replayStore.consume !== "function" ||
    !Number.isSafeInteger(toleranceSeconds) ||
    toleranceSeconds < 1 ||
    toleranceSeconds > MAX_TOLERANCE_SECONDS ||
    !Number.isFinite(nowMs) ||
    typeof replayKeyPrefix !== "string" ||
    replayKeyPrefix.length < 1 ||
    replayKeyPrefix.length > 128
  ) {
    return { valid: false, reason: "invalid_configuration" };
  }

  let body;
  let timestampSeconds;
  try {
    body = toBodyBuffer(rawBody);
    if (typeof timestamp !== "string" || !/^\d{10}$/.test(timestamp)) {
      return { valid: false, reason: "invalid_timestamp" };
    }
    if (typeof nonce !== "string" || !/^[A-Za-z0-9._~-]{16,128}$/.test(nonce)) {
      return { valid: false, reason: "invalid_nonce" };
    }
    timestampSeconds = Number(timestamp);
    if (!Number.isSafeInteger(timestampSeconds)) {
      return { valid: false, reason: "invalid_timestamp" };
    }
  } catch {
    return { valid: false, reason: "invalid_request" };
  }

  const nowSeconds = Math.floor(nowMs / 1000);
  if (Math.abs(nowSeconds - timestampSeconds) > toleranceSeconds) {
    return { valid: false, reason: "timestamp_out_of_tolerance" };
  }

  if (typeof signature !== "string" || !/^sha256=[a-f0-9]{64}$/.test(signature)) {
    return { valid: false, reason: "invalid_signature" };
  }

  let expectedDigest;
  try {
    expectedDigest = calculateDigest({ secret, timestamp, nonce, rawBody: body });
  } catch {
    return { valid: false, reason: "invalid_request" };
  }
  const suppliedDigest = Buffer.from(signature.slice(SIGNATURE_PREFIX.length), "hex");
  if (
    suppliedDigest.length !== expectedDigest.length ||
    !timingSafeEqual(suppliedDigest, expectedDigest)
  ) {
    return { valid: false, reason: "invalid_signature" };
  }

  const replayKey = replayKeyPrefix + ":" + nonce;
  // Retain the nonce for two full tolerance windows from receipt. This also
  // covers timestamps that are slightly in the future but still accepted.
  const expiresAtMs = nowMs + toleranceSeconds * 2000;
  let firstUse;
  try {
    firstUse = await replayStore.consume(replayKey, expiresAtMs);
  } catch {
    // Fail closed: never authorize a webhook when replay protection is unavailable.
    return { valid: false, reason: "replay_store_error" };
  }
  if (!firstUse) {
    return { valid: false, reason: "replay_detected" };
  }

  return { valid: true };
}

/**
 * In-memory replay store for local development and tests only.
 * It is process-local and is not suitable for multi-instance production use.
 */
export class InMemoryReplayStore {
  #entries = new Map();

  async consume(key, expiresAtMs) {
    const now = Date.now();
    for (const [storedKey, expiry] of this.#entries) {
      if (expiry <= now) this.#entries.delete(storedKey);
    }

    if (this.#entries.has(key)) return false;
    this.#entries.set(key, expiresAtMs);
    return true;
  }
}
