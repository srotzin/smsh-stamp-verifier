/**
 * Tests for small-order public key rejection (GitHub issue #1).
 *
 * A small-order Ed25519 point A satisfies [8]A = identity. Used as a public
 * key it carries no secret: a signature with S = 0 and a small-order R
 * satisfies the cofactored verification equation for every message, so a
 * forged receipt would verify. verify() must refuse such keys outright.
 *
 * NOTE: Real curve arithmetic, no mocks. The vectors below are the complete
 * set of small-order encodings accepted by the ZIP-215 decoding rules that
 * @noble/ed25519 applies during verification: the 8 canonical encodings plus
 * the 6 non-canonical aliases.
 *
 * @license Apache-2.0
 * @copyright Copyright 2026 Hive Civilization
 */

import { describe, it, expect } from "vitest";
import * as ed from "@noble/ed25519";
import { sha512 } from "@noble/hashes/sha512";
import { verify, DEFAULT_VERIFIER_PUBKEY_B64U } from "../src/verify.js";
import { canonicalize } from "../src/canonicalize.js";
import type { SmshReceipt } from "../src/types.js";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { join, dirname } from "node:path";

ed.etc.sha512Sync = (...m: Uint8Array[]) => sha512(ed.etc.concatBytes(...m));

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

function b64uEncode(bytes: Uint8Array): string {
  const b64 = btoa(String.fromCharCode(...bytes));
  return b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=/g, "");
}

function b64uDecode(input: string): Uint8Array {
  const base64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = base64.padEnd(
    base64.length + ((4 - (base64.length % 4)) % 4),
    "="
  );
  const binary = atob(padded);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
  return bytes;
}

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function makePayload(): Omit<SmshReceipt, "sig"> {
  return {
    v: "smsh-stamp/1",
    alg: "ed25519",
    kid: "forged-key-001",
    stamped_at: new Date().toISOString(),
    subject: {
      kind: "tool-call",
      input_hash: b64uEncode(new Uint8Array(32)),
      output_hash: b64uEncode(new Uint8Array(32)),
    },
    council: null,
    lineage: null,
  };
}

function signReceipt(
  payload: Omit<SmshReceipt, "sig">,
  privKey: Uint8Array
): SmshReceipt {
  const canonical = canonicalize(payload as unknown as Record<string, unknown>);
  const sig = ed.sign(new TextEncoder().encode(canonical), privKey);
  return { ...payload, sig: b64uEncode(sig) };
}

/**
 * Forged signatures that need no private key. Each has S = 0 and a
 * small-order R, which satisfies [8][S]B = [8]R + [8][k]A whenever A is
 * small-order, regardless of the message.
 */
function forgedSignatures(keyBytes: Uint8Array): Array<[string, Uint8Array]> {
  const allZero = new Uint8Array(64);
  const identityR = new Uint8Array(64);
  identityR[0] = 1;
  const keyAsR = new Uint8Array(64);
  keyAsR.set(keyBytes, 0);
  return [
    ["all-zero signature", allZero],
    ["R = identity, S = 0", identityR],
    ["R = the key itself, S = 0", keyAsR],
  ];
}

// ---------------------------------------------------------------------------
// Vectors
// ---------------------------------------------------------------------------

/** The 8 points of the 8-torsion subgroup, canonical encodings. */
const CANONICAL_SMALL_ORDER: Array<[string, string]> = [
  ["identity (order 1)", "0100000000000000000000000000000000000000000000000000000000000000"],
  ["order 2", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"],
  ["order 4 (all-zero bytes)", "0000000000000000000000000000000000000000000000000000000000000000"],
  ["order 4 (sign bit set)", "0000000000000000000000000000000000000000000000000000000000000080"],
  ["order 8 (a)", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05"],
  ["order 8 (b)", "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85"],
  ["order 8 (c)", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a"],
  ["order 8 (d)", "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa"],
];

/**
 * Non-canonical encodings of the same points. Strict RFC 8032 decoding
 * rejects these, but the ZIP-215 rules used during verification accept them.
 */
const NON_CANONICAL_SMALL_ORDER: Array<[string, string]> = [
  ["identity, sign bit set", "0100000000000000000000000000000000000000000000000000000000000080"],
  ["identity, y = p + 1", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"],
  ["identity, y = p + 1, sign bit set", "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"],
  ["order 2, sign bit set", "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"],
  ["order 4, y = p", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f"],
  ["order 4, y = p, sign bit set", "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff"],
];

const ALL_SMALL_ORDER = [...CANONICAL_SMALL_ORDER, ...NON_CANONICAL_SMALL_ORDER];

// ---------------------------------------------------------------------------
// The exact scenario from issue #1
// ---------------------------------------------------------------------------

describe("small-order keys — issue #1 reproduction", () => {
  it("rejects an all-zero public key with an all-zero signature", async () => {
    const receipt: SmshReceipt = {
      ...makePayload(),
      sig: b64uEncode(new Uint8Array(64)),
    };
    const result = await verify(receipt, {
      pubkeyB64u: b64uEncode(new Uint8Array(32)),
    });
    expect(result.valid).toBe(false);
    if (!result.valid) {
      expect(result.error.reason).toBe("key_unknown");
      expect(result.error.message).toMatch(/small-order/);
    }
  });

  it("rejects the identity public key with a forged signature", async () => {
    const identity = new Uint8Array(32);
    identity[0] = 1;
    for (const [, sig] of forgedSignatures(identity)) {
      const receipt: SmshReceipt = { ...makePayload(), sig: b64uEncode(sig) };
      const result = await verify(receipt, { pubkeyB64u: b64uEncode(identity) });
      expect(result.valid).toBe(false);
      if (!result.valid) expect(result.error.reason).toBe("key_unknown");
    }
  });
});

// ---------------------------------------------------------------------------
// Every small-order encoding
// ---------------------------------------------------------------------------

describe("small-order keys — vector sanity", () => {
  it("covers all 8 distinct points of the 8-torsion subgroup", () => {
    const points = CANONICAL_SMALL_ORDER.map(([, hex]) =>
      ed.ExtendedPoint.fromHex(hexToBytes(hex), false)
    );
    expect(points.length).toBe(8);
    for (let i = 0; i < points.length; i++) {
      for (let j = i + 1; j < points.length; j++) {
        expect(points[i]!.equals(points[j]!), `points ${i} and ${j}`).toBe(false);
      }
    }
  });

  it.each(ALL_SMALL_ORDER)("%s: 8·A is the identity", (_name, hex) => {
    const point = ed.ExtendedPoint.fromHex(hexToBytes(hex), true);
    // Independent of the check under test: three plain doublings give 8·A.
    expect(point.double().double().double().is0()).toBe(true);
  });

  it.each(NON_CANONICAL_SMALL_ORDER)(
    "%s: is rejected by strict decoding but accepted by ZIP-215 decoding",
    (_name, hex) => {
      const bytes = hexToBytes(hex);
      expect(() => ed.ExtendedPoint.fromHex(bytes, false)).toThrow();
      expect(() => ed.ExtendedPoint.fromHex(bytes, true)).not.toThrow();
    }
  );
});

describe("small-order keys — forged receipts are rejected", () => {
  it.each(ALL_SMALL_ORDER)("%s", async (_name, hex) => {
    const keyBytes = hexToBytes(hex);
    const pubkeyB64u = b64uEncode(keyBytes);
    for (const [sigName, sig] of forgedSignatures(keyBytes)) {
      const receipt: SmshReceipt = { ...makePayload(), sig: b64uEncode(sig) };
      const result = await verify(receipt, { pubkeyB64u });
      expect(result.valid, `forged with ${sigName}`).toBe(false);
      if (!result.valid) {
        expect(result.error.reason, `forged with ${sigName}`).toBe("key_unknown");
      }
    }
  });

  it("rejects a small-order key even when the receipt carries a genuine signature", async () => {
    const privKey = ed.utils.randomPrivateKey();
    const receipt = signReceipt(makePayload(), privKey);
    for (const [, hex] of ALL_SMALL_ORDER) {
      const result = await verify(receipt, {
        pubkeyB64u: b64uEncode(hexToBytes(hex)),
      });
      expect(result.valid).toBe(false);
      if (!result.valid) expect(result.error.reason).toBe("key_unknown");
    }
  });

  it("rejects the small-order key before looking at the signature", async () => {
    // A signature of the wrong length would normally report
    // signature_invalid; the key check must fire first.
    const receipt: SmshReceipt = {
      ...makePayload(),
      sig: b64uEncode(new Uint8Array(10)),
    };
    const result = await verify(receipt, {
      pubkeyB64u: b64uEncode(new Uint8Array(32)),
    });
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.error.reason).toBe("key_unknown");
  });
});

// ---------------------------------------------------------------------------
// Legitimate keys are unaffected
// ---------------------------------------------------------------------------

describe("small-order keys — legitimate keys are unaffected", () => {
  it("the default embedded key is a full-order point", () => {
    const point = ed.ExtendedPoint.fromHex(
      b64uDecode(DEFAULT_VERIFIER_PUBKEY_B64U),
      false
    );
    expect(point.isSmallOrder()).toBe(false);
    expect(point.isTorsionFree()).toBe(true);
    expect(point.double().double().double().is0()).toBe(false);
  });

  it("the default key still reaches the signature check", async () => {
    // Signed with an unrelated key, so the default anchor must report a
    // signature mismatch, not a key rejection.
    const receipt = signReceipt(makePayload(), ed.utils.randomPrivateKey());

    const viaDefault = await verify(receipt);
    expect(viaDefault.valid).toBe(false);
    if (!viaDefault.valid) expect(viaDefault.error.reason).toBe("signature_invalid");

    const viaExplicit = await verify(receipt, {
      pubkeyB64u: DEFAULT_VERIFIER_PUBKEY_B64U,
    });
    expect(viaExplicit).toEqual(viaDefault);
  });

  it("freshly generated keys still verify their own receipts", async () => {
    for (let i = 0; i < 25; i++) {
      const privKey = ed.utils.randomPrivateKey();
      const pubkeyB64u = b64uEncode(ed.getPublicKey(privKey));
      const receipt = signReceipt(makePayload(), privKey);
      const result = await verify(receipt, { pubkeyB64u });
      expect(result.valid).toBe(true);
    }
  });

  it("the committed fixture key still verifies the committed fixtures", async () => {
    const fixturesDir = join(dirname(fileURLToPath(import.meta.url)), "fixtures");
    const keypair = JSON.parse(
      readFileSync(join(fixturesDir, "test_keypair.json"), "utf-8")
    ) as { pubKeyB64u: string };
    for (const name of [
      "valid_llm_call.json",
      "valid_tool_call_with_council.json",
      "valid_lineage_depth3.json",
    ]) {
      const fixture = JSON.parse(
        readFileSync(join(fixturesDir, name), "utf-8")
      ) as SmshReceipt;
      const result = await verify(fixture, { pubkeyB64u: keypair.pubKeyB64u });
      expect(result.valid, name).toBe(true);
    }
  });

  it("bytes that are not a curve point are still rejected", async () => {
    // y = 2 has no matching x on the curve, so this is not a point at all.
    const notAPoint = new Uint8Array(32);
    notAPoint[0] = 2;
    expect(() => ed.ExtendedPoint.fromHex(notAPoint, true)).toThrow();

    const receipt: SmshReceipt = {
      ...makePayload(),
      sig: b64uEncode(new Uint8Array(64)),
    };
    const result = await verify(receipt, { pubkeyB64u: b64uEncode(notAPoint) });
    expect(result.valid).toBe(false);
    if (!result.valid) expect(result.error.reason).toBe("signature_invalid");
  });
});
