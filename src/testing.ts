// Synthetic fixtures for testing an App Store JWS integration. The fixture
// signing key is public and the root belongs in test verifiers only.

import * as chain from "./testing/test-chain.ts";

function base64Bytes(text: string): Uint8Array<ArrayBuffer> {
  return Uint8Array.from(atob(text), (char) => char.charCodeAt(0));
}

function base64Url(bytes: Uint8Array): string {
  // Spreading a whole payload can exceed the runtime's argument limit.
  const chunkSize = 4096;
  let binary = "";
  for (let offset = 0; offset < bytes.length; offset += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(offset, offset + chunkSize),
    );
  }
  return btoa(binary)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replaceAll("=", "");
}

export const TEST_ROOT = base64Bytes(chain.root);

// An instant inside the test chain's validity, so the tests never read a clock.
export const TEST_CHAIN_VALID_AT_MS = Date.UTC(2030, 0, 1);

export const TEST_CHAIN = {
  good: [chain.leaf, chain.intermediate, chain.root],
  leafWithoutMarker: [chain.leaf_no_marker, chain.intermediate, chain.root],
  intermediateWithoutMarker: [
    chain.leaf,
    chain.intermediate_no_marker,
    chain.root,
  ],
  intermediateNotCa: [chain.leaf, chain.intermediate_not_ca, chain.root],
  noIntermediate: [chain.leaf, chain.root],
  // Names that link, signatures by a key with the right name but not the
  // chain's.
  intermediateWrongSigner: [
    chain.leaf,
    chain.intermediate_wrong_signer,
    chain.root,
  ],
  leafWrongSigner: [chain.leaf_wrong_signer, chain.intermediate, chain.root],
  // Signatures that hold, under names that do not link.
  intermediateWrongIssuer: [
    chain.leaf,
    chain.intermediate_wrong_issuer,
    chain.root,
  ],
  intermediateRenamed: [chain.leaf, chain.intermediate_renamed, chain.root],
} as const;

export function jwsPart(value: unknown): string {
  return base64Url(new TextEncoder().encode(JSON.stringify(value)));
}

// A compact JWS over `payload`, signed by the test leaf the way the App Store
// signs.
export async function signAsAppleTest(
  payload: unknown,
  x5c: readonly string[] = TEST_CHAIN.good,
  alg = "ES256",
): Promise<string> {
  const key = await crypto.subtle.importKey(
    "pkcs8",
    base64Bytes(chain.leaf_key_pkcs8),
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const signingInput = `${jwsPart({ alg, x5c })}.${jwsPart(payload)}`;
  const signature = await crypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    new TextEncoder().encode(signingInput),
  );
  return `${signingInput}.${base64Url(new Uint8Array(signature))}`;
}
