import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";
import { errors, type createRemoteJWKSet, type JSONWebKeySet } from "jose";

import { base64UrlDecodeToBytes, base64UrlEncodeBytes } from "./base64";
import type { JWTHeader } from "./types";

/**
 * Software fallback for runtimes without ML-DSA Web Crypto support.
 * Keys must come from the verifier's trusted, cached discovery JWKS.
 * Claim validation is still performed by OidcIdTokenVerifier after this returns.
 */
export async function verifyMlDsaSignature(
  token: string,
  header: JWTHeader,
  remoteJwks: ReturnType<typeof createRemoteJWKSet>,
): Promise<void> {
  if (
    header.alg !== "ML-DSA-65" ||
    (header["b64"] !== undefined && header["b64"] !== true) ||
    (header.crit !== undefined &&
      (header.crit.length === 0 ||
        header.crit.some((name) => name !== "b64") ||
        header["b64"] !== true))
  ) {
    throw new errors.JWSInvalid("Unsupported ML-DSA JWT header");
  }

  const parts = token.split(".");
  if (parts.length !== 3) throw new errors.JWSInvalid("Invalid compact JWS");
  const signature = new Uint8Array(base64UrlDecodeToBytes(parts[2]));
  if (
    signature.length !== 3309 ||
    base64UrlEncodeBytes(signature) !== parts[2]
  ) {
    throw new errors.JWSInvalid("Invalid ML-DSA-65 signature encoding");
  }
  const input = new TextEncoder().encode(parts[0] + "." + parts[1]);
  try {
    const key = await remoteJwks({ alg: header.alg, kid: header.kid });
    // jose converts every subtle.verify exception to false. Call Web Crypto
    // directly here to distinguish missing support from an invalid signature.
    const valid = await crypto.subtle.verify(
      "ML-DSA-65",
      key,
      signature,
      input,
    );
    if (!valid) throw new errors.JWSSignatureVerificationFailed();
    return;
  } catch (error) {
    // DOMException can originate in a different realm (e.g. embedded runtimes).
    // Only the specific unsupported-algorithm error permits software fallback.
    if (
      typeof error !== "object" ||
      error === null ||
      !("name" in error) ||
      error.name !== "NotSupportedError"
    ) {
      throw error;
    }
  }
  verifyWithSoftware(signature, input, header, remoteJwks.jwks());
}

function verifyWithSoftware(
  signature: Uint8Array,
  input: Uint8Array,
  header: JWTHeader,
  jwks: JSONWebKeySet | undefined,
): void {
  const keys =
    jwks?.keys.filter(
      (key) =>
        key.kty === "AKP" &&
        key.alg === "ML-DSA-65" &&
        (header.kid === undefined || key.kid === header.kid) &&
        (key.use === undefined || key.use === "sig") &&
        (key.key_ops === undefined ||
          (Array.isArray(key.key_ops) &&
            key.key_ops.every((op) => typeof op === "string") &&
            key.key_ops.includes("verify"))),
    ) ?? [];
  if (keys.length === 0) throw new errors.JWKSNoMatchingKey();
  if (keys.length !== 1) throw new errors.JWKSMultipleMatchingKeys();
  const key = keys[0];
  // AKP public keys use pub. Never accept private or symmetric key material.
  if (
    typeof key["pub"] !== "string" ||
    key["pub"].length !== 2603 ||
    ["priv", "seed", "d", "k"].some((name) =>
      Object.prototype.hasOwnProperty.call(key, name),
    )
  ) {
    throw new errors.JWKInvalid("Expected a public ML-DSA-65 key");
  }

  const publicKey = base64UrlDecodeToBytes(key["pub"]);
  if (
    publicKey.length !== 1952 ||
    base64UrlEncodeBytes(publicKey) !== key["pub"]
  ) {
    throw new errors.JWKInvalid("Invalid ML-DSA-65 public key encoding");
  }
  // Pure ML-DSA with the empty context required by JOSE, not HashML-DSA.
  if (!ml_dsa65.verify(signature, input, publicKey)) {
    throw new errors.JWSSignatureVerificationFailed();
  }
}
