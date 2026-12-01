/** Ed25519 signatures on verdicts. The trusted scanner signs; the CLI checks with the public key. */

const toB64 = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes));
const fromB64 = (s: string) => Uint8Array.from(atob(s), (c) => c.charCodeAt(0));
const ED25519 = { name: "Ed25519" };

const message = (integrity: string, verdict: string, rules: number) =>
  new TextEncoder().encode(`airlock-verdict\n${integrity}\n${verdict}\n${rules}`);

export async function makeKeys() {
  const pair = (await crypto.subtle.generateKey(ED25519, true, [
    "sign",
    "verify",
  ])) as CryptoKeyPair;
  return {
    privateKey: toB64(new Uint8Array(await crypto.subtle.exportKey("pkcs8", pair.privateKey))),
    publicKey: toB64(new Uint8Array(await crypto.subtle.exportKey("raw", pair.publicKey))),
  };
}

export async function signVerdict(
  privateKey: string,
  integrity: string,
  verdict: string,
  rules: number,
) {
  const key = await crypto.subtle.importKey("pkcs8", fromB64(privateKey), ED25519, false, ["sign"]);
  return toB64(
    new Uint8Array(await crypto.subtle.sign(ED25519, key, message(integrity, verdict, rules))),
  );
}

export async function verifyVerdict(
  publicKey: string,
  integrity: string,
  verdict: string,
  rules: number,
  signature: string,
) {
  try {
    const key = await crypto.subtle.importKey("raw", fromB64(publicKey), ED25519, false, [
      "verify",
    ]);
    return await crypto.subtle.verify(
      ED25519,
      key,
      fromB64(signature),
      message(integrity, verdict, rules),
    );
  } catch {
    return false;
  }
}
