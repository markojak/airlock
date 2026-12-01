import assert from "node:assert/strict";
import { test } from "node:test";
import { makeKeys, signVerdict, verifyVerdict } from "../src/core/sign.ts";

const HASH =
  "sha512-41Cifkg6e8TylSpdtTpeLVMqvSBEVzTttHvERD741+pnZ8ANv0004MRL43QKPDlK9cGvNp6NZWZUBlbGXYxxng==";

test("accepts a verdict only with its own signature and key", async () => {
  const keys = await makeKeys();
  const other = await makeKeys();
  const signature = await signVerdict(keys.privateKey, HASH, "clean", 2);
  assert.equal(await verifyVerdict(keys.publicKey, HASH, "clean", 2, signature), true);
  assert.equal(await verifyVerdict(keys.publicKey, HASH, "malicious", 2, signature), false);
  assert.equal(await verifyVerdict(keys.publicKey, HASH, "clean", 1, signature), false);
  assert.equal(await verifyVerdict(other.publicKey, HASH, "clean", 2, signature), false);
  assert.equal(await verifyVerdict(keys.publicKey, HASH, "clean", 2, "not base64!"), false);
});
