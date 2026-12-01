import assert from "node:assert/strict";
import { test } from "node:test";
import { findTokens, makeBait } from "../src/core/bait.ts";

const { tokens, files, env } = makeBait();
const aws = tokens.find((t) => t.label === "AWS secret key");
assert.ok(aws);

test("puts every token in a file or in the environment", () => {
  for (const t of tokens) {
    const where = t.where.startsWith("$") ? env[t.where.slice(1)] : files[t.where];
    assert.ok(where?.includes(t.value), t.where);
  }
});

test("makes new tokens each time", () => {
  assert.notEqual(makeBait().tokens[0]?.value, tokens[0]?.value);
});

test("finds a token as is, in base64 at any offset, and in hex", () => {
  const b64 = (s: string) => Buffer.from(s).toString("base64");
  const hex = Buffer.from(aws.value).toString("hex");
  assert.deepEqual(findTokens(`key=${aws.value}`, tokens), [aws]);
  for (const prefix of ["", "a", "ab", '{"k":"']) {
    assert.deepEqual(findTokens(b64(`${prefix}${aws.value}"}`), tokens), [aws], prefix);
  }
  assert.deepEqual(findTokens(`${hex.slice(0, 60)}.${hex.slice(60)}`, tokens), []);
  assert.deepEqual(findTokens(`${hex.toUpperCase()}.collector.example`, tokens), [aws]);
});

test("finds nothing in other text", () => {
  assert.deepEqual(findTokens("GET /index.html HTTP/1.1\r\nHost: example.com", tokens), []);
});
