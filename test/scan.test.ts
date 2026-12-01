import assert from "node:assert/strict";
import { test } from "node:test";
import { nameOf, shQuote } from "../src/core/scan.ts";

test("finds the name in a spec", () => {
  assert.equal(nameOf("is-number@7.0.0"), "is-number");
  assert.equal(nameOf("@types/ms@2.1.0"), "@types/ms");
  assert.equal(nameOf("@types/ms"), "@types/ms");
  assert.equal(nameOf("left-pad"), "left-pad");
  assert.equal(nameOf("/root/x.tgz"), undefined);
});

test("quotes for the shell", () => {
  assert.equal(shQuote("it's"), `'it'\\''s'`);
});
