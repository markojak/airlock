import assert from "node:assert/strict";
import { test } from "node:test";
import { parseTarget, shQuote } from "../src/core/target.ts";

test("parses each kind of target", () => {
  assert.equal(parseTarget("left-pad").ecosystem, "npm");
  assert.equal(parseTarget("npm:@scope/pkg@1.0.0").spec, "@scope/pkg@1.0.0");
  assert.deepEqual(parseTarget("pypi:requests==2.32.3").hosts, [
    "pypi.org",
    "files.pythonhosted.org",
  ]);
  const sh = parseTarget("sh:https://example.com/install.sh");
  assert.deepEqual(sh.hosts, ["example.com"]);
  assert.equal(sh.load, undefined);
});

test("refuses bad targets", () => {
  for (const bad of ["", "npm:", "npm:a b", "sh:http://example.com/x", "sh:not a url"]) {
    assert.throws(() => parseTarget(bad), Error, bad);
  }
});

test("quotes the spec for the shell", () => {
  assert.equal(shQuote("it's"), `'it'\\''s'`);
  assert.ok(parseTarget("npm:x';reboot;'").install.endsWith(`'x'\\'';reboot;'\\'''`));
});
