import assert from "node:assert/strict";
import { test } from "node:test";
import { commandOf, MANAGERS } from "../src/hook/managers.ts";

test("finds the subcommand", () => {
  assert.equal(commandOf(["--silent", "install", "left-pad"]), "install");
  assert.equal(commandOf([]), "");
});

test("knows which commands install packages", () => {
  assert.ok(MANAGERS.npm.installs.has("ci"));
  assert.ok(MANAGERS.pnpm.installs.has("add"));
  assert.ok(MANAGERS.bun.installs.has("a"));
  assert.ok(MANAGERS.yarn.installs.has(""));
  assert.ok(!MANAGERS.npm.installs.has("run"));
});

test("resolves without package code, when the command can", () => {
  assert.deepEqual(MANAGERS.npm.resolve("install", false), [
    "--package-lock-only",
    "--ignore-scripts",
  ]);
  assert.equal(MANAGERS.npm.resolve("ci", false), undefined);
  assert.deepEqual(MANAGERS.yarn.resolve("add", true), ["--mode=update-lockfile"]);
  assert.equal(MANAGERS.yarn.resolve("add", false), undefined);
});
