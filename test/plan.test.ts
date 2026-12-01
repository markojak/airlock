import assert from "node:assert/strict";
import { mkdirSync, mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createName, plan, positionals } from "../src/hook/plan.ts";

const root = mkdtempSync(join(tmpdir(), "airlock-plan-"));
const app = join(root, "packages", "app");
mkdirSync(app, { recursive: true });
writeFileSync(join(root, "package-lock.json"), "{}");
writeFileSync(join(root, "pnpm-lock.yaml"), "");

test("skips options and their values", () => {
  assert.deepEqual(positionals(["-C", "dir", "add", "--save-dev", "x", "--", "y"]), [
    "add",
    "x",
    "y",
  ]);
});

test("names the create package", () => {
  assert.equal(createName("vite@latest"), "create-vite@latest");
  assert.equal(createName("@scope"), "@scope/create");
  assert.equal(createName("@scope/app@1"), "@scope/create-app@1");
});

test("finds the lockfile of a workspace from a package directory", () => {
  assert.deepEqual(plan("npm", ["install", "left-pad"], app), {
    kind: "project",
    root,
    base: app,
    lockfile: join(root, "package-lock.json"),
    resolve: ["--package-lock-only", "--ignore-scripts"],
  });
  const p = plan("pnpm", ["-C", app, "add", "x"], "/");
  assert.equal(p.kind === "project" && p.lockfile, join(root, "pnpm-lock.yaml"));
});

test("checks packages that run at once or install globally", () => {
  const specs = (tool: Parameters<typeof plan>[0], args: string[]) => {
    const p = plan(tool, args, root);
    return p.kind === "specs" ? p.specs : p.kind;
  };
  assert.deepEqual(specs("npx", ["--yes", "cowsay", "hello"]), ["cowsay"]);
  assert.deepEqual(specs("npm", ["exec", "--package=a", "--package", "b", "--", "run"]), [
    "a",
    "b",
  ]);
  assert.deepEqual(specs("npm", ["create", "vite@latest", "my-app"]), ["create-vite@latest"]);
  assert.deepEqual(specs("npm", ["init", "react-app"]), ["create-react-app"]);
  assert.equal(specs("npm", ["init"]), "pass");
  assert.deepEqual(specs("pnpm", ["dlx", "degit"]), ["degit"]);
  assert.deepEqual(specs("bunx", ["prettier", "."]), ["prettier"]);
  assert.deepEqual(specs("bun", ["x", "tsc"]), ["tsc"]);
  assert.deepEqual(specs("npm", ["install", "-g", "typescript"]), ["typescript"]);
  assert.deepEqual(specs("yarn", ["global", "add", "serve"]), ["serve"]);
  assert.deepEqual(specs("yarn", ["add", "./vendor/x.tgz"]), [join(root, "vendor/x.tgz")]);
  assert.equal(specs("npm", ["run", "build"]), "pass");
});

test("plans Python commands", () => {
  const names = (tool: Parameters<typeof plan>[0], args: string[]) => {
    const p = plan(tool, args, root);
    return p.kind === "python"
      ? p.packages.map((x) => x.spec ?? `${x.name}==${x.version}`)
      : p.kind;
  };
  writeFileSync(join(root, "requirements.txt"), "six==1.17.0\n");
  writeFileSync(join(root, "uv.lock"), '[[package]]\nname = "idna"\nversion = "3.10"\n');
  assert.deepEqual(names("pip", ["install", "requests>=2"]), ["requests>=2"]);
  assert.deepEqual(names("pip3", ["install", "-r", "requirements.txt"]), ["six==1.17.0"]);
  assert.deepEqual(names("uv", ["sync"]), ["idna==3.10"]);
  assert.deepEqual(names("uv", ["add", "httpx"]), ["httpx"]);
  assert.deepEqual(names("uv", ["pip", "install", "rich"]), ["rich"]);
  assert.deepEqual(names("uvx", ["ruff", "check"]), ["ruff"]);
  assert.deepEqual(names("pipx", ["run", "black", "."]), ["black"]);
  assert.equal(names("pip", ["list"]), "pass");
});
