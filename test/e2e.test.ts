import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { mkdtempSync, readFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { createKernel, directBackend, fetchDistro } from "unkernel";
import { detonate } from "../src/core/detonate.ts";

const skip = !process.env.AIRLOCK_E2E && "set AIRLOCK_E2E=1 to boot a real guest";

const run = (target: string, files?: Record<string, Uint8Array>) =>
  detonate({
    target,
    files,
    boot: async (net) =>
      createKernel({ distro: await fetchDistro("alpine"), net, memoryMiB: 1024 }),
    upstream: directBackend(),
  });

test("catches the credential stealer and its time bomb", { skip, timeout: 900_000 }, async () => {
  const dir = mkdtempSync(join(tmpdir(), "airlock-"));
  const fixture = new URL("fixtures/evil-pkg", import.meta.url);
  const tgz = execFileSync("npm", ["pack", "--silent", "--pack-destination", dir], {
    cwd: fixture,
  });
  const report = await run("npm:/root/evil.tgz", {
    "/root/evil.tgz": readFileSync(join(dir, tgz.toString().trim())),
  });
  const titles = report.findings.map((f) => `${f.phase}: ${f.title}`);
  assert.equal(report.verdict, "malicious", titles.join("\n"));
  assert.ok(titles.some((t) => /^install: Sent the fake AWS .* to collector\.example$/.test(t)));
  assert.ok(titles.includes("install: Read the fake AWS access key (/root/.aws/credentials)"));
  assert.ok(titles.includes("later: Changed /root/.bashrc"));
  assert.ok(!titles.includes("load: Changed /root/.bashrc"));
});

test("finds nothing in a plain package", { skip, timeout: 900_000 }, async () => {
  const report = await run("npm:is-number@7.0.0");
  assert.equal(report.install.exitCode, 0, report.install.output);
  assert.deepEqual(report.findings, []);
  assert.equal(report.verdict, "clean");
});
