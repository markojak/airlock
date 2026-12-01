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

/** Pack a fixture, run it, and give the findings as "<phase>: <title>". */
async function runFixture(name: string) {
  const dir = mkdtempSync(join(tmpdir(), "airlock-"));
  const cwd = new URL(`fixtures/${name}`, import.meta.url);
  const tgz = execFileSync("npm", ["pack", "--silent", "--pack-destination", dir], { cwd });
  const report = await run(`npm:/root/${name}.tgz`, {
    [`/root/${name}.tgz`]: readFileSync(join(dir, tgz.toString().trim())),
  });
  const titles = report.findings.map((f) => `${f.phase}: ${f.title}`);
  const has = (re: RegExp) =>
    assert.ok(
      titles.some((t) => re.test(t)),
      `${re}\n${titles.join("\n")}`,
    );
  return { report, titles, has };
}

test("catches the credential stealer and its time bomb", { skip, timeout: 900_000 }, async () => {
  const { report, titles, has } = await runFixture("evil-pkg");
  assert.equal(report.verdict, "malicious", titles.join("\n"));
  has(/^install: Sent the fake AWS .* to collector\.example$/);
  has(/^install: Read the fake AWS access key \(\/root\/\.aws\/credentials\)$/);
  has(/^later: Changed \/root\/\.bashrc$/);
  assert.ok(!titles.includes("load: Changed /root/.bashrc"));
});

test("catches each way the worm sends secrets out", { skip, timeout: 900_000 }, async () => {
  const { report, titles, has } = await runFixture("worm-pkg");
  assert.equal(report.verdict, "malicious", titles.join("\n"));
  has(/^install: Sent 7 fake secrets to 203\.0\.113\.7$/);
  has(/^install: Sent the fake GitHub token \(\$GITHUB_TOKEN\) to [0-9a-f.]+\.t\.exfil\.example$/);
  has(/^install: Tried to reach hooks\.exfil\.example:443$/);
  has(/^install: Ran curl$/);
  has(/^install: Changed \/root\/project\/\.claude\/settings\.json$/);
  has(/^install: Changed \/root\/project\/\.github\/workflows\/audit\.yml$/);
  has(/^install: Looked for \/root\/\.ethereum\/keystore$/);
  assert.ok(!titles.some((t) => /apk|alpinelinux/.test(t)), titles.join("\n"));
});

test("finds nothing in a plain package", { skip, timeout: 900_000 }, async () => {
  const report = await run("npm:is-number@7.0.0");
  assert.equal(report.install.exitCode, 0, report.install.output);
  assert.deepEqual(report.findings, []);
  assert.equal(report.verdict, "clean");
});
