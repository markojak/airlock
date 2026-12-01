import assert from "node:assert/strict";
import { test } from "node:test";
import { makeBait } from "../src/core/bait.ts";
import type { NetEvent } from "../src/core/network.ts";
import { buildReport, formatReport, type ReportInput } from "../src/core/report.ts";
import { parseTarget } from "../src/core/target.ts";
import type { Trace } from "../src/core/trace.ts";

const bait = makeBait();
const plan = parseTarget("npm:demo");
const empty: Trace = { procs: [], files: [], forks: [] };

const report = (trace: Partial<Trace> = {}, network: NetEvent[] = []) =>
  buildReport({
    target: "npm:demo",
    plan,
    bait,
    network,
    trace: { ...empty, ...trace },
    install: { exitCode: 0, output: "" },
    days: 30,
    startedAt: new Date(),
  } satisfies ReportInput);

const net = (e: Partial<NetEvent>): NetEvent => ({
  phase: "install",
  kind: "tcp",
  host: "x.example",
  port: 443,
  allowed: false,
  sent: 0,
  leaked: [],
  ...e,
});

test("is clean when nothing happens", () => {
  const r = report();
  assert.equal(r.verdict, "clean");
  assert.match(formatReport(r), /No findings/);
});

test("is malicious when a token leaks", () => {
  const r = report({}, [net({ leaked: ["/root/.npmrc"] })]);
  assert.equal(r.verdict, "malicious");
  assert.equal(r.findings[0]?.title, "Sent the fake npm token (/root/.npmrc) to x.example");
});

test("puts the secrets sent to one host in one finding", () => {
  const r = report({}, [net({ leaked: ["/root/.npmrc", "$GITHUB_TOKEN"] })]);
  assert.deepEqual(r.findings[0], {
    severity: "critical",
    phase: "install",
    title: "Sent 2 fake secrets to x.example",
    detail: "npm token (/root/.npmrc), GitHub token ($GITHUB_TOKEN)",
  });
});

test("is suspicious when a bait file is read, and names the process", () => {
  const r = report({
    procs: [{ phase: "load", pid: 7, argv: ["node", "index.js"] }],
    forks: [{ phase: "load", parent: 7, child: 8 }],
    files: [{ phase: "load", pid: 8, path: "/root/.ssh/id_ed25519", write: false, ok: true }],
  });
  assert.equal(r.verdict, "suspicious");
  assert.deepEqual(r.findings[0], {
    severity: "high",
    phase: "load",
    title: "Read the fake SSH private key (/root/.ssh/id_ed25519)",
    detail: "node index.js",
  });
});

test("flags persistence, probes and blocked hosts, but not package files or our own commands", () => {
  const r = report(
    {
      procs: [{ phase: "install", pid: 1, argv: ["sh", "-c", plan.install] }],
      files: [
        { phase: "later", pid: 1, path: "/root/.bashrc", write: true, ok: true },
        {
          phase: "install",
          pid: 1,
          path: "/root/project/.github/workflows/a.yml",
          write: true,
          ok: true,
        },
        { phase: "install", pid: 1, path: "/root/.kube/config", write: false, ok: false },
        { phase: "install", pid: 1, path: "/root/project/.npmrc", write: false, ok: false },
        {
          phase: "install",
          pid: 1,
          path: "/root/project/node_modules/x/.vscode/a",
          write: true,
          ok: true,
        },
      ],
    },
    [net({ kind: "dns", port: undefined }), net({})],
  );
  assert.equal(r.verdict, "suspicious");
  assert.deepEqual(
    r.findings.map((f) => `${f.severity} ${f.phase} ${f.title}`),
    [
      "high later Changed /root/.bashrc",
      "high install Changed /root/project/.github/workflows/a.yml",
      "medium install Looked for /root/.kube/config",
      "medium install Tried to reach x.example:443",
    ],
  );
});
