#!/usr/bin/env node
import { existsSync, readFileSync, statSync } from "node:fs";
import { basename } from "node:path";
import { parseArgs } from "node:util";
import { createKernel, directBackend, fetchDistro } from "unkernel";
import { detonate } from "./core/detonate.ts";
import { formatReport } from "./core/report.ts";

const HELP = `Usage: airlock [options] <target>

Run a package in a temporary Linux machine with fake secrets, and report what it does.

Targets:
  npm:<spec>        an npm package, for example npm:left-pad@1.3.0 (the default)
                    or a local file, for example npm:./my-package-1.0.0.tgz
  pypi:<spec>       a PyPI package, for example pypi:requests==2.32.3
                    or a local file, for example pypi:./my_package-1.0.0-py3-none-any.whl
  sh:<https url>    a shell install script, as in curl <url> | sh

Options:
  --allow <host>    let the install reach this host too ("*" for all); repeat for more
  --days <n>        move the clock this many days before the second import (default 30)
  --json            print the report as JSON
  -h, --help        show this help

Exit codes: 0 clean or review, 1 suspicious or malicious, 2 error.`;

const { values, positionals } = parseArgs({
  allowPositionals: true,
  options: {
    allow: { type: "string", multiple: true },
    days: { type: "string", default: "30" },
    json: { type: "boolean" },
    help: { type: "boolean", short: "h" },
  },
});

let [target] = positionals;
if (values.help || !target || positionals.length > 1) {
  console.log(HELP);
  process.exit(values.help ? 0 : 2);
}

const days = Number(values.days);
if (!Number.isInteger(days) || days < 0) {
  console.error("airlock: --days needs a whole number of 0 or more");
  process.exit(2);
}

const files: Record<string, Uint8Array> = {};
const local = /^(?:npm|pypi):(.+)$/.exec(target)?.[1];
if (local && existsSync(local) && statSync(local).isFile()) {
  const guestPath = `/root/${basename(local)}`;
  files[guestPath] = readFileSync(local);
  target = target.replace(local, guestPath);
}

try {
  const distro = await fetchDistro("alpine");
  const report = await detonate({
    target,
    boot: (net) => createKernel({ distro, net, memoryMiB: 1024 }),
    upstream: directBackend(),
    allow: values.allow,
    files,
    days,
    onStep: (step) => !values.json && console.error(`> ${step}`),
  });
  console.log(values.json ? JSON.stringify(report, null, 2) : `\n${formatReport(report)}`);
  process.exit(report.verdict === "malicious" || report.verdict === "suspicious" ? 1 : 0);
} catch (error) {
  console.error(`airlock: ${error instanceof Error ? error.message : error}`);
  process.exit(2);
}
