#!/usr/bin/env node
import { existsSync, readFileSync } from "node:fs";
import { basename } from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";
import { api, type SessionPackage, scanInput } from "./core/api.ts";
import { formatReport } from "./core/report.ts";
import { init, uninstall } from "./hook/init.ts";
import { MANAGERS, type ManagerName } from "./hook/managers.ts";
import { run, SERVER } from "./hook/run.ts";
import { scanHere } from "./node.ts";

const HELP = `Usage: airlock <command>

Airlock checks each package that npm, pnpm, yarn or bun installs. It runs new packages
in a temporary Linux machine with fake secrets, and stops the install if a package is bad.

Commands:
  init                 check all installs from now on (adds shims to PATH)
  uninstall            stop the checks
  run <pm> [args]      check and run one package manager command (the shims use this)
  scan [options] <spec>...
                       scan packages here, with no browser. A spec is name@version
                       or the path of a .tgz file
  scanner [--once]     scan the packages that the server asks for (needs AIRLOCK_TOKEN)

Scan options:
  --allow <host>       let package code reach this host ("*" for all); repeat for more
  --days <n>           move the clock this many days before the second import (default 30)
  --json               print the report as JSON

Environment:
  AIRLOCK_SERVER       the Airlock server (now ${SERVER})
  AIRLOCK_OPEN         always, needed or never: when to open the report in the browser
  AIRLOCK_FORCE=1      run the install even if a package is bad
  AIRLOCK_SKIP=1       run the package manager with no check`;

const [command = "", ...rest] = process.argv.slice(2);
const fail = (msg: string): never => {
  console.error(`airlock: ${msg}`);
  process.exit(2);
};

async function scanCommand(args: string[]) {
  const { values, positionals } = parseArgs({
    args,
    allowPositionals: true,
    options: {
      allow: { type: "string", multiple: true },
      days: { type: "string", default: "30" },
      json: { type: "boolean" },
    },
  });
  const days = Number(values.days);
  if (!Number.isInteger(days) || days < 0) fail("--days needs a whole number of 0 or more");
  if (!positionals.length) fail("give one or more packages to scan");
  const files: Record<string, Uint8Array> = {};
  const packages = positionals.map((spec) => {
    if (!existsSync(spec)) return { spec };
    const guest = `/root/${basename(spec)}`;
    files[guest] = readFileSync(spec);
    return { spec: guest };
  });
  const report = await scanHere({
    packages,
    files,
    allow: values.allow,
    days,
    onStep: (step) => !values.json && console.error(`> ${step}`),
  });
  console.log(values.json ? JSON.stringify(report, null, 2) : `\n${formatReport(report)}`);
  return report.verdict === "malicious" || report.verdict === "suspicious" ? 1 : 0;
}

async function scanner(args: string[]) {
  const token = process.env.AIRLOCK_TOKEN ?? fail("set AIRLOCK_TOKEN");
  const once = args.includes("--once");
  const scanAndSave = async (packages: SessionPackage[]) => {
    console.error(`> Scanning ${packages.map((p) => `${p.name}@${p.version}`).join(", ")}`);
    const report = await scanHere(scanInput(packages));
    await api(SERVER, "/api/verdicts", report, token);
    console.error(formatReport(report));
  };
  for (;;) {
    const { packages } = await api<{ packages: SessionPackage[] }>(
      SERVER,
      "/api/queue",
      undefined,
      token,
    );
    try {
      if (packages.length) await scanAndSave(packages);
    } catch {
      // One bad package stops a batch. Scan them one at a time, and drop the ones that fail.
      for (const p of packages) {
        await scanAndSave([p]).catch(async (error) => {
          console.error(`> Cannot scan ${p.name}@${p.version}: ${error}`);
          await api(SERVER, "/api/queue/drop", { integrities: [p.integrity] }, token);
        });
      }
    }
    if (once) return 0;
    if (!packages.length) await new Promise((r) => setTimeout(r, 10_000));
  }
}

try {
  if (command === "init") console.log(init(fileURLToPath(import.meta.url)));
  else if (command === "uninstall") console.log(uninstall());
  else if (command === "run") {
    const [pm = "", ...args] = rest;
    if (!(pm in MANAGERS)) fail(`run needs one of: ${Object.keys(MANAGERS).join(", ")}`);
    process.exit(await run(pm as ManagerName, args));
  } else if (command === "scan") process.exit(await scanCommand(rest));
  else if (command === "scanner") process.exit(await scanner(rest));
  else {
    console.log(HELP);
    process.exit(command === "help" || command === "-h" || command === "--help" ? 0 : 2);
  }
} catch (error) {
  fail(error instanceof Error ? error.message : String(error));
}
