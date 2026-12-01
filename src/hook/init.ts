import { chmodSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { MANAGERS } from "./managers.ts";
import { SHIMS } from "./run.ts";

const MARK = "# airlock";
const LINE = `export PATH="${SHIMS}:$PATH" ${MARK}`;

function rcFile() {
  const shell = process.env.SHELL ?? "";
  if (shell.endsWith("zsh")) return join(homedir(), ".zshrc");
  if (shell.endsWith("bash")) return join(homedir(), ".bashrc");
  return undefined;
}

/** Make a shim for each package manager, and put the shims first on PATH. */
export function init(cli: string) {
  mkdirSync(SHIMS, { recursive: true });
  for (const pm of Object.keys(MANAGERS)) {
    const shim = join(SHIMS, pm);
    writeFileSync(shim, `#!/bin/sh\nexec node "${cli}" run ${pm} "$@"\n`);
    chmodSync(shim, 0o755);
  }
  const rc = rcFile();
  if (!rc) return `Add this line to the start file of your shell:\n  ${LINE}`;
  const text = existsSync(rc) ? readFileSync(rc, "utf8") : "";
  if (!text.includes(MARK)) writeFileSync(rc, `${text.trimEnd()}\n${LINE}\n`);
  return `Airlock now checks npm, pnpm, yarn and bun installs. Open a new terminal, or run:\n  source ${rc}`;
}

/** Remove the shims and the PATH line. */
export function uninstall() {
  rmSync(SHIMS, { recursive: true, force: true });
  const rc = rcFile();
  if (rc && existsSync(rc)) {
    const lines = readFileSync(rc, "utf8").split("\n");
    writeFileSync(rc, lines.filter((l) => !l.endsWith(MARK)).join("\n"));
  }
  return "Airlock no longer checks installs. Open a new terminal.";
}
