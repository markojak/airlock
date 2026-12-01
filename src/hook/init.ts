import {
  chmodSync,
  existsSync,
  mkdirSync,
  readFileSync,
  realpathSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { delimiter, join, resolve } from "node:path";
import { TOOLS } from "./plan.ts";
import { SHIMS } from "./run.ts";

const MARK = "# airlock";
const LINE = `export PATH="${SHIMS}:$PATH" ${MARK}`;

function rcFile() {
  const shell = process.env.SHELL ?? "";
  if (shell.endsWith("zsh")) return join(homedir(), ".zshrc");
  if (shell.endsWith("bash")) return join(homedir(), ".bashrc");
  return undefined;
}

/**
 * The Node.js that runs Airlock now, by a path that stays the same when Node.js updates:
 * the entry on PATH that leads to it, if there is one.
 */
function stableNode() {
  const real = realpathSync(process.execPath);
  for (const dir of (process.env.PATH ?? "").split(delimiter)) {
    const node = join(dir, "node");
    try {
      if (dir && resolve(dir) !== SHIMS && realpathSync(node) === real) return node;
    } catch {}
  }
  return process.execPath;
}

/** Make a shim for each package manager, and put the shims first on PATH. */
export function init(cli: string) {
  mkdirSync(SHIMS, { recursive: true });
  // The shim uses the Node.js of `init`, because a project can select an older Node.js that cannot run Airlock.
  const node = stableNode();
  for (const tool of TOOLS) {
    const shim = join(SHIMS, tool);
    writeFileSync(
      shim,
      `#!/bin/sh\nnode="\${AIRLOCK_NODE:-${node}}"\n[ -x "$node" ] || node=node\nexec "$node" "${cli}" run ${tool} "$@"\n`,
    );
    chmodSync(shim, 0o755);
  }
  const rc = rcFile();
  if (!rc) return `Add this line to the start file of your shell:\n  ${LINE}`;
  const text = existsSync(rc) ? readFileSync(rc, "utf8") : "";
  if (!text.includes(MARK)) writeFileSync(rc, `${text.trimEnd()}\n${LINE}\n`);
  return `Airlock now checks npm, pnpm, yarn, bun, npx, bunx, pip, uv, uvx, poetry and pipx. Open a new terminal, or run:\n  source ${rc}`;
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
