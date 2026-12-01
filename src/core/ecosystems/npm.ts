import { shQuote } from "../guest.ts";
import type { Ecosystem, Item, ScanPackage } from "./types.ts";

export const REGISTRY = "registry.npmjs.org";
const FLAGS = "--no-audit --no-fund --force";

const isFile = (spec: string) => spec.startsWith("/") || spec.startsWith(".");

/** The package name in `name@version`, or undefined for a file. */
export function nameOf(spec: string): string | undefined {
  if (isFile(spec)) return undefined;
  const at = spec.lastIndexOf("@");
  return at > 0 ? spec.slice(0, at) : spec;
}

interface LockEntry {
  version?: string;
  resolved?: string;
  integrity?: string;
  hasInstallScript?: boolean;
  bin?: Record<string, string>;
}

/** Put the packages in groups where each name occurs one time, because one project holds one version of a name. */
function rounds(packages: ScanPackage[]) {
  const out: ScanPackage[][] = [];
  for (const p of packages) {
    const name = nameOf(p.spec);
    const round = out.find((r) => !name || !r.some((q) => nameOf(q.spec) === name));
    if (round) round.push(p);
    else out.push([p]);
  }
  return out;
}

function findEntry(lock: { packages?: Record<string, LockEntry> }, spec: string) {
  const entries = Object.entries(lock.packages ?? {});
  const name = nameOf(spec);
  const base = spec.split("/").pop() ?? "";
  const hit = name
    ? entries.find(([key]) => key === `node_modules/${name}`)
    : entries.find(([key, e]) => key.startsWith("node_modules/") && e.resolved?.endsWith(base));
  if (!hit) return undefined;
  const [key, e] = hit;
  return {
    name: key.slice(key.lastIndexOf("node_modules/") + 13),
    version: e.version ?? "",
    got: e.integrity,
    scripts: Boolean(e.hasInstallScript),
    bins: Object.keys(e.bin ?? {}),
  };
}

export const npm: Ecosystem = {
  apk: ["nodejs", "nodejs-dev", "npm"],
  setup: `npm config set registry http://${REGISTRY}/ --location=global`,
  hosts: [REGISTRY],

  async download(guest, packages) {
    const items: Item[] = [];
    for (const [r, list] of rounds(packages).entries()) {
      const project = await guest.project(r ? `app-${r}` : "app", {
        "package.json": '{\n  "name": "app",\n  "version": "1.4.2",\n  "private": true\n}\n',
      });
      const install = (specs: string) =>
        guest.user(`cd ${shQuote(project)} && npm install --ignore-scripts ${FLAGS} ${specs}`, {
          NPM_CONFIG_USERCONFIG: "/dev/null",
        });
      guest.step(
        `Downloading ${list.length} npm package${list.length === 1 ? "" : "s"} without scripts`,
      );
      const all = await install(list.map((p) => shQuote(p.spec)).join(" "));
      const failed = new Map<string, string>();
      if (all.exitCode !== 0) {
        // One bad package stops the whole install. Try each package alone.
        for (const p of list) {
          const one = await install(shQuote(p.spec));
          if (one.exitCode !== 0)
            failed.set(p.spec, (one.stderr || one.stdout).trim().split("\n").slice(-3).join("\n"));
        }
      }
      const lockText = await guest.user(`cat ${shQuote(`${project}/package-lock.json`)}`);
      const lock = lockText.exitCode === 0 ? JSON.parse(lockText.stdout) : {};
      for (const p of list) {
        const entry = failed.has(p.spec) ? undefined : findEntry(lock, p.spec);
        const name = entry?.name ?? nameOf(p.spec) ?? p.spec;
        const dir = `${project}/node_modules/${name}`;
        const gyp =
          entry &&
          !entry.scripts &&
          (await guest.user(`[ -f ${shQuote(`${dir}/binding.gyp`)} ]`)).exitCode === 0;
        items.push({
          ...p,
          ecosystem: "npm",
          name,
          version: entry?.version ?? p.spec.slice(name.length + 1),
          project,
          got: entry?.got,
          error: entry ? undefined : (failed.get(p.spec) ?? "npm did not install the package."),
          // node-gyp runs the commands in binding.gyp, also with no install script.
          install:
            entry?.scripts || gyp
              ? `npm rebuild --foreground-scripts --dangerously-allow-all-scripts ${shQuote(name)}`
              : undefined,
          load: `node --input-type=module -e ${shQuote(`await import(${JSON.stringify(name)})`)}`,
          bins: (entry?.bins ?? []).map((b) => `./node_modules/.bin/${shQuote(b)} --version`),
        });
      }
    }
    return items;
  },
};
