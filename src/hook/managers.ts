import {
  type LockedPackage,
  parseBunLock,
  parseNpmLock,
  parsePnpmLock,
  parseYarnLock,
} from "./lockfiles.ts";

export type ManagerName = "npm" | "pnpm" | "yarn" | "bun";

export interface Manager {
  name: ManagerName;
  lockfile: string;
  parse: (text: string) => LockedPackage[];
  /** Commands that can put new packages on disk. */
  installs: Set<string>;
  /** Extra arguments that update only the lockfile and run no package code, or undefined if the command cannot do that. */
  resolve: (command: string, yarnBerry: boolean) => string[] | undefined;
}

export const MANAGERS: Record<ManagerName, Manager> = {
  npm: {
    name: "npm",
    lockfile: "package-lock.json",
    parse: parseNpmLock,
    installs: new Set([
      "install",
      "i",
      "in",
      "ins",
      "inst",
      "insta",
      "instal",
      "isnt",
      "isntall",
      "add",
      "update",
      "up",
      "upgrade",
      "udpate",
      "ci",
      "clean-install",
      "ic",
      "install-clean",
      "isntall-clean",
      "install-test",
      "it",
      "install-ci-test",
      "cit",
    ]),
    resolve: (command) =>
      [
        "ci",
        "clean-install",
        "ic",
        "install-clean",
        "isntall-clean",
        "install-ci-test",
        "cit",
      ].includes(command)
        ? undefined
        : ["--package-lock-only", "--ignore-scripts"],
  },
  pnpm: {
    name: "pnpm",
    lockfile: "pnpm-lock.yaml",
    parse: parsePnpmLock,
    installs: new Set(["install", "i", "add", "update", "up", "upgrade"]),
    resolve: () => ["--lockfile-only", "--ignore-scripts"],
  },
  yarn: {
    name: "yarn",
    lockfile: "yarn.lock",
    parse: parseYarnLock,
    installs: new Set(["", "install", "add", "up", "upgrade"]),
    resolve: (_, berry) => (berry ? ["--mode=update-lockfile"] : undefined),
  },
  bun: {
    name: "bun",
    lockfile: "bun.lock",
    parse: parseBunLock,
    installs: new Set(["install", "i", "add", "a", "update"]),
    resolve: () => ["--lockfile-only", "--ignore-scripts"],
  },
};

/** The subcommand: the first argument that is not an option. "" when there is none. */
export const commandOf = (args: string[]) => args.find((a) => !a.startsWith("-")) ?? "";
