import { STEP_DIR, shQuote } from "../guest.ts";
import type { Ecosystem, Guest, Item, ScanPackage } from "./types.ts";

/** The text after the last `@`: `name@version`. A name can start with `@`. */
const split = (spec: string) => {
  const at = spec.lastIndexOf("@");
  return at > 0 ? [spec.slice(0, at), spec.slice(at + 1)] : [spec, ""];
};

const sha256 = async (guest: Guest, file: string) =>
  `sha256:${(await guest.user(`sha256sum ${shQuote(file)}`)).stdout.split(" ")[0]}`;

const failed = (
  p: ScanPackage,
  ecosystem: Item["ecosystem"],
  project: string,
  error: string,
): Item => {
  const [name, version] = split(p.spec);
  return {
    spec: p.spec,
    ecosystem,
    name: name ?? p.spec,
    version: version ?? "",
    project,
    error,
    bins: [],
  };
};

/** A shell install script. The host downloads it; the spec is its path in the guest. */
export const shell: Ecosystem = {
  apk: ["bash", "tar", "gzip", "unzip"],
  hosts: [],
  async download(guest, list) {
    const project = await guest.project("tool");
    return Promise.all(
      list.map(async (p): Promise<Item> => {
        const shell = (await guest.user(`head -c 64 ${shQuote(p.spec)}`)).stdout.includes("bash")
          ? "bash"
          : "sh";
        return {
          spec: p.spec,
          ecosystem: "sh",
          name: p.spec.split("/").pop() ?? p.spec,
          version: "script",
          project,
          integrity: p.integrity,
          got: await sha256(guest, p.spec),
          install: `${shell} ${shQuote(p.spec)}`,
          bins: [],
        };
      }),
    );
  },
};

export const GO_PROXY = "proxy.golang.org";

/** Go: downloads run no code. The `init()` functions run when a program imports the package. */
export const go: Ecosystem = {
  apk: ["go"],
  hosts: [GO_PROXY],
  async download(guest, list) {
    const project = await guest.project("go-app");
    const env = {
      GOPROXY: `http://${GO_PROXY}`,
      GOSUMDB: "off",
      GOFLAGS: "-mod=mod",
      GOTOOLCHAIN: "local",
    };
    guest.step(`Downloading ${list.length} Go module${list.length === 1 ? "" : "s"}`);
    const items: Item[] = [];
    await guest.user(`cd ${shQuote(project)} && go mod init example.com/app`, env);
    for (const p of list) {
      const [path = "", version = "latest"] = split(p.spec);
      const got = await guest.user(
        `cd ${shQuote(project)} && go get ${shQuote(`${path}@${version || "latest"}`)}`,
        env,
      );
      if (got.exitCode !== 0) {
        items.push(failed(p, "go", project, got.stderr.trim().split("\n").slice(-3).join("\n")));
        continue;
      }
      const mod = await guest.user(
        `cd ${shQuote(project)} && go list -m -f '{{.Path}} {{.Version}}' all | awk -v p=${shQuote(path)} 'index(p, $1) == 1 { print }' | tail -1`,
        env,
      );
      const [module = path, resolved = version] = mod.stdout.trim().split(" ");
      const sum = await guest.user(
        `cd ${shQuote(project)} && grep -m1 ${shQuote(`${module} ${resolved} h1:`)} go.sum | cut -d' ' -f3`,
      );
      // A main package runs as a program. Another package runs its init() code in a small program that imports it.
      const probe = `printf 'package main\\n\\nimport _ %s\\n\\nfunc main() {}\\n' ${shQuote(JSON.stringify(path))} > main.go`;
      items.push({
        spec: p.spec,
        ecosystem: "go",
        name: module,
        version: resolved,
        project,
        integrity: p.integrity,
        got: sum.stdout.trim() || undefined,
        load: `export ${Object.entries(env)
          .map(([k, v]) => `${k}=${v}`)
          .join(
            " ",
          )}; if [ "$(go list -f '{{.Name}}' ${shQuote(path)})" = main ]; then go build -o /tmp/go-bin ${shQuote(path)} && /tmp/go-bin --version; else ${probe} && go run .; fi`,
        bins: [],
      });
    }
    return items;
  },
};

export const CRATES_INDEX = "index.crates.io";
export const CRATES_FILES = "static.crates.io";
const CARGO_CONFIG = `[source.crates-io]\nreplace-with = "plain"\n\n[source.plain]\nregistry = "sparse+http://${CRATES_INDEX}/"\n\n[net]\noffline = false\n`;

/** Rust: a build runs build scripts (build.rs) and procedural macros. */
export const cargo: Ecosystem = {
  apk: ["cargo"],
  hosts: [CRATES_INDEX, CRATES_FILES],
  async download(guest, list) {
    const project = await guest.project("rs-app", {
      "Cargo.toml": `[package]\nname = "app"\nversion = "0.1.0"\nedition = "2021"\n\n[dependencies]\n${list.map((p) => `${JSON.stringify(split(p.spec)[0])} = ${JSON.stringify(`=${split(p.spec)[1] || "*"}`.replace("=*", "*"))}`).join("\n")}\n`,
      "src/main.rs": "fn main() {}\n",
      ".cargo/config.toml": CARGO_CONFIG,
    });
    guest.step(`Downloading ${list.length} crate${list.length === 1 ? "" : "s"} without builds`);
    const fetched = await guest.user(`cd ${shQuote(project)} && cargo fetch`);
    const lock = (await guest.user(`cat ${shQuote(`${project}/Cargo.lock`)}`)).stdout;
    return list.map((p): Item => {
      const [name = ""] = split(p.spec);
      if (fetched.exitCode !== 0)
        return failed(p, "cargo", project, fetched.stderr.trim().split("\n").slice(-3).join("\n"));
      const block = lock
        .split("[[package]]")
        .find((b) => b.includes(`name = "${name}"`) && b.includes("checksum"));
      const version = /version = "([^"]+)"/.exec(block ?? "")?.[1] ?? "";
      const checksum = /checksum = "([0-9a-f]{64})"/.exec(block ?? "")?.[1];
      return {
        spec: p.spec,
        ecosystem: "cargo",
        name,
        version,
        project,
        integrity: p.integrity,
        got: checksum && `sha256:${checksum}`,
        // Cargo builds each dependency one time, thus a build script runs in the step of the first crate that needs it.
        install: `cargo build --offline -p ${shQuote(`${name}@${version}`)}`,
        bins: [],
      };
    });
  },
};

export const RUBYGEMS = "rubygems.org";

/** Ruby: a gem with a native extension runs extconf.rb when it installs. */
export const gem: Ecosystem = {
  apk: ["ruby"],
  hosts: [RUBYGEMS],
  async download(guest, list) {
    const project = await guest.project("rb-app", { Gemfile: 'source "https://rubygems.org"\n' });
    guest.step(`Downloading ${list.length} gem${list.length === 1 ? "" : "s"}`);
    const items: Item[] = [];
    for (const p of list) {
      const [name = "", version = ""] = split(p.spec);
      const fetched = await guest.user(
        `cd ${shQuote(project)} && gem fetch ${shQuote(name)} ${version ? `-v ${shQuote(version)}` : ""} --clear-sources --source http://${RUBYGEMS}/`,
      );
      const file = /Downloaded (\S+)/.exec(fetched.stdout)?.[1];
      if (!file) {
        items.push(failed(p, "gem", project, (fetched.stderr || fetched.stdout).trim()));
        continue;
      }
      const got = await sha256(guest, `${project}/${file}.gem`);
      const env = "GEM_HOME=.gems GEM_PATH=.gems";
      items.push({
        spec: p.spec,
        ecosystem: "gem",
        name,
        version: file.slice(name.length + 1),
        project,
        integrity: p.integrity,
        got,
        install: `${env} gem install --local --ignore-dependencies --no-document ${shQuote(`./${file}.gem`)}`,
        load: `${env} ruby -e ${shQuote(`gem ${JSON.stringify(name)}; begin; require ${JSON.stringify(name)}; rescue LoadError; require ${JSON.stringify(name.replaceAll("-", "/"))}; end`)}`,
        bins: [],
      });
    }
    return items;
  },
};

export const OPEN_VSX = "open-vsx.org";
export const OPEN_VSX_FILES = "openvsxorg.blob.core.windows.net";

/** Starts an extension with a fake `vscode` module, so that its activation code runs. */
const HARNESS = `const Module = require("module");
const path = require("path");
const fake = () => new Proxy(function () {}, {
  get: (t, k) => (k === "then" ? undefined : k === Symbol.toPrimitive ? () => "" : fake()),
  apply: () => fake(),
  construct: () => fake(),
});
const resolve = Module._resolveFilename;
Module._resolveFilename = function (request, ...rest) {
  return request === "vscode" ? "vscode" : resolve.call(this, request, ...rest);
};
require.cache.vscode = { id: "vscode", filename: "vscode", loaded: true, exports: fake() };
const dir = path.resolve(process.argv[2]);
const pkg = require(path.join(dir, "package.json"));
const memento = { get: () => undefined, update: async () => {}, keys: () => [], setKeysForSync() {} };
const context = {
  subscriptions: [], extensionPath: dir, extensionUri: fake(), globalState: memento, workspaceState: memento,
  secrets: { get: async () => undefined, store: async () => {}, delete: async () => {}, onDidChange: fake() },
  storageUri: fake(), globalStorageUri: fake(), logUri: fake(), environmentVariableCollection: fake(),
  asAbsolutePath: (p) => path.join(dir, p), extensionMode: 1,
};
if (pkg.main) Promise.resolve(require(path.join(dir, pkg.main)).activate?.(context)).catch(() => {});
`;

/** Editor extensions from Open VSX: unpack, then start with a fake editor. */
export const vsix: Ecosystem = {
  apk: ["nodejs", "unzip"],
  hosts: [OPEN_VSX, OPEN_VSX_FILES],
  async download(guest, list) {
    const project = await guest.project("extensions");
    await guest.write(`${STEP_DIR}/activate.cjs`, HARNESS);
    const items: Item[] = [];
    for (const p of list) {
      const [id = "", version = ""] = split(p.spec);
      const [publisher = "", name = ""] = id.split(".");
      const dir = `${project}/${id}`;
      const meta = await guest.user(
        `curl -fsS http://${OPEN_VSX}/api/${publisher}/${name}${version ? `/${version}` : ""}`,
      );
      const info =
        meta.exitCode === 0
          ? (JSON.parse(meta.stdout) as { version?: string; files?: { download?: string } })
          : {};
      const url = info.files?.download?.replace("https://", "http://");
      const got =
        url &&
        (await guest.user(
          `curl -fsSL -o ${shQuote(`${dir}.vsix`)} ${shQuote(url)} && mkdir -p ${shQuote(dir)} && unzip -qo ${shQuote(`${dir}.vsix`)} -d ${shQuote(dir)}`,
        ));
      if (!url || !got || got.exitCode !== 0) {
        items.push(
          failed(p, "vsix", project, "Airlock could not get this extension from Open VSX."),
        );
        continue;
      }
      items.push({
        spec: p.spec,
        ecosystem: "vsix",
        name: id,
        version: info.version ?? version,
        project,
        integrity: p.integrity,
        got: await sha256(guest, `${dir}.vsix`),
        load: `node ${STEP_DIR}/activate.cjs ${shQuote(`${dir}/extension`)}`,
        bins: [],
      });
    }
    return items;
  },
};
