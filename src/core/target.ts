export type Ecosystem = "npm" | "pypi" | "sh";

/** What to run in the guest for one target. All commands run as root in `sh -c`. */
export interface Plan {
  ecosystem: Ecosystem;
  spec: string;
  /** Hosts the install may reach. */
  hosts: string[];
  setup: string;
  install: string;
  /** Loads what the install put on disk, to run code that waits for import. */
  load?: string;
}

export const shQuote = (s: string) => `'${s.replaceAll("'", `'\\''`)}'`;

const PROJECT = "/root/project";
const VENV = "/root/venv";

const LOAD_NPM = `import { readFileSync } from "node:fs";
const { dependencies = {} } = JSON.parse(readFileSync("package.json", "utf8"));
for (const name of Object.keys(dependencies)) await import(name).catch(() => {});`;

const LOAD_PYPI = `import importlib, importlib.metadata as md
for d in md.distributions():
    name = d.metadata["Name"]
    if name == "pip":
        continue
    for module in (d.read_text("top_level.txt") or name.replace("-", "_")).split():
        try:
            importlib.import_module(module)
        except Exception:
            pass`;

/** Parse `npm:<spec>`, `pypi:<spec>` or `sh:<https url>`. No prefix means npm. */
export function parseTarget(target: string): Plan {
  const match = /^(npm|pypi|sh):(.*)$/s.exec(target.trim());
  const ecosystem = (match?.[1] ?? "npm") as Ecosystem;
  const spec = (match ? (match[2] ?? "") : target).trim();
  if (!spec || /\s/.test(spec)) throw new Error(`Bad target: ${JSON.stringify(target)}`);
  const q = shQuote(spec);

  if (ecosystem === "npm") {
    return {
      ecosystem,
      spec,
      hosts: ["registry.npmjs.org"],
      setup: `apk add -q strace curl && node -v >/dev/null && mkdir -p ${PROJECT} && echo '{"name":"airlock-probe","private":true}' > ${PROJECT}/package.json`,
      install: `cd ${PROJECT} && npm install --no-audit --no-fund --dangerously-allow-all-scripts ${q}`,
      load: `cd ${PROJECT} && node --input-type=module -e ${shQuote(LOAD_NPM)}`,
    };
  }
  if (ecosystem === "pypi") {
    return {
      ecosystem,
      spec,
      hosts: ["pypi.org", "files.pythonhosted.org"],
      setup: `apk add -q strace curl python3 py3-pip && python3 -m venv ${VENV}`,
      install: `${VENV}/bin/pip install --disable-pip-version-check ${q}`,
      load: `${VENV}/bin/python -c ${shQuote(LOAD_PYPI)}`,
    };
  }
  const url = new URL(spec);
  if (url.protocol !== "https:") throw new Error(`Shell targets need an https URL: ${spec}`);
  return {
    ecosystem,
    spec,
    hosts: [url.hostname],
    setup: "apk add -q strace curl bash",
    install: `curl -fsSL ${q} | sh`,
  };
}
