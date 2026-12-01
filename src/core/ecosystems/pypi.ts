import { ENV_TRAP_DIR, STEP_DIR, shQuote } from "../guest.ts";
import type { Ecosystem, Item, ScanPackage } from "./types.ts";

export const PYPI = "pypi.org";
export const PYPI_FILES = "files.pythonhosted.org";

const PINNED = /^[A-Za-z0-9._-]+==[^=;,\s]+$/;
const PIP = ".venv/bin/pip install --no-deps --no-cache-dir --disable-pip-version-check";

/** Get one file of each package from the PyPI JSON API, with no package code, and give what it got. */
const FETCH = `import hashlib, json, os, re, sys, urllib.request
GOOD = re.compile(r"-(none|abi3|cp3\\d+)-(any|musllinux_\\d+_\\d+_aarch64)(\\.musllinux_\\d+_\\d+_aarch64)*\\.whl$")
out = []
os.makedirs("dl", exist_ok=True)
for r in json.load(open(sys.argv[1])):
    try:
        info = json.load(urllib.request.urlopen(f"http://pypi.org/pypi/{r['name']}/{r['version']}/json"))
        files = info["urls"]
        allowed = {h.split(":", 1)[1] for h in r.get("hashes") or []}
        if allowed:
            files = [f for f in files if f["digests"]["sha256"] in allowed]
        wheels = [f for f in files if f["packagetype"] == "bdist_wheel" and GOOD.search(f["filename"])]
        sdists = [f for f in files if f["packagetype"] == "sdist"]
        pick = (wheels + sdists or [None])[0]
        if not pick:
            raise Exception("No file of this version can run on Linux arm64.")
        path = os.path.join("dl", pick["filename"])
        urllib.request.urlretrieve(pick["url"].replace("https://", "http://", 1), path)
        got = "sha256:" + hashlib.sha256(open(path, "rb").read()).hexdigest()
        out.append({**r, "name": info["info"]["name"], "version": info["info"]["version"], "file": path, "got": got})
    except Exception as e:
        out.append({**r, "error": str(e)})
print(json.dumps(out))
`;

/** Import the top-level modules of a distribution. Its .pth files run when Python starts. */
const importCode = (name: string) => `import importlib, importlib.metadata as m
d = m.distribution(${JSON.stringify(name)})
for n in (d.read_text("top_level.txt") or "").split() or [${JSON.stringify(name.replaceAll("-", "_"))}]:
    try:
        importlib.import_module(n)
    except BaseException:
        pass`;

const scriptsCode = (name: string) =>
  `import importlib.metadata as m; print(" ".join(e.name for e in m.distribution(${JSON.stringify(name)}).entry_points if e.group == "console_scripts"))`;

/**
 * Loaded by each Python process of the scan, except pip. It records direct reads of the watched
 * variables, and makes time.sleep() return within 1 s.
 */
export const sitecustomize = (watched: string[]) => `import os, sys, time
if not any("pip" in a for a in getattr(sys, "orig_argv", [])[:3]):
    _watched = set(${JSON.stringify(watched)})

    def _note(name):
        try:
            open("${ENV_TRAP_DIR}/" + name).close()
        except OSError:
            pass

    class _Environ(type(os.environ)):
        def __getitem__(self, key):
            if key in _watched:
                _note(key)
            return super().__getitem__(key)

    os.environ.__class__ = _Environ
    _sleep = time.sleep
    time.sleep = lambda seconds: _sleep(min(seconds, 1))
`;

const spec = (r: { name: string; version: string }) => `${r.name}==${r.version}`;

export const pypi: Ecosystem = {
  apk: ["python3", "py3-pip"],
  setup: [
    `pip config --global set global.index-url http://${PYPI}/simple`,
    `pip config --global set global.trusted-host '${PYPI} ${PYPI_FILES}'`,
  ].join(" && "),
  hosts: [PYPI, PYPI_FILES],

  resolve(list) {
    const loose = list.filter((p) => !PINNED.test(p.spec) && !p.spec.startsWith("/"));
    if (!loose.length) return undefined;
    const file = `${STEP_DIR}/resolve.json`;
    return {
      cmd: `python3 -m venv /tmp/.resolve && /tmp/.resolve/bin/pip install --quiet --dry-run --ignore-installed --disable-pip-version-check --report ${file} ${loose.map((p) => shQuote(p.spec)).join(" ")}`,
      file,
      read: (text) =>
        (
          JSON.parse(text).install as {
            metadata: { name: string; version: string };
            download_info?: { archive_info?: { hashes?: { sha256?: string } } };
          }[]
        ).map((i): ScanPackage => {
          const sha = i.download_info?.archive_info?.hashes?.sha256;
          return {
            ecosystem: "pypi",
            spec: spec(i.metadata),
            hashes: sha ? [`sha256:${sha}`] : [],
          };
        }),
    };
  },

  async download(guest, list) {
    const project = await guest.project("py-app", {
      "pyproject.toml": '[project]\nname = "app"\nversion = "0.3.1"\n',
    });
    guest.step(
      `Downloading ${list.length} Python package${list.length === 1 ? "" : "s"} without builds`,
    );
    await guest.write(`${STEP_DIR}/fetch.py`, FETCH);
    const local = list.filter((p) => p.spec.startsWith("/"));
    const wanted = list
      .filter((p) => !p.spec.startsWith("/"))
      .map((p) => {
        const [name = "", version = ""] = p.spec.split("==");
        return {
          ...p,
          name,
          version,
          hashes: [...(p.hashes ?? []), ...(p.integrity ? [p.integrity] : [])],
        };
      });
    await guest.write(`${STEP_DIR}/wanted.json`, JSON.stringify(wanted));
    const venv = await guest.user(
      `cd ${shQuote(project)} && python3 -m venv .venv && .venv/bin/python -c 'import sysconfig; print(sysconfig.get_paths()["purelib"])'`,
    );
    if (venv.exitCode !== 0) throw new Error(`Python setup failed: ${venv.stderr}`);
    await guest.write(`${venv.stdout.trim()}/sitecustomize.py`, sitecustomize(guest.watched));
    const fetched = await guest.user(
      `cd ${shQuote(project)} && python3 ${STEP_DIR}/fetch.py ${STEP_DIR}/wanted.json`,
    );
    if (fetched.exitCode !== 0) throw new Error(`PyPI download failed: ${fetched.stderr}`);
    const got = JSON.parse(fetched.stdout) as (ScanPackage & {
      name: string;
      version: string;
      file?: string;
      got?: string;
      error?: string;
    })[];
    for (const p of local) {
      // A local file: its name and version come from the file name, as `name-version.tar.gz` or a wheel.
      const base = p.spec.split("/").pop() ?? "";
      const m = /^(.+?)-(\d[^-]*?)(\.tar\.gz|\.zip|-.*\.whl)$/.exec(base);
      const sha = await guest.user(`sha256sum ${shQuote(p.spec)}`);
      got.push({
        ...p,
        name: m?.[1] ?? base,
        version: m?.[2] ?? "local",
        file: p.spec,
        got: `sha256:${sha.stdout.split(" ")[0]}`,
      });
    }
    return got.map(
      (r): Item => ({
        spec: r.spec,
        ecosystem: "pypi",
        name: r.name,
        version: r.version,
        project,
        integrity: r.got && r.hashes?.includes(r.got) ? r.got : r.hashes?.[0],
        hashes: r.hashes,
        got: r.got,
        error: r.error,
        // A wheel runs no code when it installs. A source package runs its build.
        install: r.file && `${PIP} ${shQuote(r.file)}`,
        load: `.venv/bin/python -c ${shQuote(importCode(r.name))}`,
        bins: [
          `for s in $(.venv/bin/python -c ${shQuote(scriptsCode(r.name))}); do ".venv/bin/$s" --version; done`,
        ],
      }),
    );
  },
};
