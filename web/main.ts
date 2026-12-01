/// <reference types="vite/client" />
import { type BlockDevice, checkSupport, createKernel, fetchRoutes } from "unkernel";
import { api, type Session, type SessionPackage, scanInput } from "../src/core/api.ts";
import { type PackageReport, phaseName, type Verdict, worst } from "../src/core/report.ts";
import { ALPINE_CDN, nameOf, REGISTRY, scan } from "../src/core/scan.ts";

const SERVER = location.origin;
const TITLES: Record<Verdict, string> = {
  malicious: "Malicious: a package tried to send a secret out",
  suspicious: "Suspicious: a package touched secrets or startup files",
  review: "Review: a package did things that packages seldom do",
  clean: "Clean: Airlock saw nothing bad",
};

const $ = <T extends HTMLElement>(id: string) => document.getElementById(id) as T;

function el(tag: string, className: string, ...children: (Node | string)[]) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  e.append(...children);
  return e;
}

/** The distro image in memory. A disk over HTTP needs Range requests, and not all servers give them. */
async function distro(): Promise<BlockDevice> {
  const res = await fetch("/alpine.erofs");
  if (!res.ok) throw new Error(`Cannot get the Linux image: HTTP ${res.status}`);
  const bytes = new Uint8Array(await res.arrayBuffer());
  return {
    size: bytes.length,
    readOnly: true,
    read(offset, views) {
      for (const view of views) {
        view.set(bytes.subarray(offset, offset + view.length));
        offset += view.length;
      }
    },
    write() {
      throw new Error("The distro image is read-only.");
    },
  };
}

function fail(error: unknown) {
  const box = $("error");
  box.hidden = false;
  box.textContent = String(error);
}

function packageRow(p: SessionPackage, r: PackageReport | undefined, days: number) {
  const verdict = r?.verdict ?? p.verdict;
  const status = verdict ?? "scanning";
  const from = r
    ? "scanned now"
    : p.source === "server"
      ? "known to Airlock"
      : p.source === "local"
        ? "known on this computer"
        : "";
  const row = el(
    "li",
    status,
    el("strong", "", status),
    ` ${p.name}@${p.version} `,
    el("small", "", from),
  );
  const findings = (r?.findings ?? []).filter((f) => f.severity !== "info");
  if (findings.length) {
    row.append(
      el(
        "ul",
        "findings",
        ...findings.map((f) =>
          el(
            "li",
            f.severity,
            el("strong", "", f.severity),
            ` ${f.title} `,
            el("small", "", phaseName(f.phase, days)),
            ...(f.detail ? [el("code", "", f.detail)] : []),
          ),
        ),
      ),
    );
  }
  return row;
}

function render(session: Session, pending: boolean) {
  const reports = new Map(session.report?.packages.map((r) => [`${r.name}@${r.version}`, r]));
  const rows = session.packages.map((p) => ({ p, r: reports.get(`${p.name}@${p.version}`) }));
  const verdicts = rows.map(({ p, r }) => r?.verdict ?? p.verdict).filter((v) => v !== undefined);
  const days = session.report?.days ?? 30;
  const verdict = worst(verdicts);
  const heading = $("verdict");
  heading.className = `verdict ${pending ? "scanning" : verdict}`;
  heading.textContent = pending
    ? `Scanning ${rows.length - verdicts.length} packages in this tab`
    : TITLES[verdict];
  $("meta").textContent =
    `${rows.length} packages · ${new Date(session.createdAt).toLocaleString()}${session.report ? ` · scan took ${session.report.seconds} s` : ""}`;

  const order: string[] = ["malicious", "suspicious", "review", "scanning", "clean"];
  rows.sort(
    (a, b) =>
      order.indexOf(a.r?.verdict ?? a.p.verdict ?? "scanning") -
      order.indexOf(b.r?.verdict ?? b.p.verdict ?? "scanning"),
  );
  const isClean = ({ p, r }: (typeof rows)[number]) => (r?.verdict ?? p.verdict) === "clean";
  const clean = rows.filter(isClean);
  $("packages").replaceChildren(
    el(
      "ul",
      "packages",
      ...rows.filter((x) => !isClean(x)).map(({ p, r }) => packageRow(p, r, days)),
    ),
    ...(clean.length
      ? [
          el(
            "details",
            "",
            el("summary", "", `${clean.length} clean packages`),
            el("ul", "packages", ...clean.map(({ p, r }) => packageRow(p, r, days))),
          ),
        ]
      : []),
  );
  $("copy").hidden = pending;
}

async function showSession(id: string) {
  $("check").hidden = false;
  const session = await api<Session>(SERVER, `/api/sessions/${id}`);
  const unknown = session.packages.filter((p) => !p.verdict);
  const pending = !session.report && unknown.length > 0;
  render(session, pending);
  if (!pending) return;
  if (!(await checkSupport()).ok) {
    throw new Error(
      "This browser cannot run the scan. Use Chrome 137, Firefox 153 or Safari 27, or later.",
    );
  }
  const steps = $("steps");
  session.report = await scan({
    ...scanInput(unknown),
    boot: async (net) => createKernel({ distro: await distro(), net, memoryMiB: 1024 }),
    upstream: fetchRoutes(undefined, {
      [REGISTRY]: `https://${REGISTRY}`,
      [ALPINE_CDN]: `${SERVER}/mirror`,
    }),
    onStep: (step) => steps.append(el("li", "", step)),
  });
  await api(SERVER, `/api/sessions/${id}/report`, session.report).catch(async () => {
    Object.assign(session, await api<Session>(SERVER, `/api/sessions/${id}`));
  });
  render(session, false);
}

$("copy").onclick = async () => {
  await navigator.clipboard.writeText(location.href);
  $("copy").textContent = "Copied";
};

const form = document.querySelector("form") as HTMLFormElement;
form.onsubmit = async (event) => {
  event.preventDefault();
  const specs = String(new FormData(form).get("specs")).split(/\s+/).filter(Boolean);
  const packages = specs.map((spec) => {
    const name = nameOf(spec) ?? spec;
    return { name, version: spec.slice(name.length + 1) || "latest" };
  });
  try {
    const session = await api<Session>(SERVER, "/api/sessions", { packages });
    location.assign(`/s/${session.id}`);
  } catch (error) {
    fail(error);
  }
};

const id = /^\/s\/([\w-]{36})$/.exec(location.pathname)?.[1];
if (id) showSession(id).catch(fail);
else $("home").hidden = false;
