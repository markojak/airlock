/// <reference types="vite/client" />
import { checkSupport, createKernel, wispBackend } from "unkernel";
import { detonate } from "../src/core/detonate.ts";
import { phaseName, type Report, type Verdict } from "../src/core/report.ts";

const VERDICTS: Record<Verdict, string> = {
  malicious: "Malicious: it tried to send a secret out",
  suspicious: "Suspicious: it touched secrets or startup files",
  review: "Review: it did things that packages seldom do",
  clean: "Clean: Airlock saw nothing bad",
};

const wisp =
  new URLSearchParams(location.search).get("wisp") ??
  import.meta.env.VITE_WISP_URL ??
  "ws://127.0.0.1:5001/";

const form = document.querySelector("form") as HTMLFormElement;
const button = form.querySelector("button") as HTMLButtonElement;
const steps = document.querySelector("#steps") as HTMLOListElement;
const out = document.querySelector("#report") as HTMLElement;

function el(tag: string, className: string, ...children: (Node | string)[]) {
  const e = document.createElement(tag);
  if (className) e.className = className;
  e.append(...children);
  return e;
}

const toBase64Url = (bytes: Uint8Array) => {
  let s = "";
  for (const b of bytes) s += String.fromCharCode(b);
  return btoa(s).replaceAll("+", "-").replaceAll("/", "_").replace(/=+$/, "");
};
const fromBase64Url = (s: string) =>
  Uint8Array.from(atob(s.replaceAll("-", "+").replaceAll("_", "/")), (c) => c.charCodeAt(0));

async function pack(report: Report) {
  const stream = new Blob([JSON.stringify(report)])
    .stream()
    .pipeThrough(new CompressionStream("deflate-raw"));
  return toBase64Url(new Uint8Array(await new Response(stream).arrayBuffer()));
}

async function unpack(hash: string): Promise<Report> {
  const stream = new Blob([fromBase64Url(hash)])
    .stream()
    .pipeThrough(new DecompressionStream("deflate-raw"));
  return JSON.parse(await new Response(stream).text());
}

function render(r: Report) {
  const findings = r.findings.map((f) =>
    el(
      "li",
      f.severity,
      el("strong", "", f.severity),
      ` ${f.title} `,
      el("small", "", phaseName(f.phase, r.days)),
      ...(f.detail ? [el("code", "", f.detail)] : []),
    ),
  );
  const hosts = r.network
    .filter((n) => n.kind === "tcp")
    .map((n) =>
      el(
        "li",
        n.allowed ? "" : "blocked",
        `${n.allowed ? "allowed" : "blocked"}  ${n.host}:${n.port} `,
        el("small", "", phaseName(n.phase, r.days)),
      ),
    );
  const copy = el("button", "", "Copy link to this report") as HTMLButtonElement;
  copy.type = "button";
  copy.onclick = async () => {
    await navigator.clipboard.writeText(location.href);
    copy.textContent = "Copied";
  };
  out.replaceChildren(
    el("h2", `verdict ${r.verdict}`, VERDICTS[r.verdict] ?? r.verdict),
    el("p", "meta", `${r.target} · ${r.seconds} s · ${new Date(r.startedAt).toLocaleString()}`),
    el("ul", "findings", ...(findings.length ? findings : [el("li", "", "No findings.")])),
    el("h3", "", "Network"),
    el("ul", "hosts", ...(hosts.length ? hosts : [el("li", "", "No connections.")])),
    el(
      "details",
      "",
      el("summary", "", "Fake secrets that Airlock planted"),
      el("ul", "", ...r.bait.map((b) => el("li", "", `${b.label}: ${b.where}`))),
    ),
    el(
      "details",
      "",
      el("summary", "", `Install output (exit code ${r.install.exitCode ?? "none"})`),
      el("pre", "", r.install.output),
    ),
    copy,
  );
}

form.onsubmit = async (event) => {
  event.preventDefault();
  button.disabled = true;
  steps.replaceChildren();
  out.replaceChildren();
  history.replaceState(null, "", location.pathname + location.search);
  try {
    const report = await detonate({
      target: new FormData(form).get("target") as string,
      boot: (net) =>
        createKernel({ distro: `${import.meta.env.BASE_URL}alpine.erofs`, net, memoryMiB: 1024 }),
      upstream: wispBackend(wisp),
      onStep: (step) => steps.append(el("li", "", step)),
    });
    location.hash = await pack(report);
    render(report);
  } catch (error) {
    out.replaceChildren(el("p", "error", String(error)));
  } finally {
    button.disabled = false;
  }
};

const support = await checkSupport();
if (!support.ok) {
  button.disabled = true;
  out.replaceChildren(
    el(
      "p",
      "error",
      "This browser cannot run Airlock. Use Chrome 137, Firefox 153 or Safari 27, or later.",
    ),
  );
}
if (location.hash.length > 1) {
  unpack(location.hash.slice(1)).then(render, () =>
    out.replaceChildren(el("p", "error", "This link has a report that Airlock cannot read.")),
  );
}
