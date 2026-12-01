import type { FetchRoute } from "unkernel";
import {
  CRATES_FILES,
  CRATES_INDEX,
  GO_PROXY,
  OPEN_VSX,
  OPEN_VSX_FILES,
  RUBYGEMS,
} from "./ecosystems/more.ts";
import { REGISTRY } from "./ecosystems/npm.ts";
import { PYPI, PYPI_FILES } from "./ecosystems/pypi.ts";

export const ALPINE_CDN = "dl-cdn.alpinelinux.org";

const PLAIN = [PYPI, PYPI_FILES, CRATES_INDEX, CRATES_FILES, RUBYGEMS];

/**
 * Some registry pages link to their files over HTTPS. The guest reaches registries over plain
 * HTTP, which the host answers with fetch(), thus the links change to HTTP.
 */
const rewrite =
  (base: string): FetchRoute =>
  async (req) => {
    const url = new URL(req.url);
    const res = await fetch(`${base}${url.pathname}${url.search}`, {
      headers: { accept: req.headers.get("accept") ?? "*/*" },
    });
    const type = res.headers.get("content-type") ?? "";
    if (!/json|html/.test(type) && !url.pathname.endsWith(".json")) return res;
    let text = await res.text();
    for (const host of PLAIN) text = text.replaceAll(`https://${host}`, `http://${host}`);
    return new Response(text, { status: res.status, headers: { "content-type": type } });
  };

/**
 * The plain HTTP hosts that the host answers for the guest. In a browser, `mirror` is the server
 * path that relays the hosts that do not let a page use fetch().
 */
export const guestRoutes = (mirror?: string): Record<string, FetchRoute> => ({
  [REGISTRY]: `https://${REGISTRY}`,
  [PYPI]: rewrite(`https://${PYPI}`),
  [PYPI_FILES]: `https://${PYPI_FILES}`,
  [GO_PROXY]: `https://${GO_PROXY}`,
  [CRATES_INDEX]: rewrite(mirror ? `${mirror}/crates-index` : `https://${CRATES_INDEX}`),
  [CRATES_FILES]: `https://${CRATES_FILES}`,
  [RUBYGEMS]: mirror ? `${mirror}/rubygems` : `https://${RUBYGEMS}`,
  [OPEN_VSX]: `https://${OPEN_VSX}`,
  [OPEN_VSX_FILES]: `https://${OPEN_VSX_FILES}`,
  [ALPINE_CDN]: mirror ?? `https://${ALPINE_CDN}`,
});
