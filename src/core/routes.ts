import type { FetchRoute } from "unkernel";
import { REGISTRY } from "./ecosystems/npm.ts";
import { PYPI, PYPI_FILES } from "./ecosystems/pypi.ts";

export const ALPINE_CDN = "dl-cdn.alpinelinux.org";

/**
 * PyPI pages link to their files over HTTPS. The guest reaches registries over plain HTTP, which
 * the host answers with fetch(), thus the links change to HTTP.
 */
const pypiPages: FetchRoute = async (req) => {
  const url = new URL(req.url);
  url.protocol = "https:";
  const res = await fetch(url, { headers: { accept: req.headers.get("accept") ?? "*/*" } });
  const type = res.headers.get("content-type") ?? "";
  if (!/json|html/.test(type)) return res;
  const text = (await res.text())
    .replaceAll(`https://${PYPI_FILES}`, `http://${PYPI_FILES}`)
    .replaceAll(`https://${PYPI}`, `http://${PYPI}`);
  return new Response(text, { status: res.status, headers: { "content-type": type } });
};

/** The plain HTTP hosts that the host answers for the guest. `alpine` is where Alpine packages come from. */
export const guestRoutes = (alpine: string): Record<string, FetchRoute> => ({
  [REGISTRY]: `https://${REGISTRY}`,
  [PYPI]: pypiPages,
  [PYPI_FILES]: `https://${PYPI_FILES}`,
  [ALPINE_CDN]: alpine,
});
