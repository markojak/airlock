# Agent notes

- Node.js 24 or later. TypeScript runs directly with `node` (type stripping). Imports use `.ts` extensions.
- Checks: `npm run lint`, `npm run typecheck`, `npm test`. Real guest: `npm run test:e2e` (about 2 minutes, needs internet).
- `src/core` must run in Node.js, browsers and the Worker: no `node:` imports there.
- Server: `npm run dev` (needs `.dev.vars` with `SCANNER_TOKEN`), then open http://localhost:8787.
- Try the hook without touching your shell: `AIRLOCK_HOME=/tmp/ah AIRLOCK_OPEN=needed node src/cli.ts run npm install <pkg>` in a scratch project.
- The browser reaches the npm registry with `fetch()` through unkernel `fetchRoutes` (the registry allows CORS). The Alpine CDN does not, so the Worker mirrors it at `/mirror/alpine/`. Download hosts (`DOWNLOAD_HOSTS` in `src/core/scan.ts`) go through the Wisp relay at `/relay`.
- Guest steps run through `RUNNER_SCRIPT` in `src/core/guest.ts`: traced as user `dev`, then every leftover process is killed.
- Workers WebSocket messages can arrive as `Blob`; handle both.
- unkernel is pinned to a release that is 7 days old or older. Keep new dependencies to the same rule.
- Write user documentation in ASD-STE100.
