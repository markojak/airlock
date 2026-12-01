# Agent notes

- Node.js 24 or later. TypeScript runs directly with `node` (type stripping). Imports use `.ts` extensions.
- Checks: `npm run lint`, `npm run typecheck`, `npm test`. Real guest: `npm run test:e2e` (about 2 minutes, needs internet).
- `src/core` must run in Node.js and in browsers: no `node:` imports there.
- Web page: `npm run distro`, `npm run wisp`, `npm run dev`, then open http://localhost:5173.
- unkernel is pinned to a release that is 7 days old or older. Keep new dependencies to the same rule.
- Write user documentation in ASD-STE100.
