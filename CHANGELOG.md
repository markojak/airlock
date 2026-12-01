# Changelog

All important changes to Airlock are in this file.
The format is from [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).
The versions obey [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added

- Shims for npm, pnpm, yarn and bun. Airlock checks each install before package code runs.
- Lockfile parsers for `package-lock.json`, `pnpm-lock.yaml`, `bun.lock` and `yarn.lock`.
- A local cache and a shared cache of verdicts, by package hash.
- A server (Cloudflare Worker and D1) with public report links, a queue and a trusted scanner.
- Scans in the browser with no proxy: the browser gets packages from the registry with `fetch()`.
- A scan for each package alone, with a hash check against the lockfile.
- Fake secrets in files and in environment variables.
- A network sink for hosts that are not the registry.
- A second import after the clock moves forward, as in GitHub Actions.
- Checks for `npx`, `bunx`, `npm exec`, `npm create`, `pnpm dlx`, `yarn dlx` and global installs.
- Lockfiles found from a package directory of a workspace, npm lockfile version 1, pnpm lockfile versions 5 and 6, and npm aliases.
- Git and URL dependencies shown as "not checked".
- Install scripts of packages that have only `binding.gyp`.
- A run of the program of each package with `--version`.
- A Node.js preload that records reads of fake secrets from the environment and makes timers fire within 1 second.
- A guest that looks like the computer of a developer, with a user that is not root.
- A stop for each process that a step leaves.
- A relay to download hosts, for install scripts that download programs.
- Signed verdicts, prefix lookups, a key for each check, and daily cleanup and rescans on the server.
- A question in the terminal before an install with a "review" verdict.

- Python (pip, uv, uvx, poetry, pipx), Go, Rust (cargo), Ruby (gem, bundle) and editor extensions (code, cursor).
- `airlock sh <URL>`, which checks a shell install script before it runs.

### Fixed

- A request could make the trusted scanner save a "malicious" verdict for a real package.
- A scan stopped when one package could not install on Linux, for example `@esbuild/darwin-arm64`.
- An install in a package directory of a workspace ran with no check.
