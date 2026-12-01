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
- A second import after the clock moves forward.
