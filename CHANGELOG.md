## [Unreleased]

### Security

- Bump vite to 8.4.3 (via lockfile refresh) to fix CVE-2026-140097 / GHSA-p4f5-76q4-ffq7 in the dev server (WYREAI-2194).

### Fixed

- Fixed: only replay-safe requests are retried (GET/HEAD/OPTIONS, or `idempotent: true`, which the read-only POST searches now set). A request that may write is never sent twice on a 429, 5xx or network error. A 503 with `Retry-After` keeps the wait in its `ServerError` message.
- Fixed: HTTP 429 retries are bounded. A 429 is retried at most once (and never more than `maxRetries`), and only when `Retry-After` (seconds or HTTP date) is at most 10 s, waiting exactly that long with no backoff on top. With no `Retry-After` it is not retried; the error reports 60 s, which is never used as a delay. A longer `Retry-After` is no longer waited for (it used to hold the call for up to 60 s per attempt). `RateLimitError` now reads `ThreatLocker rate-limited the request (HTTP 429) for <path>. Try again in N s.`
- Fixed: `auditLog.getFileHistory()` accepts `organizationId` and sends it as the `ManagedOrganizationId` header, so file history works for computers in child organizations (it returned an empty array for them)
- Fixed: non-JSON 2xx bodies kept; auth-key string/object normalization

### Added

- Added: `AuditLogEntry.groupByCount` so grouped `auditLog.search()` results are typed
- Added: `auditLog.search()` accepts `actionId` (1 Permit, 2 Deny, 3 Deny with option to request, 6 Ringfenced, 99 Any Deny), `onlyTrueDenies`, `simulateDeny` and `groupBys`, so denies can be filtered and counted by policy or action type. `actionType` is now trimmed.
- Added: per-request ManagedOrganizationId / audit row organizationId+sourceTableId fields

### Changed

- Changed: HTTP 500 not retried by default; path-aware 401/5xx; AuthKey.key optional/deprecated alias

> Release notes from 1.0.7 onward are published on the [GitHub Releases page](https://github.com/WYRE-AI/node-threatlocker/releases) instead of here. `@semantic-release/git` was removed from `.releaserc.json` because it tried to push the version bump directly to `main`, which branch protection (added as part of the WYRE-AI org migration, 1.0.6) correctly rejects — semantic-release still bumps and publishes the package version correctly, it just no longer commits that bump back to this file. The history below (1.0.6 and earlier) is kept as the record.

## [1.0.6](https://github.com/WYRE-AI/node-threatlocker/compare/v1.0.5...v1.0.6) (2026-08-25)


### Bug Fixes

* migrate to WYRE-AI org (npm scope, ghcr namespace, registry) ([#25](https://github.com/WYRE-AI/node-threatlocker/issues/25)) ([04190b0](https://github.com/WYRE-AI/node-threatlocker/commit/04190b0c898faf44b045f4ee4c7b229db76b191f))

## [1.0.5](https://github.com/wyre-technology/node-threatlocker/compare/v1.0.4...v1.0.5) (2026-08-13)


### Bug Fixes

* **ci:** bump add-to-project reusable-workflow pin to post-[#44](https://github.com/wyre-technology/node-threatlocker/issues/44) SHA ([#24](https://github.com/wyre-technology/node-threatlocker/issues/24)) ([41f4741](https://github.com/wyre-technology/node-threatlocker/commit/41f47412a442e6aa7dd070765dbc86ab49a96d1f))

## [1.0.4](https://github.com/wyre-technology/node-threatlocker/compare/v1.0.3...v1.0.4) (2026-08-10)


### Bug Fixes

* honor real portalapi contracts — bare-array lists, statusId, audit dates, bare count ([#21](https://github.com/wyre-technology/node-threatlocker/issues/21)) ([ca407d3](https://github.com/wyre-technology/node-threatlocker/commit/ca407d3d3f9a87329ae4084ffa8efc30bbfe28fc)), closes [threatlocker-mcp#43](https://github.com/threatlocker-mcp/issues/43)

## [1.0.3](https://github.com/wyre-technology/node-threatlocker/compare/v1.0.2...v1.0.3) (2026-07-22)


### Bug Fixes

* **build:** ignoreDeprecations for TS7 DTS build breakage (already on ^6.0.3) ([#19](https://github.com/wyre-technology/node-threatlocker/issues/19)) ([4a21b9a](https://github.com/wyre-technology/node-threatlocker/commit/4a21b9ab710a775057bbd660f39ba141ab24260c))
* **security:** SHA-pin auto-add-to-project.yml [@main](https://github.com/main) -> [@6ae1533dd72f](https://github.com/6ae1533dd72f) (warden C-4) ([#13](https://github.com/wyre-technology/node-threatlocker/issues/13)) ([1f61326](https://github.com/wyre-technology/node-threatlocker/commit/1f6132636a5862fff45dd231c653036469662036))

## [1.0.2](https://github.com/wyre-technology/node-threatlocker/compare/v1.0.1...v1.0.2) (2026-05-18)


### Bug Fixes

* include dist/ in published npm package ([#3](https://github.com/wyre-technology/node-threatlocker/issues/3)) ([4cb4f24](https://github.com/wyre-technology/node-threatlocker/commit/4cb4f247fe1a5a19e81732cbc20db148d6a1a197))

## [1.0.1](https://github.com/wyre-technology/node-threatlocker/compare/v1.0.0...v1.0.1) (2026-05-04)


### Bug Fixes

* **add-to-project:** call shared reusable workflow ([#2](https://github.com/wyre-technology/node-threatlocker/issues/2)) ([309407e](https://github.com/wyre-technology/node-threatlocker/commit/309407ea8f600f270cad1a8703ad3f64f7ee84b0))

# 1.0.0 (2026-05-01)


### Features

* initial SDK scaffold for ThreatLocker Portal API ([a928463](https://github.com/wyre-technology/node-threatlocker/commit/a928463044ebe7a41cb8d824aaaa2b3aa9aa40a8))

# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Fixed

- `auditLog.get()` called `ActionLogGetByIdV2` with the legacy query key
  `actionLogId`. The V2 operation binds `eActionLogId` (string). The numeric
  `actionLogId` is the V1 `ActionLogGetById` key and is not read on V2, so
  ThreatLocker returned HTTP 500 (`Server error: 500` on
  `threatlocker_audit_get`; WYREAI-386 / threatlocker-mcp#63). `get()` now
  sends `eActionLogId`. **Breaking:** the public signature is
  `get(id: string, options?)`. A number is no longer accepted by the type.
  A number that still reaches the method at runtime, a numeric string, or
  a blank id is rejected before the request. A non-numeric string is
  trimmed.
  Optional `sourceTableId` (1–4) is forwarded only when the caller sets it.
  The `usenewsearch` header stays on `search()` only — `ActionLogGetByIdV2`
  does not declare it.
- `auditLog.getFileHistory()` sent only `fullPath` to
  `ActionLogGetAllForFileHistoryV2`. The OpenAPI spec marks every query
  parameter optional, but the live Portal API returns HTTP 417
  "Missing Parameters. Unable to load details." unless `fullPath` plus
  `hostname` or `computerId` is supplied (WYREAI-386 / EpiOn
  `threatlocker_audit_file_history`). The method now takes
  `{ fullPath, hostname?, computerId? }` and throws before the request
  when `fullPath` or both identifiers are missing. A bare-array response
  is unwrapped, with the previous `{ logs }` shape kept as a fallback.
- `HttpClient` sent the organization-scoping header as `OrganizationId`,
  which the real ThreatLocker Portal API does not recognize — the correct
  header is `ManagedOrganizationId` (confirmed against the live API's
  OpenAPI security schemes and official docs). The wrong name was silently
  ignored, so every request fell back to the API key's default/home
  organization instead of the configured one. This caused
  `computerGroups.list()`/`getDropdown()` to return empty results for
  organizations whose groups live under a non-default (child) org, and
  `organizations.getAuthKey()` to return an empty key when the default org
  has none generated.
- `computers.getCheckins()` dropped the required `computerId` field entirely
  — it built its request body with the generic `buildSearchBody()` helper,
  which only carries pagination fields, so every checkin lookup sent a body
  without `computerId` and the API rejected it as a 400 Bad Request.
  `getCheckins()` now builds its body directly from the confirmed real
  contract (`computerId`, `pageNumber`, `pageSize`).
- `computerGroups.list()` and `getDropdown()` assumed the response was
  wrapped as `{ groups: [...] }`, but (like every other portalapi list
  endpoint, see the `real-api-contracts` tests) the real API returns a bare
  JSON array — `computer-groups.ts` was missed when the rest of the SDK was
  updated for this in v1.0.4, so every call silently returned `[]` even for
  organizations with computer groups. Object-wrapped shapes are kept as a
  defensive fallback.
- `ComputerCheckinParams.computerId` was typed as `number`; ThreatLocker
  computer IDs are GUID strings. Corrected the type to match.
- Published npm tarball was missing compiled `dist/` output, causing
  `ERR_MODULE_NOT_FOUND` in consumers. Added an explicit `files` field
  (`["dist"]`) so packaging no longer falls back to `.gitignore` (which
  excludes `dist/`), and added a `prepublishOnly` build step so the
  compiled output is always present in published packages.

### Added

- **Release workflow no longer persists a write-scoped git credential across `npm ci`.** The release job declares `contents: write`, which overrides this repo's read-only default workflow permission, so `actions/checkout`'s default persisted credential was write-scoped and lived in `.git/config` through dependency install, build and test — readable by any compromised dependency lifecycle script. `persist-credentials: false` is semantic-release's own documented GitHub Actions recipe; it authenticates its pushes from `GITHUB_TOKEN` directly and never needed the persisted credential. (CWE-250)

- Initial SDK scaffold for ThreatLocker Portal API
- Support for Computers resource (list, get, getCheckins)
- Support for Computer Groups resource (list, getDropdown)
- Support for Approval Requests resource (list, get, getPendingCount, getPermitApplication)
- Support for Audit Log resource (search, get, getFileHistory)
- Support for Organizations resource (listChildren, getAuthKey, listForMoveComputers)
- Built-in rate limiting (10 req/sec default)
- Multi-tenant support with `childOrganizations` flag
- Beta environment support via configurable `baseUrl`
- Comprehensive error handling with structured error types
- TypeScript support with full type definitions
- Zero runtime dependencies (uses native fetch)

### Security

- Raw API key authentication (no Bearer prefix as required by ThreatLocker)
- Organization ID header support for multi-tenant scenarios
