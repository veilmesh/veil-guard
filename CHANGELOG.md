# Changelog

Versions of the `veil-guard` crate (CLI and embedded runtime) and of the
`@veilmesh/veil-guard-verify` npm package (the runtime's verifier and policy
modules). Earlier releases: see the `v0.1.0`, `v0.1.1` and `v0.2.0` tags.

## veil-guard 0.2.3 — 2026-12-11

### Fixed

- **Scripts that `sign` gives `integrity` are now `cors` requests** (issue
  #1742). An enforcing `Integrity-Policy: blocked-destinations=(script)` lets a
  script through only when it has integrity metadata **and** is fetched in
  `cors` or `same-origin` mode (W3C SRI, "Should request be blocked by
  Integrity Policy"). A classic `<script src>` or a `<link rel="preload"
  as="script">` without `crossorigin` is `no-cors`, so it was blocked even with
  the `integrity` that `sign` had added, while `audit` reported no findings.
  `sign` now adds `crossorigin="anonymous"` to such a tag when it adds
  `integrity` (module scripts and `modulepreload` are `cors` already, and an
  existing `crossorigin` is kept), and lists the tags it leaves alone because
  they had `integrity` already.
- **`audit` reports `script-no-cors`**: a script request an enforcing policy
  would block, same-origin or not, with or without `integrity`. Switch on
  `--enforce-headers` only once there are no `missing-integrity` and no
  `script-no-cors` findings.

## veil-guard 0.2.2 — 2026-12-10

### Fixed

- **`/.well-known/apple-app-site-association` is signed as `application/json`**
  (issue #1666). The file has no extension, so `sign` recorded
  `application/octet-stream`, while Apple requires it to be served as
  `application/json`; `audit` then reported `content-type-mismatch` on a file
  nobody had touched. The scanner now knows this well-known name (and its
  legacy root path `/apple-app-site-association`).
- **The extension is read from the file name only.** A dot in a directory name
  (`/.well-known/…`, `/v1.2/README`) was taken as the start of an extension.
  Files without an extension, dotfiles included, are `application/octet-stream`.
- **The nginx header snippet now works on a static site** (issue #1668).
  `veil-guard.nginx.conf` used one `location = /page.html` block per page. A
  request for the clean URL `/page`, served from `page.html` by `try_files`,
  never matched it, and an `add_header` inside a `location` drops every
  `add_header` of the `server` block (HSTS, `nosniff`, frame options). The file
  is now `map` blocks keyed by `$uri` for the `http` context: each page under
  its file and its clean URLs (`/page.html`, `/page`; `/dir/index.html`,
  `/dir/`, `/dir`), any other response under `script-src 'self'`. The `server`
  block sends `$veil_guard_csp`, `$veil_guard_integrity_policy` and
  `$veil_guard_integrity_policy_report_only`; one of the last two is empty and
  nginx omits an empty header, so `--enforce-headers` needs no config edit.
  **Breaking for anyone who included the old file inside a `server` block:**
  `nginx -t` now fails there (`map` is not allowed in `server`); move the
  include to the `http` context and add the three `add_header` lines.

## veil-guard 0.2.1 · @veilmesh/veil-guard-verify 0.4.0 — unreleased

### Fixed

- **A blocked navigation explains itself instead of showing a blank page**
  (issue #1003). A navigation blocked as tampered used to get an empty `526`,
  which Safari and Chrome show as a blank white page with no way out. It now
  gets a small self-contained page, still status `526`:
  - inline CSS only, no script, nothing it loads, and a CSP of
    `default-src 'none'`;
  - the failure in plain words, with the escaped path and the reason;
  - "Try again" and how to report it.

  A blocked subresource keeps the opaque empty `526`.
- **A deploy racing its manifest no longer locks the page.** Before blocking a
  navigation for its own HTML (hash or size mismatch), the worker reads the
  manifest once more, past every cache. It then judges the same bytes against
  the fresh manifest. A mismatch that survives is still blocked.
- **Navigations never stream.** A navigated page above the 512 KiB streaming
  threshold used to fail at the stream's flush, leaving a blank or half-drawn
  page. Navigations are now always judged whole, so they get the re-read and
  the explanation page too.

### Added

- `blockedResponseParts` and `blockedPage` in the policy module
  (`@veilmesh/veil-guard-verify/policy`).
- SPEC §8.4: what a blocked request is answered with.
- SPEC §8.5, for site operators: CDN features that rewrite HTML (RUM beacon
  injection, Rocket Loader, email obfuscation, auto-minify) break
  verification. It recommends `Cache-Control: no-transform` on HTML.
- CI: an audit of the live deployment from a second vantage point.
