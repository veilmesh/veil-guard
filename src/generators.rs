//! SRI injection, CSP hashes, and server header snippets — SPEC.md §10.

use crate::crypto::sha256;
use crate::html::{scan, splice, HtmlError, Tag};
use crate::paths::request_key;
use std::collections::HashMap;

// ---------------------------------------------------------------- base64
const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Standard alphabet with padding, as the SRI grammar requires.
pub fn base64(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0],
            *chunk.get(1).unwrap_or(&0),
            *chunk.get(2).unwrap_or(&0),
        ];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(B64[(n >> 18) as usize & 63] as char);
        out.push(B64[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            B64[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            B64[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn sri_value(sha384_hex: &str) -> Result<String, hex::FromHexError> {
    Ok(format!("sha384-{}", base64(&hex::decode(sha384_hex)?)))
}

// ---------------------------------------------------------------- SRI injection
#[derive(Debug, Default)]
pub struct SriReport {
    /// (tag name, resolved manifest key)
    pub applied: Vec<(String, String)>,
    /// Absolute URLs on another origin. SRI cannot cover them; CSP must.
    pub cross_origin: Vec<String>,
    /// Same-origin references that do not correspond to any scanned asset.
    pub unresolved: Vec<String>,
    /// Tags that already carried an `integrity` attribute; left untouched.
    pub preexisting: usize,
    /// Of `applied`, the tags that also got `crossorigin="anonymous"` (#1742).
    pub crossorigin_added: usize,
    /// Tags left untouched (they had `integrity` already) whose script request
    /// is still `no-cors`: an enforcing Integrity-Policy blocks them (#1742).
    pub no_cors: Vec<String>,
}

/// Rewrite one HTML document, adding `integrity` to every same-origin subresource
/// that supports it.
///
/// `page_key` is the document's own manifest key, used to resolve relative URLs.
/// `digests` maps manifest key to SHA-384 hex.
///
/// Every byte outside the inserted attributes is copied through unchanged — the
/// document is never re-serialized (SPEC §10.1).
pub fn inject_sri(
    html: &[u8],
    page_key: &str,
    digests: &HashMap<String, String>,
) -> Result<(Vec<u8>, SriReport), HtmlError> {
    let tags = scan(html)?;
    let mut report = SriReport::default();
    let mut insertions: Vec<(usize, String)> = Vec::new();

    for tag in &tags {
        let Some(url) = sri_target_url(tag) else {
            continue;
        };
        if tag.has_attr("integrity") {
            report.preexisting += 1;
            if script_request_is_no_cors(tag) {
                report.no_cors.push(url);
            }
            continue;
        }
        let Some(key) = resolve_same_origin(&url, page_key) else {
            report.cross_origin.push(url);
            continue;
        };
        let Some(hex_digest) = digests.get(&key) else {
            report.unresolved.push(key);
            continue;
        };
        let Ok(value) = sri_value(hex_digest) else {
            report.unresolved.push(key);
            continue;
        };

        // #1742: Integrity-Policy lets a script request through only in `cors`
        // or `same-origin` mode (W3C SRI, "Should request be blocked by
        // Integrity Policy", step 3). A classic `<script src>` or a script
        // preload without `crossorigin` is `no-cors`, so `integrity` alone would
        // not save it once the policy enforces. Same-origin, `anonymous` still
        // sends cookies and needs no CORS headers.
        let mut attrs = format!(" integrity=\"{value}\"");
        if script_request_is_no_cors(tag) {
            attrs.push_str(" crossorigin=\"anonymous\"");
            report.crossorigin_added += 1;
        }
        insertions.push((tag.gt, attrs));
        report.applied.push((tag.name.clone(), key));
    }

    Ok((splice(html, &mut insertions), report))
}

/// Rewrite one HTML document, injecting an `"integrity"` object into every
/// `<script type="importmap">` whose inline JSON contains `"imports"` or `"scopes"`.
///
/// The function returns the (possibly) rewritten bytes and a count of URL–hash
/// pairs that were added. Zero means the document had no import maps or they
/// already covered all local paths.
///
/// The splice strategy (SPEC §10.1): the JSON blob is never re-serialised. We
/// locate the existing `"integrity"` key if present and append entries, or
/// inject a new `,"integrity":{…}` fragment at the end of the outermost object.
pub fn inject_importmap_integrity(
    html: &[u8],
    digests: &HashMap<String, String>, // path → sha384-hex
) -> Result<(Vec<u8>, usize), HtmlError> {
    let tags = scan(html)?;
    let mut insertions: Vec<(usize, String)> = Vec::new();
    let mut total_injected = 0usize;

    for tag in &tags {
        // Only inline <script type="importmap"> (no src attribute).
        if tag.name != "script" {
            continue;
        }
        let ty = tag.attr("type").unwrap_or("").to_ascii_lowercase();
        if ty != "importmap" {
            continue;
        }
        if tag.attr("src").is_some() {
            continue;
        }
        let Some((body_start, body_end)) = tag.content else {
            continue;
        };

        let body = match std::str::from_utf8(&html[body_start..body_end]) {
            Ok(s) => s,
            Err(_) => continue, // non-UTF-8 importmap — skip.
        };

        // Parse the JSON to extract all URL values from "imports" and "scopes".
        let map: serde_json::Value = match serde_json::from_str(body) {
            Ok(v) => v,
            Err(_) => continue,
        };

        // Collect all (path, sha384) pairs that should go into "integrity".
        let mut entries: Vec<(String, String)> = Vec::new();
        collect_importmap_urls(&map, digests, &mut entries);
        if entries.is_empty() {
            continue;
        }

        // Decide where to splice.
        // Strategy: find the last `}` of the top-level importmap object and
        // insert `,"integrity":<obj>` immediately before it.
        // If "integrity" already exists leave the document untouched.
        if body.contains("\"integrity\"") {
            // Already has an integrity key — skip to avoid duplication.
            continue;
        }

        // Build the integrity JSON object (sorted by key for reproducibility).
        total_injected += entries.len();
        entries.sort_by(|a, b| a.0.cmp(&b.0));

        let integrity_obj: String = {
            let inner: Vec<String> = entries
                .iter()
                .map(|(path, sha384)| {
                    let value = sri_value(sha384).unwrap_or_default();
                    format!("\"{}\":\"{}\"", path, value)
                })
                .collect();
            format!("{{{}}}", inner.join(","))
        };

        // Find the last `}` in the importmap body and splice the integrity object in.
        let close_brace = match body.rfind('}') {
            Some(p) => body_start + p,
            None => continue,
        };

        let fragment = format!(",\"integrity\":{integrity_obj}");
        insertions.push((close_brace, fragment));
    }

    Ok((splice(html, &mut insertions), total_injected))
}

/// Recursively walk `"imports"` and `"scopes"` to collect all string URL values
/// that map to local paths present in `digests`.
fn collect_importmap_urls(
    map: &serde_json::Value,
    digests: &HashMap<String, String>,
    out: &mut Vec<(String, String)>,
) {
    // "imports": { specifier: url, … }
    if let Some(imports) = map.get("imports").and_then(|v| v.as_object()) {
        for url in imports.values() {
            if let Some(path) = url.as_str().and_then(local_path) {
                if let Some(sha384) = digests.get(path) {
                    out.push((path.to_string(), sha384.clone()));
                }
            }
        }
    }

    // "scopes": { prefix: { specifier: url, … }, … }
    if let Some(scopes) = map.get("scopes").and_then(|v| v.as_object()) {
        for scope_map in scopes.values() {
            if let Some(inner) = scope_map.as_object() {
                for url in inner.values() {
                    if let Some(path) = url.as_str().and_then(local_path) {
                        if let Some(sha384) = digests.get(path) {
                            out.push((path.to_string(), sha384.clone()));
                        }
                    }
                }
            }
        }
    }
}

/// Return `Some(path)` if `url` looks like a same-origin absolute path,
/// `None` otherwise (cross-origin, relative, data:, etc.).
fn local_path(url: &str) -> Option<&str> {
    let t = url.trim();
    if t.starts_with('/') && !t.starts_with("//") {
        Some(t.split(['?', '#']).next()?)
    } else {
        None
    }
}

/// The subresource URL of a tag that supports `integrity`, if it has one.
///
/// SRI applies to `<script src>` and to `<link>` with `rel` of `stylesheet`,
/// `modulepreload`, or `preload` with `as=script`/`as=style`. Everything else —
/// icons, canonical links, preconnect — is not an integrity-checked subresource.
fn sri_target_url(tag: &Tag) -> Option<String> {
    match tag.name.as_str() {
        "script" => tag.attr("src").map(str::to_string),
        "link" => {
            let rel = tag.attr("rel")?.to_ascii_lowercase();
            let rels: Vec<&str> = rel.split_ascii_whitespace().collect();
            let eligible = rels.contains(&"stylesheet")
                || rels.contains(&"modulepreload")
                || (rels.contains(&"preload")
                    && matches!(
                        tag.attr("as").map(|a| a.to_ascii_lowercase()).as_deref(),
                        Some("script") | Some("style")
                    ));
            if eligible {
                tag.attr("href").map(str::to_string)
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Whether `tag` makes a request with the `script` destination in `no-cors`
/// mode, the one an enforcing `Integrity-Policy: blocked-destinations=(script)`
/// blocks whatever its `integrity` (#1742): a classic `<script src>` or a
/// `<link rel="preload" as="script">` without `crossorigin`. Module scripts and
/// `modulepreload` are always `cors`.
pub fn script_request_is_no_cors(tag: &Tag) -> bool {
    if tag.has_attr("crossorigin") {
        return false;
    }
    match tag.name.as_str() {
        "script" => {
            tag.has_attr("src")
                && !tag
                    .attr("type")
                    .is_some_and(|t| t.trim().eq_ignore_ascii_case("module"))
        }
        "link" => {
            let rel = tag.attr("rel").unwrap_or("").to_ascii_lowercase();
            rel.split_ascii_whitespace().any(|r| r == "preload")
                && tag
                    .attr("as")
                    .is_some_and(|a| a.trim().eq_ignore_ascii_case("script"))
        }
        _ => false,
    }
}

/// Resolve a URL reference to a manifest key, or `None` if it is not same-origin.
fn resolve_same_origin(url: &str, page_key: &str) -> Option<String> {
    let trimmed = url.trim();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') {
        return None;
    }
    if let Some(colon) = trimmed.find(':') {
        // A scheme, unless the colon appears after a path separator or query.
        let before = &trimmed[..colon];
        if !before.contains('/') && !before.contains('?') && !before.is_empty() {
            return None;
        }
    }

    let without_query = trimmed.split(['?', '#']).next().unwrap_or("");

    let absolute = if let Some(rest) = without_query.strip_prefix('/') {
        format!("/{rest}")
    } else {
        // Relative to the directory holding the page.
        let dir = page_key.rsplit_once('/').map(|(d, _)| d).unwrap_or("");
        let mut parts: Vec<&str> = dir.split('/').filter(|s| !s.is_empty()).collect();
        for component in without_query.split('/') {
            match component {
                "" | "." => {}
                ".." => {
                    parts.pop()?;
                }
                other => parts.push(other),
            }
        }
        format!("/{}", parts.join("/"))
    };

    request_key(&absolute)
}

// ---------------------------------------------------------------- CSP
/// Inline `<script>` types that are data blocks, never executed, and therefore not
/// subject to `script-src`. Everything else gets a hash — including unknown types,
/// because an unnecessary hash is harmless while a missing one breaks the page.
const INERT_SCRIPT_TYPES: &[&str] = &[
    "application/ld+json",
    "application/json",
    "text/plain",
    "text/template",
    "text/x-template",
];

/// SHA-256 hashes of every executable inline script, as CSP `script-src` sources.
///
/// SPEC §10 step 6: computed from the post-splice bytes, so that what is hashed is
/// what actually ships.
pub fn inline_script_hashes(html: &[u8]) -> Result<Vec<String>, HtmlError> {
    let mut out = Vec::new();
    for tag in scan(html)? {
        if tag.name != "script" || tag.has_attr("src") {
            continue;
        }
        let Some((start, end)) = tag.content else {
            continue;
        };
        let ty = tag
            .attr("type")
            .map(|t| t.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if INERT_SCRIPT_TYPES.contains(&ty.as_str()) {
            continue;
        }
        let body = &html[start..end];
        if body.iter().all(|b| b.is_ascii_whitespace()) {
            continue;
        }
        let value = format!("'sha256-{}'", base64(&sha256(body)));
        if !out.contains(&value) {
            out.push(value);
        }
    }
    Ok(out)
}

/// A `script-src` directive for one page.
///
/// `extra` holds sources the signer has chosen to trust beyond the origin and the
/// page's own inline scripts — a tag manager, an analytics host. They cannot be
/// derived from the build: nothing in `dist` records that an inline bootstrap will
/// go on to inject a script from somewhere else. Every entry widens the policy, so
/// the flag that supplies them is deliberately explicit and per-source.
pub fn csp_script_src(inline_hashes: &[String], extra: &[String]) -> String {
    let mut parts = vec!["'self'".to_string()];
    parts.extend(inline_hashes.iter().cloned());
    for source in extra {
        if !parts.contains(source) {
            parts.push(source.clone());
        }
    }
    format!("script-src {}", parts.join(" "))
}

// ---------------------------------------------------------------- headers
#[derive(Debug, Clone)]
pub struct PageHeaders {
    pub path: String,
    pub csp: String,
}

/// SPEC §2 note: `Integrity-Policy` is header-only — there is no `<meta>` form —
/// so a deployment that cannot set response headers cannot use it at all.
pub const INTEGRITY_POLICY: &str = "Integrity-Policy: blocked-destinations=(script)";
pub const INTEGRITY_POLICY_REPORT_ONLY: &str =
    "Integrity-Policy-Report-Only: blocked-destinations=(script)";

/// Netlify / Cloudflare Pages `_headers`.
pub fn headers_netlify(pages: &[PageHeaders], enforce: bool) -> String {
    let policy = if enforce {
        INTEGRITY_POLICY
    } else {
        INTEGRITY_POLICY_REPORT_ONLY
    };
    let (name, value) = policy.split_once(": ").expect("well-formed policy");
    let mut out = String::from("# Generated by veil-guard. Start in report-only mode.\n");
    for p in pages {
        out.push_str(&format!("\n{}\n", p.path));
        out.push_str(&format!("  Content-Security-Policy: {}\n", p.csp));
        out.push_str(&format!("  {name}: {value}\n"));
    }
    out
}

/// nginx: `map` blocks keyed by `$uri`, for the `http` context.
///
/// Not `location` blocks, for two reasons that each break a per-page policy:
///
/// - a static site generator's pages are requested as `/faq`, served from
///   `faq.html` by `try_files $uri $uri.html` inside `location /`, so a
///   `location = /faq.html` never matches the real request;
/// - any `add_header` in a `location` drops every `add_header` inherited from
///   the `server` block (HSTS, `nosniff`, frame options), silently.
///
/// With maps the `server` block keeps one set of `add_header` lines, now with
/// variables, and nothing else changes. Each page is keyed under every `$uri`
/// that serves it: `/faq.html` and `/faq`; `/docs/index.html`, `/docs/` and
/// `/docs`. Any other response (assets, feeds, the manifest) gets the policy
/// with no inline hashes. The two Integrity-Policy variables hold one value and
/// one empty string; nginx sends no header for an empty value, so switching to
/// `--enforce-headers` is a regenerated file and a reload, not a config edit.
pub fn headers_nginx(pages: &[PageHeaders], enforce: bool) -> String {
    let value = INTEGRITY_POLICY
        .split_once(": ")
        .expect("well-formed policy")
        .1;
    let (enforcing, report_only) = if enforce { (value, "") } else { ("", value) };
    let mut out = String::from(concat!(
        "# Generated by veil-guard. Include in the `http` context (outside any `server`\n",
        "# block), then in the site's `server` block send the variables:\n",
        "#\n",
        "#     add_header Content-Security-Policy $veil_guard_csp always;\n",
        "#     add_header Integrity-Policy $veil_guard_integrity_policy always;\n",
        "#     add_header Integrity-Policy-Report-Only $veil_guard_integrity_policy_report_only always;\n",
        "#\n",
        "# Keep them in the `server` block: an `add_header` inside a nested block drops\n",
        "# every `add_header` the `server` block sets. nginx sends no header whose value\n",
        "# is empty, so only one Integrity-Policy header goes out.\n",
    ));
    out.push_str("\nmap $uri $veil_guard_csp {\n");
    out.push_str(&format!(
        "    default {};\n",
        nginx_quote(&csp_script_src(&[], &[]))
    ));
    for p in pages {
        for key in served_uris(&p.path) {
            out.push_str(&format!(
                "    {} {};\n",
                nginx_quote(&key),
                nginx_quote(&p.csp)
            ));
        }
    }
    out.push_str("}\n");
    for (var, value) in [
        ("veil_guard_integrity_policy", enforcing),
        ("veil_guard_integrity_policy_report_only", report_only),
    ] {
        out.push_str(&format!(
            "\nmap $uri ${var} {{\n    default {};\n}}\n",
            nginx_quote(value)
        ));
    }
    out
}

/// Every `$uri` under which a page can be served: the file itself, and for a
/// static site generator's flat or directory pages their clean URLs.
fn served_uris(path: &str) -> Vec<String> {
    let mut keys = vec![path.to_string()];
    if let Some(dir) = path.strip_suffix("/index.html") {
        keys.push(format!("{dir}/"));
        if !dir.is_empty() {
            keys.push(dir.to_string());
        }
    } else if let Some(stem) = path.strip_suffix(".html") {
        if !stem.is_empty() && !stem.ends_with('/') {
            keys.push(stem.to_string());
        }
    }
    keys
}

/// A double-quoted nginx string. `$` is left alone: map keys are never
/// interpolated, and the values are CSP directives (base64 hashes, host
/// sources), which hold no `$`.
fn nginx_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        if c == '"' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

pub fn headers_caddy(pages: &[PageHeaders], enforce: bool) -> String {
    let policy = if enforce {
        INTEGRITY_POLICY
    } else {
        INTEGRITY_POLICY_REPORT_ONLY
    };
    let (name, value) = policy.split_once(": ").expect("well-formed policy");
    let mut out = String::from("# Generated by veil-guard.\n");
    for p in pages {
        out.push_str(&format!(
            "\n@page{} path {}\nheader @page{} {{\n",
            sanitize(&p.path),
            p.path,
            sanitize(&p.path)
        ));
        out.push_str(&format!("    Content-Security-Policy \"{}\"\n", p.csp));
        out.push_str(&format!("    {name} \"{value}\"\n"));
        out.push_str("}\n");
    }
    out
}

fn sanitize(path: &str) -> String {
    path.chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
        .collect()
}
