//! Scanner, HTML locator and generator tests — SPEC.md §7, §10.

use std::collections::HashMap;
use veil_guard::generators::*;
use veil_guard::html::*;
use veil_guard::scanner::*;

fn digests(pairs: &[(&str, &str)]) -> HashMap<String, String> {
    pairs
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect()
}

const D: &str =
    "aa00bb11cc22dd33ee44ff5566778899aabbccddeeff00112233445566778899aabbccddeeff0011223344556677";

// ------------------------------------------------------------------ html locator
#[test]
fn finds_script_and_link_tags() {
    let html = br#"<html><head><link rel="stylesheet" href="/a.css"><script type="module" src="/a.js"></script></head></html>"#;
    let tags = scan(html).unwrap();
    assert_eq!(tags.len(), 2);
    assert_eq!(tags[0].name, "link");
    assert_eq!(tags[0].attr("href"), Some("/a.css"));
    assert_eq!(tags[1].attr("src"), Some("/a.js"));
    assert_eq!(tags[1].attr("type"), Some("module"));
}

#[test]
fn ignores_tags_inside_comments() {
    let html = br#"<head><!-- <script src="/evil.js"></script> --><link rel="stylesheet" href="/a.css"></head>"#;
    let tags = scan(html).unwrap();
    assert_eq!(
        tags.len(),
        1,
        "the commented-out script must not be reported"
    );
    assert_eq!(tags[0].name, "link");
}

#[test]
fn ignores_markup_inside_script_bodies() {
    // A '<' inside a JavaScript string is not markup. Reading it as markup would
    // put a splice offset in the middle of someone's code.
    let html = br#"<script>const s = "<link rel=stylesheet href=/evil.css>"; if (a<b) {}</script><link rel="stylesheet" href="/real.css">"#;
    let tags = scan(html).unwrap();
    assert_eq!(tags.len(), 2);
    assert_eq!(tags[0].name, "script");
    assert_eq!(tags[1].attr("href"), Some("/real.css"));
}

#[test]
fn quoted_attribute_values_may_contain_gt() {
    let html = br#"<link rel="stylesheet" title="a > b" href="/a.css">"#;
    let tags = scan(html).unwrap();
    assert_eq!(tags.len(), 1);
    assert_eq!(tags[0].attr("title"), Some("a > b"));
    assert_eq!(tags[0].attr("href"), Some("/a.css"));
    assert_eq!(tags[0].end, html.len(), "the tag must end at the real '>'");
}

#[test]
fn close_tag_must_match_exactly() {
    let html = br#"<script>var x = "</scriptfoo>";</script><link rel="stylesheet" href="/a.css">"#;
    let tags = scan(html).unwrap();
    assert_eq!(tags.len(), 2, "`</scriptfoo` must not terminate a script");
}

#[test]
fn handles_quoting_styles_and_entities() {
    let html = br#"<link rel=stylesheet href='/a.css?x=1&amp;y=2'><script src=/b.js></script>"#;
    let tags = scan(html).unwrap();
    assert_eq!(tags[0].attr("rel"), Some("stylesheet"));
    assert_eq!(tags[0].attr("href"), Some("/a.css?x=1&y=2"));
    assert_eq!(tags[1].attr("src"), Some("/b.js"));
}

#[test]
fn malformed_input_fails_closed() {
    assert!(matches!(
        scan(br#"<link rel="stylesheet" href="/a.css""#),
        Err(HtmlError::UnterminatedTag(_))
    ));
    assert!(matches!(
        scan(br#"<!-- never closed"#),
        Err(HtmlError::UnterminatedComment(_))
    ));
    assert!(matches!(
        scan(br#"<script>forever"#),
        Err(HtmlError::UnterminatedRawText(_))
    ));
}

#[test]
fn doctype_and_bare_angle_brackets_are_not_tags() {
    let html = b"<!DOCTYPE html><p>5 < 6 and 7 > 4</p><link rel=\"stylesheet\" href=\"/a.css\">";
    let tags = scan(html).unwrap();
    assert_eq!(tags.len(), 1);
}

#[test]
fn splice_only_inserts() {
    let original = b"<a><b><c>";
    let mut ins = vec![(3usize, " X".to_string()), (6usize, " Y".to_string())];
    let out = splice(original, &mut ins);
    assert_eq!(out, b"<a> X<b> Y<c>");
    // Removing the insertions restores the original exactly.
    let restored: Vec<u8> = String::from_utf8(out)
        .unwrap()
        .replace(" X", "")
        .replace(" Y", "")
        .into_bytes();
    assert_eq!(restored, original);
}

// ------------------------------------------------------------------ SRI targeting
#[test]
fn targets_only_integrity_capable_subresources() {
    let html = br#"<head>
<link rel="icon" href="/favicon.svg">
<link rel="canonical" href="/">
<link rel="preconnect" href="https://fonts.example">
<link rel="stylesheet" href="/a.css">
<link rel="modulepreload" href="/m.js">
<link rel="preload" as="script" href="/p.js">
<link rel="preload" as="font" href="/f.woff2">
<script src="/a.js"></script>
<script>inline()</script>
</head>"#;
    let d = digests(&[
        ("/favicon.svg", D),
        ("/a.css", D),
        ("/m.js", D),
        ("/p.js", D),
        ("/f.woff2", D),
        ("/a.js", D),
    ]);
    let (_, report) = inject_sri(html, "/index.html", &d).unwrap();
    let keys: Vec<&str> = report.applied.iter().map(|(_, k)| k.as_str()).collect();
    assert_eq!(keys, vec!["/a.css", "/m.js", "/p.js", "/a.js"]);
    assert!(report.cross_origin.is_empty());
}

#[test]
fn cross_origin_is_reported_not_rewritten() {
    let html = br#"<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Inter">
<link rel="stylesheet" href="//cdn.example/x.css">"#;
    let (out, report) = inject_sri(html, "/index.html", &digests(&[])).unwrap();
    assert_eq!(out, html, "cross-origin references must be left alone");
    assert_eq!(report.cross_origin.len(), 2);
    assert!(report.applied.is_empty());
}

#[test]
fn relative_urls_resolve_against_the_page() {
    let html =
        br#"<script src="../assets/app.js"></script><link rel="stylesheet" href="./local.css">"#;
    let d = digests(&[("/assets/app.js", D), ("/blog/local.css", D)]);
    let (_, report) = inject_sri(html, "/blog/post.html", &d).unwrap();
    let keys: Vec<&str> = report.applied.iter().map(|(_, k)| k.as_str()).collect();
    assert_eq!(keys, vec!["/assets/app.js", "/blog/local.css"]);
}

#[test]
fn existing_integrity_is_left_alone() {
    let html = br#"<script src="/a.js" integrity="sha384-existing"></script>"#;
    let (out, report) = inject_sri(html, "/index.html", &digests(&[("/a.js", D)])).unwrap();
    assert_eq!(out, html);
    assert_eq!(report.preexisting, 1);
    assert!(report.applied.is_empty());
}

// #1742: an enforcing Integrity-Policy blocks a `no-cors` script request even
// with `integrity`, so sign makes the classic ones `cors`.
#[test]
fn a_classic_script_gets_crossorigin_with_its_integrity() {
    let html = br#"<script src="/a.js"></script>
<script type="module" src="/m.js"></script>
<script src="/c.js" crossorigin="use-credentials"></script>
<link rel="preload" as="script" href="/p.js">
<link rel="modulepreload" href="/mp.js">
<link rel="stylesheet" href="/a.css">"#;
    let d = digests(&[
        ("/a.js", D),
        ("/m.js", D),
        ("/c.js", D),
        ("/p.js", D),
        ("/mp.js", D),
        ("/a.css", D),
    ]);
    let (out, report) = inject_sri(html, "/index.html", &d).unwrap();
    let out = String::from_utf8(out).unwrap();
    let sri = sri_value(D).unwrap();
    assert_eq!(report.applied.len(), 6);
    assert_eq!(report.crossorigin_added, 2);
    assert!(out.contains(&format!(
        r#"<script src="/a.js" integrity="{sri}" crossorigin="anonymous">"#
    )));
    assert!(out.contains(&format!(
        r#"<link rel="preload" as="script" href="/p.js" integrity="{sri}" crossorigin="anonymous">"#
    )));
    // Module scripts and modulepreload are cors already; a crossorigin that is
    // there is kept as it is; a stylesheet is not a script destination.
    assert!(out.contains(&format!(
        r#"<script type="module" src="/m.js" integrity="{sri}">"#
    )));
    assert!(out.contains(&format!(
        r#"<script src="/c.js" crossorigin="use-credentials" integrity="{sri}">"#
    )));
    assert!(out.contains(&format!(
        r#"<link rel="modulepreload" href="/mp.js" integrity="{sri}">"#
    )));
    assert!(out.contains(&format!(
        r#"<link rel="stylesheet" href="/a.css" integrity="{sri}">"#
    )));
}

#[test]
fn an_existing_integrity_without_crossorigin_is_reported() {
    let html = br#"<script src="/a.js" integrity="sha384-existing"></script>
<script src="/b.js" integrity="sha384-existing" crossorigin="anonymous"></script>"#;
    let (out, report) =
        inject_sri(html, "/index.html", &digests(&[("/a.js", D), ("/b.js", D)])).unwrap();
    assert_eq!(out, html, "a tag with integrity is never rewritten");
    assert_eq!(report.no_cors, vec!["/a.js"]);
}

#[test]
fn which_requests_an_integrity_policy_blocks() {
    let blocked = |html: &[u8]| {
        let tags = veil_guard::html::scan(html).unwrap();
        veil_guard::generators::script_request_is_no_cors(&tags[0])
    };
    assert!(blocked(br#"<script src="/a.js"></script>"#));
    assert!(blocked(
        br#"<script src="https://cdn.example/a.js" integrity="sha384-x"></script>"#
    ));
    assert!(blocked(
        br#"<script type="text/javascript" src="/a.js"></script>"#
    ));
    assert!(blocked(br#"<link rel="preload" as="script" href="/p.js">"#));
    assert!(!blocked(br#"<script src="/a.js" crossorigin></script>"#));
    assert!(!blocked(br#"<script type="MODULE" src="/a.js"></script>"#));
    assert!(!blocked(br#"<script>inline()</script>"#));
    assert!(!blocked(br#"<link rel="modulepreload" href="/m.js">"#));
    assert!(!blocked(br#"<link rel="stylesheet" href="/a.css">"#));
    assert!(!blocked(
        br#"<link rel="preload" as="style" href="/a.css">"#
    ));
}

#[test]
fn unresolved_same_origin_reference_is_reported() {
    let html = br#"<script src="/missing.js"></script>"#;
    let (out, report) = inject_sri(html, "/index.html", &digests(&[])).unwrap();
    assert_eq!(out, html);
    assert_eq!(report.unresolved, vec!["/missing.js"]);
}

#[test]
fn query_strings_are_stripped_when_resolving() {
    let html = br#"<script src="/a.js?v=2"></script>"#;
    let (_, report) = inject_sri(html, "/index.html", &digests(&[("/a.js", D)])).unwrap();
    assert_eq!(report.applied.len(), 1);
}

#[test]
fn injection_is_a_pure_insertion() {
    let html = br#"<!doctype html>
<html><head><link rel="stylesheet" crossorigin="" href="/a.css">
<script type="module" crossorigin="" src="/a.js"></script></head>
<body><div id="app">hydrated content</div></body></html>"#;
    let (out, _) = inject_sri(
        html,
        "/index.html",
        &digests(&[("/a.css", D), ("/a.js", D)]),
    )
    .unwrap();

    let sri = sri_value(D).unwrap();
    let stripped = String::from_utf8(out)
        .unwrap()
        .replace(&format!(" integrity=\"{sri}\""), "");
    assert_eq!(
        stripped.as_bytes(),
        html,
        "every byte outside the inserted attributes must be untouched"
    );
}

// ------------------------------------------------------------------ CSP
#[test]
fn inline_hashes_skip_data_blocks_and_empty_scripts() {
    let html = br#"<script type="application/ld+json">{"@type":"WebSite"}</script>
<script>real()</script>
<script type="module">alsoReal()</script>
<script src="/external.js"></script>
<script>   </script>"#;
    let hashes = inline_script_hashes(html).unwrap();
    assert_eq!(
        hashes.len(),
        2,
        "ld+json, external and whitespace-only are excluded"
    );
    assert!(hashes
        .iter()
        .all(|h| h.starts_with("'sha256-") && h.ends_with('\'')));
}

#[test]
fn unknown_script_types_are_hashed_conservatively() {
    // An unnecessary hash is harmless; a missing one breaks the page under CSP.
    let html = br#"<script type="importmap">{"imports":{}}</script>"#;
    assert_eq!(inline_script_hashes(html).unwrap().len(), 1);
}

#[test]
fn identical_inline_scripts_are_deduplicated() {
    let html = br#"<script>same()</script><script>same()</script>"#;
    assert_eq!(inline_script_hashes(html).unwrap().len(), 1);
}

#[test]
fn base64_and_sri_encoding() {
    assert_eq!(base64(b""), "");
    assert_eq!(base64(b"f"), "Zg==");
    assert_eq!(base64(b"fo"), "Zm8=");
    assert_eq!(base64(b"foo"), "Zm9v");
    assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    assert!(sri_value(D).unwrap().starts_with("sha384-"));
}

#[test]
fn csp_directive_shape() {
    let csp = csp_script_src(&["'sha256-abc'".into()], &[]);
    assert_eq!(csp, "script-src 'self' 'sha256-abc'");
}

#[test]
fn csp_extra_sources_are_appended_and_deduplicated() {
    // A tag manager: the inline bootstrap is hashed from the built page, but the
    // host it injects from appears nowhere in dist and has to be named.
    let csp = csp_script_src(
        &["'sha256-abc'".into()],
        &[
            "https://www.googletagmanager.com".into(),
            "https://www.googletagmanager.com".into(),
            "'self'".into(),
        ],
    );
    assert_eq!(
        csp,
        "script-src 'self' 'sha256-abc' https://www.googletagmanager.com"
    );
}

// ------------------------------------------------------------------ nginx headers
fn page(path: &str, csp: &str) -> PageHeaders {
    PageHeaders {
        path: path.into(),
        csp: csp.into(),
    }
}

#[test]
fn nginx_headers_are_maps_keyed_by_every_uri_that_serves_the_page() {
    // #1668: `location = /blog.html` never matched a request for `/blog`, and an
    // `add_header` in a location dropped the server block's HSTS and nosniff.
    let conf = headers_nginx(
        &[
            page("/index.html", "script-src 'self' 'sha256-i'"),
            page("/blog.html", "script-src 'self' 'sha256-b'"),
            page("/docs/index.html", "script-src 'self' 'sha256-d'"),
        ],
        false,
    );
    assert!(!conf.contains("location"), "{conf}");
    assert!(conf.contains("map $uri $veil_guard_csp {\n    default \"script-src 'self'\";\n"));
    for line in [
        "    \"/index.html\" \"script-src 'self' 'sha256-i'\";",
        "    \"/\" \"script-src 'self' 'sha256-i'\";",
        "    \"/blog.html\" \"script-src 'self' 'sha256-b'\";",
        "    \"/blog\" \"script-src 'self' 'sha256-b'\";",
        "    \"/docs/index.html\" \"script-src 'self' 'sha256-d'\";",
        "    \"/docs/\" \"script-src 'self' 'sha256-d'\";",
        "    \"/docs\" \"script-src 'self' 'sha256-d'\";",
    ] {
        assert!(
            conf.lines().any(|l| l == line),
            "missing {line:?} in\n{conf}"
        );
    }
    // The root index has no clean URL other than `/`.
    assert!(!conf.lines().any(|l| l.starts_with("    \"\" ")), "{conf}");
    // Report-only: the enforcing variable is empty, so nginx sends no header.
    assert!(conf.contains("map $uri $veil_guard_integrity_policy {\n    default \"\";\n}"));
    assert!(conf.contains(
        "map $uri $veil_guard_integrity_policy_report_only {\n    default \"blocked-destinations=(script)\";\n}"
    ));
}

#[test]
fn nginx_headers_enforce_by_swapping_the_two_integrity_variables() {
    let conf = headers_nginx(&[page("/a.html", "script-src 'self'")], true);
    assert!(conf.contains(
        "map $uri $veil_guard_integrity_policy {\n    default \"blocked-destinations=(script)\";\n}"
    ));
    assert!(
        conf.contains("map $uri $veil_guard_integrity_policy_report_only {\n    default \"\";\n}")
    );
}

#[test]
fn nginx_headers_quote_paths_that_would_break_the_config() {
    let conf = headers_nginx(&[page("/we \"say\" hi.html", "script-src 'self'")], false);
    assert!(
        conf.contains("    \"/we \\\"say\\\" hi.html\" \"script-src 'self'\";"),
        "{conf}"
    );
}

// ------------------------------------------------------------------ scanner
#[test]
fn content_types_match_the_spec_spellings() {
    assert_eq!(content_type_for("/a.js"), "text/javascript");
    assert_eq!(content_type_for("/a.mjs"), "text/javascript");
    assert_eq!(content_type_for("/a.wasm"), "application/wasm");
    assert_eq!(content_type_for("/a.css"), "text/css");
    assert_eq!(content_type_for("/a.html"), "text/html");
    assert_eq!(content_type_for("/a.unknown"), "application/octet-stream");
    assert_eq!(content_type_for("/NoExtension"), "application/octet-stream");
}

#[test]
fn well_known_files_without_an_extension_get_their_standard_type() {
    // #1666: Apple requires application/json for the associated-domains file,
    // and the site serves it so; the manifest must agree.
    assert_eq!(
        content_type_for("/.well-known/apple-app-site-association"),
        "application/json"
    );
    assert_eq!(
        content_type_for("/apple-app-site-association"),
        "application/json"
    );
    assert_eq!(
        content_type_for("/.well-known/assetlinks.json"),
        "application/json"
    );
    assert_eq!(content_type_for("/.well-known/security.txt"), "text/plain");
    // A dot in a directory name is not the file's extension.
    assert_eq!(
        content_type_for("/.well-known/unknown-file"),
        "application/octet-stream"
    );
    assert_eq!(content_type_for("/v1.2/README"), "application/octet-stream");
    // A dotfile has no extension either.
    assert_eq!(content_type_for("/.htaccess"), "application/octet-stream");
    // Only the exact served path, not a look-alike in another directory.
    assert_eq!(
        content_type_for("/docs/apple-app-site-association"),
        "application/octet-stream"
    );
}

#[test]
fn scan_normalizes_excludes_and_sorts() {
    let tmp = std::env::temp_dir().join(format!("vg-scan-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(tmp.join("assets")).unwrap();
    std::fs::create_dir_all(tmp.join(".vite")).unwrap();
    std::fs::write(tmp.join("index.html"), b"<html></html>").unwrap();
    std::fs::write(tmp.join("assets/app.js"), b"x").unwrap();
    std::fs::write(tmp.join(".DS_Store"), b"junk").unwrap();
    std::fs::write(tmp.join(".vite/ssr-manifest.json"), b"{}").unwrap();

    let assets = scan_dist(&tmp).unwrap();
    let keys: Vec<&str> = assets.iter().map(|a| a.key.as_str()).collect();
    assert_eq!(
        keys,
        vec!["/assets/app.js", "/index.html"],
        "sorted, residue excluded"
    );
    assert!(assets[0].sha256.len() == 64 && assets[0].sha384.len() == 96);

    std::fs::remove_dir_all(&tmp).unwrap();
}

#[test]
fn scan_rejects_symlinks() {
    #[cfg(unix)]
    {
        let tmp = std::env::temp_dir().join(format!("vg-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        std::fs::write(tmp.join("real.js"), b"x").unwrap();
        std::os::unix::fs::symlink(tmp.join("real.js"), tmp.join("link.js")).unwrap();

        assert!(
            matches!(scan_dist(&tmp), Err(ScanError::Symlink(_))),
            "a symlink in dist must stop the build, not be silently followed"
        );
        std::fs::remove_dir_all(&tmp).unwrap();
    }
}

// ------------------------------------------------------------------ SPEC §7.1.1
#[test]
fn scope_html_extension_defaults_to_off_and_round_trips() {
    use veil_guard::manifest::Scope;

    // Absent in the JSON means off. A verifier that reads an older manifest must not
    // start resolving `/faq` against `/faq.html` on its own initiative.
    let legacy: Scope = serde_json::from_str(r#"{"include":["/"],"exclude":[]}"#).unwrap();
    assert!(!legacy.html_extension);

    let opted_in: Scope =
        serde_json::from_str(r#"{"include":["/"],"exclude":[],"html_extension":true}"#).unwrap();
    assert!(opted_in.html_extension);

    // The manifest is signed as bytes, so the field has to survive a round trip
    // exactly as written.
    let back = serde_json::to_string(&opted_in).unwrap();
    assert!(back.contains(r#""html_extension":true"#));
}

// ------------------------------------------------------------------ CLI, end to end
//
// These drive the compiled binary. The point is not to re-check logic the unit
// tests already cover, but to catch the class of bug where a flag is parsed and
// then quietly ignored — which no test that reimplements the behaviour can see.

mod cli {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::{Command, Output};

    const BIN: &str = env!("CARGO_BIN_EXE_veil-guard");

    fn tmpdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "vg-cli-{tag}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn run(args: &[&str]) -> Output {
        Command::new(BIN).args(args).output().expect("binary runs")
    }

    fn ok(args: &[&str]) -> String {
        let out = run(args);
        assert!(
            out.status.success(),
            "`veil-guard {}` failed:\n{}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8_lossy(&out.stdout).into_owned()
    }

    /// A two-signer build directory with one asset, ready to sign.
    fn fixture(dir: &Path) -> (PathBuf, Vec<PathBuf>) {
        let dist = dir.join("dist");
        fs::create_dir_all(&dist).unwrap();
        fs::write(dist.join("app.js"), b"export const x = 1;\n").unwrap();

        let keys = dir.join("keys");
        for n in ["a", "b"] {
            ok(&["keygen", "--out-dir", keys.to_str().unwrap(), "--name", n]);
        }
        let trust_root = dir.join("trust-root.json");
        ok(&[
            "trust-root",
            "--key",
            keys.join("a.pub.json").to_str().unwrap(),
            "--key",
            keys.join("b.pub.json").to_str().unwrap(),
            "--threshold",
            "2",
            "--out",
            trust_root.to_str().unwrap(),
        ]);
        (
            trust_root,
            vec![keys.join("a.key.json"), keys.join("b.key.json")],
        )
    }

    #[test]
    fn provenance_json_reaches_the_signed_manifest() {
        let dir = tmpdir("prov");
        let (trust_root, keys) = fixture(&dir);
        let prov = dir.join("prov.json");
        fs::write(
            &prov,
            br#"{"builder":{"id":"https://example/runs/1"},"build_type":"https://slsa.dev/provenance/v1"}"#,
        )
        .unwrap();

        ok(&[
            "sign",
            "--dist",
            dir.join("dist").to_str().unwrap(),
            "--trust-root",
            trust_root.to_str().unwrap(),
            "--key",
            keys[0].to_str().unwrap(),
            "--key",
            keys[1].to_str().unwrap(),
            "--source-commit",
            "deadbeef",
            "--provenance-json",
            prov.to_str().unwrap(),
        ]);

        let manifest: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("dist/veil-guard-manifest.json")).unwrap())
                .unwrap();

        assert_eq!(
            manifest["source"]["slsa_provenance"]["builder"]["id"], "https://example/runs/1",
            "the file's contents must land under source.slsa_provenance"
        );
        // The two fields that were there before must survive the merge.
        assert_eq!(manifest["source"]["commit"], "deadbeef");
        assert!(manifest["source"]["toolchain"]["veil_guard"].is_string());

        // And the result must still verify: `source` is inside the signed bytes.
        ok(&[
            "verify",
            "--dist",
            dir.join("dist").to_str().unwrap(),
            "--trust-root",
            trust_root.to_str().unwrap(),
        ]);
    }

    #[test]
    fn oversized_provenance_is_refused() {
        let dir = tmpdir("provbig");
        let (trust_root, keys) = fixture(&dir);
        let prov = dir.join("prov.json");
        // Every client re-fetches the manifest on every cold start, so this is a
        // hard limit rather than a warning.
        let filler = "x".repeat(32 * 1024);
        fs::write(&prov, format!(r#"{{"note":"{filler}"}}"#)).unwrap();

        let out = run(&[
            "sign",
            "--dist",
            dir.join("dist").to_str().unwrap(),
            "--trust-root",
            trust_root.to_str().unwrap(),
            "--key",
            keys[0].to_str().unwrap(),
            "--key",
            keys[1].to_str().unwrap(),
            "--provenance-json",
            prov.to_str().unwrap(),
        ]);
        assert!(
            !out.status.success(),
            "an oversized file must stop the build"
        );
        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(
            msg.contains("the limit is"),
            "the error should name the limit, got: {msg}"
        );
    }

    #[test]
    fn keygen_builds_a_kms_backed_signer() {
        use p256::pkcs8::EncodePublicKey as _;

        let dir = tmpdir("kmskey");
        // Stand in for `aws kms get-public-key`: a P-256 public key as DER SPKI.
        let secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let der = secret.public_key().to_public_key_der().unwrap();
        let der_path = dir.join("p256.der");
        fs::write(&der_path, der.as_bytes()).unwrap();

        let arn = "arn:aws:kms:eu-west-1:000000000000:key/abc";
        ok(&[
            "keygen",
            "--out-dir",
            dir.join("keys").to_str().unwrap(),
            "--name",
            "remote",
            "--p256-public-der",
            der_path.to_str().unwrap(),
            "--kms-key-id",
            arn,
        ]);

        let kf: serde_json::Value =
            serde_json::from_slice(&fs::read(dir.join("keys/remote.key.json")).unwrap()).unwrap();

        assert!(
            kf.get("p256_private_pkcs8").is_none(),
            "the whole point is that no P-256 private key is written"
        );
        assert_eq!(
            kf["kms_key_id"], arn,
            "the signer must remember its own key"
        );
        assert!(kf["ed25519_seed"].is_string(), "the Ed25519 half is local");

        // SPEC §4.2: key_id is a hash over both public keys, so the imported
        // P-256 point must be the uncompressed SEC1 form, not the SPKI wrapper.
        let p256_hex = kf["p256_public"].as_str().unwrap();
        assert_eq!(p256_hex.len(), 130, "65 bytes of uncompressed SEC1");
        assert!(p256_hex.starts_with("04"));

        let ed: [u8; 32] =
            veil_guard::crypto::unhex_array(kf["ed25519_public"].as_str().unwrap()).unwrap();
        let p: [u8; 65] = veil_guard::crypto::unhex_array(p256_hex).unwrap();
        assert_eq!(
            kf["key_id"].as_str().unwrap(),
            hex::encode(veil_guard::crypto::key_id(&ed, &p))
        );
    }

    #[test]
    fn a_kms_signer_reaches_the_kms_path_without_a_command_line_flag() {
        use p256::pkcs8::EncodePublicKey as _;

        let dir = tmpdir("kmssign");
        let (_, _) = fixture(&dir);

        let secret = p256::SecretKey::random(&mut rand_core::OsRng);
        let der_path = dir.join("p256.der");
        fs::write(
            &der_path,
            secret.public_key().to_public_key_der().unwrap().as_bytes(),
        )
        .unwrap();
        ok(&[
            "keygen",
            "--out-dir",
            dir.join("keys").to_str().unwrap(),
            "--name",
            "remote",
            "--p256-public-der",
            der_path.to_str().unwrap(),
            "--kms-key-id",
            "arn:aws:kms:eu-west-1:000000000000:key/abc",
        ]);

        let root = dir.join("tr-remote.json");
        ok(&[
            "trust-root",
            "--key",
            dir.join("keys/a.pub.json").to_str().unwrap(),
            "--key",
            dir.join("keys/remote.pub.json").to_str().unwrap(),
            "--threshold",
            "2",
            "--out",
            root.to_str().unwrap(),
        ]);

        // No --kms-key-id on the command line. The signer carries its own, which is
        // what makes a threshold of remote signers possible at all.
        //
        // Bogus credentials with IMDS off: without them the SDK walks its whole
        // provider chain and waits on 169.254.169.254, which turns a fast assertion
        // into a slow one.
        let out = Command::new(BIN)
            .args([
                "sign",
                "--dist",
                dir.join("dist").to_str().unwrap(),
                "--trust-root",
                root.to_str().unwrap(),
                "--key",
                dir.join("keys/a.key.json").to_str().unwrap(),
                "--key",
                dir.join("keys/remote.key.json").to_str().unwrap(),
            ])
            .env("AWS_REGION", "eu-west-1")
            .env("AWS_ACCESS_KEY_ID", "AKIAIOSFODNN7EXAMPLE")
            .env(
                "AWS_SECRET_ACCESS_KEY",
                "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            )
            .env("AWS_EC2_METADATA_DISABLED", "true")
            .output()
            .expect("binary runs");

        let msg = String::from_utf8_lossy(&out.stderr);
        assert!(!out.status.success());

        // The claim under test: the run got past key selection and into the KMS
        // branch using only what the key file said.
        assert!(
            !msg.contains("no P-256 private key") && !msg.contains("no KMS key to sign with"),
            "it stopped before reaching the KMS branch: {msg}"
        );

        // Where it stops after that depends on how this binary was built, and both
        // outcomes prove the same thing.
        if cfg!(feature = "kms") {
            assert!(
                msg.contains("KMS request failed"),
                "expected a KMS call to have been attempted, got: {msg}"
            );
        } else {
            assert!(
                msg.contains("KMS support is disabled"),
                "expected the disabled-feature diagnostic, got: {msg}"
            );
        }
    }

    /// The injector has unit tests; this checks the artifact a browser receives.
    /// A partial `integrity` block is worse than none — the browser refuses every
    /// module the block does not cover — so the check runs over a real signed
    /// build, from the JavaScript side, the way the page will read it.
    #[test]
    fn importmap_integrity_survives_a_real_sign() {
        if Command::new("node").arg("--version").output().is_err() {
            eprintln!("skipping: node not on PATH");
            return;
        }

        let dir = tmpdir("importmap");
        let dist = dir.join("dist");
        fs::create_dir_all(dist.join("assets")).unwrap();
        for name in ["app.js", "dep.js"] {
            fs::write(dist.join("assets").join(name), b"export const x = 1;\n").unwrap();
        }
        fs::write(
            dist.join("index.html"),
            br#"<!doctype html><html><head>
<script type="importmap">
{
  "imports": { "app": "/assets/app.js", "far": "https://cdn.example/far.js" },
  "scopes": { "/assets/": { "dep": "/assets/dep.js" } }
}
</script>
</head><body></body></html>
"#,
        )
        .unwrap();

        let keys = dir.join("keys");
        ok(&["keygen", "--out-dir", keys.to_str().unwrap(), "--name", "a"]);
        let trust_root = dir.join("trust-root.json");
        ok(&[
            "trust-root",
            "--key",
            keys.join("a.pub.json").to_str().unwrap(),
            "--threshold",
            "1",
            "--out",
            trust_root.to_str().unwrap(),
        ]);
        ok(&[
            "sign",
            "--dist",
            dist.to_str().unwrap(),
            "--trust-root",
            trust_root.to_str().unwrap(),
            "--key",
            keys.join("a.key.json").to_str().unwrap(),
        ]);

        let out = Command::new("node")
            .arg(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/testdata/verify_importmap.mjs"
            ))
            .arg(&dist)
            .output()
            .expect("node runs");
        let text = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "import map check failed:\n{text}");
        assert!(text.contains("0 failed"), "{text}");
        // The fixture has an import map, so the checker must have had something
        // to look at — a silent "nothing to check" would pass vacuously.
        assert!(!text.contains("nothing to check"), "{text}");
    }
}

// ---------------------------------------------------------------- Import Maps SRI

#[test]
fn importmap_integrity_injected_for_imports() {
    let html = br#"<html><head>
<script type="importmap">
{"imports":{"app":"/assets/app.js","lib":"/assets/lib.js"}}
</script></head></html>"#;
    let digests = digests(&[("/assets/app.js", D), ("/assets/lib.js", D)]);
    let (rewritten, count) = inject_importmap_integrity(html, &digests).unwrap();
    let out = std::str::from_utf8(&rewritten).unwrap();
    assert_eq!(count, 2, "should inject 2 integrity entries");
    assert!(
        out.contains("\"integrity\""),
        "integrity key must be present"
    );
    assert!(out.contains("\"/assets/app.js\""), "app.js must be a key");
    assert!(out.contains("\"/assets/lib.js\""), "lib.js must be a key");
    assert!(out.contains("sha384-"), "must include sha384- prefix");
}

#[test]
fn importmap_integrity_injected_for_scopes() {
    let html = br#"<html><head>
<script type="importmap">
{"imports":{"app":"/assets/app.js"},"scopes":{"/legacy/":{"lib":"/assets/lib-legacy.js"}}}
</script></head></html>"#;
    let digests = digests(&[("/assets/app.js", D), ("/assets/lib-legacy.js", D)]);
    let (rewritten, count) = inject_importmap_integrity(html, &digests).unwrap();
    let out = std::str::from_utf8(&rewritten).unwrap();
    assert_eq!(count, 2, "imports + scopes = 2 entries");
    assert!(out.contains("\"/assets/app.js\""));
    assert!(out.contains("\"/assets/lib-legacy.js\""));
}

#[test]
fn importmap_integrity_is_idempotent_when_key_exists() {
    let html = br#"<html><head>
<script type="importmap">
{"imports":{"app":"/assets/app.js"},"integrity":{"/assets/app.js":"sha384-already"}}
</script></head></html>"#;
    let digests = digests(&[("/assets/app.js", D)]);
    let (rewritten, count) = inject_importmap_integrity(html, &digests).unwrap();
    assert_eq!(count, 0, "must leave existing integrity alone");
    assert_eq!(rewritten, html.to_vec(), "bytes must be unchanged");
}

#[test]
fn importmap_integrity_skips_cross_origin_and_relative() {
    let html = br#"<html><head>
<script type="importmap">
{"imports":{"cdn":"https://cdn.example/mod.js","rel":"./local.js"}}
</script></head></html>"#;
    let digests = digests(&[("/local.js", D)]);
    let (_, count) = inject_importmap_integrity(html, &digests).unwrap();
    assert_eq!(count, 0, "cross-origin and relative URLs must be skipped");
}

#[test]
fn importmap_integrity_noop_when_path_not_in_digests() {
    let html = br#"<html><head>
<script type="importmap">
{"imports":{"app":"/assets/unknown.js"}}
</script></head></html>"#;
    let (rewritten, count) = inject_importmap_integrity(html, &digests(&[])).unwrap();
    assert_eq!(count, 0);
    assert_eq!(rewritten, html.to_vec());
}
