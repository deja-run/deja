//! Tests for `secret_scan` and `redaction` (`create_redactor`, `redact_json`, `secret_floor`,
//! `is_key_like_name`, `provider_key_redactor`, and 1 MB hostile string latency guarantees).

use std::time::Instant;

use deja_core::{
    CoreError, KEY_FLOOR, MIN_FORBIDDEN_VALUE_LENGTH, PASSWORD_FLOOR, bytes_hold_forbidden_value,
    create_redactor, holds_forbidden_value, is_key_like_name, json_holds_forbidden_value,
    provider_key_redactor, redact_combined, redact_json, redact_json_combined, secret_floor,
    spellings, validate_forbidden_values,
};
use serde_json::json;

// =============================================================================================
// secret_scan

#[test]
fn secret_scan_enforces_min_length_and_detects_all_encoded_spellings() {
    assert_eq!(MIN_FORBIDDEN_VALUE_LENGTH, 3);
    assert!(matches!(
        validate_forbidden_values(&["ab".into()]),
        Err(CoreError::ForbiddenValueTooShort { min_length: 3 })
    ));
    assert!(validate_forbidden_values(&["abc".into()]).is_ok());

    let secret = "p'ss/w\"rd@1";
    let forms = spellings(secret);
    assert!(forms.contains(&secret.to_string()));
    assert!(forms.contains(&"p''ss/w\"rd@1".to_string()));
    assert!(forms.iter().any(|f| f.contains("\\/")));
    assert!(forms.iter().any(|f| f.contains("%40")));

    let vals = vec![secret.to_string()];
    // Raw plain form, URL-encoded form, base64 form, and YAML decoded block/escaped scalar forms.
    assert!(holds_forbidden_value(
        &format!("- inputText: \"{secret}\""),
        &vals
    ));
    assert!(holds_forbidden_value(
        "url: https://x/?p=p'ss%2Fw%22rd%401",
        &vals
    ));
    assert!(holds_forbidden_value(
        "- inputText: |\n    p'ss/w\"rd@1\n",
        &vals
    ));
    assert!(holds_forbidden_value(
        "- inputText: 'p''ss/w\"rd@1'\n",
        &vals
    ));
    assert!(!holds_forbidden_value("- tapOn: safe\n", &vals));

    // Binary media scan catches raw and base64 spellings without YAML parsing.
    let mut blob = vec![0x89, 0x50, 0x4e, 0x47, 0x00, 0xff];
    blob.extend_from_slice(forms.last().unwrap().as_bytes());
    assert!(bytes_hold_forbidden_value(&blob, &vals));
    assert!(!bytes_hold_forbidden_value(
        &[0x89, 0x50, 0x4e, 0x47],
        &vals
    ));

    // JSON scan catches escaped and decoded strings (including keys).
    assert!(json_holds_forbidden_value(
        &json!({ "note": secret }).to_string(),
        &vals
    ));
    assert!(json_holds_forbidden_value(
        &format!(r#"{{"escaped":"{}"}}"#, "p'ss\\/w\\\"rd@1"),
        &vals
    ));
    assert!(!json_holds_forbidden_value(r#"{"safe":"value"}"#, &vals));

    // Deeply-nested (>200 levels) JSON with escaped credential still caught (no serde recursion limit bypass).
    let deep_secret = format!(
        "{}\"{}\"{}",
        "[".repeat(250),
        r"\u0073ecret-fixture",
        "]".repeat(250)
    );
    assert!(json_holds_forbidden_value(
        &deep_secret,
        &["secret-fixture".into()]
    ));
    let deep_safe = format!("{}\"innocent\"{}", "[".repeat(250), "]".repeat(250));
    assert!(!json_holds_forbidden_value(
        &deep_safe,
        &["secret-fixture".into()]
    ));
}

// =============================================================================================
// create_redactor & redact_json

#[test]
fn redactor_ignores_relative_and_bare_root_paths() {
    let text = r"configuration file not found: ./deja.config.json (see ../docs, /etc/hosts, C:\x)";
    for root in [
        "", ".", "..", "./", "../app", "app", "/", "//", "/.", "/..", r"C:\", "C:/", "C:",
    ] {
        assert_eq!(
            create_redactor(root, None, &[]).redact(text),
            text,
            "{root:?}"
        );
        assert_eq!(
            create_redactor("", Some(root), &[]).redact(text),
            text,
            "home {root:?}"
        );
    }

    for root in [
        "/Users/example/app",
        "/app",
        r"C:\work\app",
        r"\\server\share",
    ] {
        assert_eq!(
            create_redactor(root, None, &[]).redact(&format!("open {root}/deja.config.json")),
            "open <workspace>/deja.config.json"
        );
        assert_eq!(
            create_redactor(".", Some(root), &[]).redact(&format!("in {root}.")),
            "in <home>."
        );
    }
}

#[test]
fn redactor_and_redact_json_hide_paths_fixtures_and_secret_keys() {
    let redactor = create_redactor(
        "/work/repo",
        Some("/home/example"),
        &["hunter2-fixture".into()],
    );
    assert_eq!(
        redactor.redact("file /work/repo/a.yaml home /home/example val hunter2-fixture"),
        "file <workspace>/a.yaml home <home> val <redacted-fixture-value>"
    );

    let input = json!({
        "goal": "login with hunter2-fixture",
        "path": "/work/repo/flow.yaml",
        "password": "plain-password",
        "nested": {
            "apiSecret": "top-secret",
            "authToken": "tok-value",
            "credential": "cred-value",
            "safe": "/home/example/file",
            "count": 42,
        },
        "items": ["/work/repo/x"]
    });
    let redacted = redact_json(&input, &redactor);
    assert_eq!(redacted["goal"], "login with <redacted-fixture-value>");
    assert_eq!(redacted["path"], "<workspace>/flow.yaml");
    assert_eq!(redacted["password"], "<redacted>");
    assert_eq!(redacted["nested"]["apiSecret"], "<redacted>");
    assert_eq!(redacted["nested"]["authToken"], "<redacted>");
    assert_eq!(redacted["nested"]["credential"], "<redacted>");
    assert_eq!(redacted["nested"]["safe"], "<home>/file");
    assert_eq!(redacted["nested"]["count"], 42);
    assert_eq!(redacted["items"][0], "<workspace>/x");
}

#[test]
fn redactor_hides_overlapping_values_completely() {
    const HIDDEN: &str = "<redacted-fixture-value>";
    let cases: &[(&[&str], &str, &str)] = &[
        // Overlapping values: the longest one covers only a part of the first one.
        (
            &["blue-sample", "green-sample", "sample green-sample"],
            "blue-sample green-sample",
            "#",
        ),
        (
            &["blue-sample", "green-sample", "sample green-sample"],
            "a blue-sample b green-sample c",
            "a # b # c",
        ),
        // A value that starts with, or contains, another one.
        (
            &["tok_abc", "suffix", "tok_abc_longer_suffix", "", "tok_abc"],
            "a tok_abc_longer_suffix b tok_abc c suffix",
            "a # b # c #",
        ),
        // Adjacent values do not overlap, so each one gets its own placeholder.
        (&["left-one", "right-two"], "left-oneright-two.", "##."),
        (&["left-one"], "left-oneleft-one", "##"),
        // Matches of one value that overlap each other, also with multi-byte characters.
        (&["abcab"], "x abcabcab y", "x # y"),
        (&["éaé"], "ü éaéaé ü", "ü # ü"),
        // Paths are replaced first.
        (&["blue-sample"], "/work/repo/blue-sample", "<workspace>/#"),
        (&["blue-sample"], "nothing to hide", "nothing to hide"),
    ];
    for (values, text, expected) in cases {
        let mut values: Vec<String> = values.iter().map(ToString::to_string).collect();
        for _ in 0..2 {
            let redacted = create_redactor("/work/repo", None, &values).redact(text);
            assert_eq!(redacted, expected.replace('#', HIDDEN), "{values:?}");
            assert!(!redacted.contains("blue-"), "{redacted}");
            values.reverse();
        }
    }
}

/// Compares with a plain search that marks every byte of every occurrence.
#[test]
fn redactor_hides_exactly_the_bytes_of_all_occurrences() {
    let mut state = 7_u32;
    let mut random = |below: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as usize % below
    };
    for _ in 0..4_000 {
        let mut word = |max_len: usize| -> String {
            (0..=random(max_len))
                .map(|_| ['a', 'b', 'é', '😀'][random(4)])
                .collect()
        };
        let text = word(40);
        let values = [word(2), word(4), word(6)];

        let mut hidden = vec![false; text.len()];
        // Whether a span goes on from the byte before, so that spans that only touch stay separate.
        let mut joined = vec![false; text.len()];
        for value in &values {
            for (start, _) in text.char_indices() {
                if text[start..].starts_with(value.as_str()) {
                    hidden[start..start + value.len()].fill(true);
                    joined[start + 1..start + value.len()].fill(true);
                }
            }
        }
        let mut expected = String::new();
        for (index, ch) in text.char_indices() {
            if !hidden[index] {
                expected.push(ch);
            } else if !joined[index] {
                expected.push_str("<redacted-fixture-value>");
            }
        }
        let redacted = create_redactor("", None, &values).redact(&text);
        assert_eq!(redacted, expected, "{text:?} {values:?}");
    }
}

/// Compares with a plain search for fixture values and secrets that contain and overlap each other.
#[test]
fn combined_redaction_hides_exactly_the_bytes_of_all_occurrences() {
    let mut state = 11_u32;
    let mut random = |below: usize| {
        state = state.wrapping_mul(1_103_515_245).wrapping_add(12_345);
        (state >> 16) as usize % below
    };
    for _ in 0..4_000 {
        let mut word = |min: usize, max: usize| -> String {
            (0..min + random(max - min + 1))
                .map(|_| ['a', 'b', 'é'][random(3)])
                .collect()
        };
        let secrets = [word(4, 5), word(4, 12)];
        let mut fixtures = vec![word(1, 2), word(2, 5), word(6, 20)];
        // A long value with others in it.
        fixtures.push(format!("{}{}{}", fixtures[2], secrets[0], fixtures[2]));
        let text = [word(0, 20), fixtures[3].clone(), word(0, 20)].concat();

        // The start, the end, and whether it has a secret, of every occurrence, by start.
        let mut spans: Vec<(usize, usize, bool)> = Vec::new();
        for (start, _) in text.char_indices() {
            for (values, secret) in [(&fixtures[..], false), (&secrets[..], true)] {
                for value in values {
                    if text[start..].starts_with(value.as_str()) {
                        spans.push((start, start + value.len(), secret));
                    }
                }
            }
        }
        let mut merged: Vec<(usize, usize, bool)> = Vec::new();
        for (start, end, secret) in spans {
            match merged.last_mut() {
                Some(last) if start < last.1 => {
                    last.1 = last.1.max(end);
                    last.2 |= secret;
                }
                _ => merged.push((start, end, secret)),
            }
        }
        let mut expected = String::new();
        let mut from = 0;
        for (start, end, secret) in merged {
            expected.push_str(&text[from..start]);
            expected.push_str(if secret {
                "<redacted-secret>"
            } else {
                "<redacted-fixture-value>"
            });
            from = end;
        }
        expected.push_str(&text[from..]);

        let redactor = create_redactor("", None, &fixtures);
        let provider = provider_key_redactor(secrets.iter().map(|value| ("DB_PASSWORD", value)));
        let redacted = redact_combined(&redactor, &provider, &text);
        assert_eq!(redacted, expected, "{text:?} {fixtures:?} {secrets:?}");
    }
}

/// Thousands of short values that all occur many times inside of one large value.
#[test]
fn values_inside_a_large_value_are_skipped_quickly() {
    let words: Vec<String> = (0..2_000).map(|index| format!("w{index:04}")).collect();
    let large = words.concat().repeat(50);
    let mut values = words.clone();
    values.push(large.clone());
    let redactor = create_redactor("", None, &values);
    let provider = provider_key_redactor([("API_TOKEN", "w0001w0002")]);
    let text = format!("a {large} b {} c", words[7]);

    let started = Instant::now();
    assert_eq!(
        redactor.redact(&text),
        "a <redacted-fixture-value> b <redacted-fixture-value> c"
    );
    assert_eq!(
        redact_combined(&redactor, &provider, &text),
        "a <redacted-secret> b <redacted-fixture-value> c"
    );
    let elapsed = started.elapsed();
    println!("nested redaction took {elapsed:?}");
    assert!(elapsed.as_secs() < 10, "took {elapsed:?}");
}

#[test]
fn dense_overlapping_values_collapse_quickly() {
    let text = "a".repeat(1024 * 1024);
    let values = ["aaaa", "aaaaa", "aaaaaa"].map(String::from);
    let redactor = create_redactor("", None, &values);
    let provider = provider_key_redactor([("API_TOKEN", "aaaaaaaa"), ("DB_PASSWORD", "aaaa")]);

    let started = Instant::now();
    assert_eq!(redactor.redact(&text), "<redacted-fixture-value>");
    assert_eq!(provider.redact(&text), "<redacted-secret>");
    assert_eq!(
        redact_combined(&redactor, &provider, &text),
        "<redacted-secret>"
    );
    let elapsed = started.elapsed();
    println!("dense redaction took {elapsed:?}");
    assert!(elapsed.as_secs() < 20, "took {elapsed:?}");
}

/// The secret matches at almost every byte, so a search that starts again after each match would compare
/// 250 million bytes.
#[test]
fn long_repeated_values_collapse_quickly() {
    for unit in ["a", "ab", "é"] {
        let repeat = |len: usize| unit.repeat(len / unit.len());
        let text = repeat(64 * 1024);
        let redactor = create_redactor("", None, &[repeat(4 * 1024)]);
        let provider = provider_key_redactor([("API_TOKEN", repeat(4 * 1024 - 2))]);
        // The fastest of a few runs, so that a busy machine does not matter.
        let fastest = |redact: &dyn Fn() -> String, expected: &str| {
            (0..5)
                .map(|_| {
                    let started = Instant::now();
                    assert_eq!(redact(), expected);
                    started.elapsed().as_millis()
                })
                .min()
                .unwrap()
        };
        let took = [
            fastest(&|| redactor.redact(&text), "<redacted-fixture-value>"),
            fastest(&|| provider.redact(&text), "<redacted-secret>"),
        ];
        println!("{unit}: {took:?} ms");
        assert!(took.iter().all(|&ms| ms < 200), "{unit}: {took:?} ms");
    }
}

#[test]
fn combined_redaction_finds_everything_before_it_hides_anything() {
    const FIXTURE: &str = "<redacted-fixture-value>";
    const SECRET: &str = "<redacted-secret>";
    let key = format!("sk-{}", "a1b2c3d4".repeat(4));
    let token = "A".repeat(24);
    let long = "0123456789".repeat(150);
    // (fixture values, environment secret, text, expected); `#` is a fixture value, `$` is a secret.
    let cases: &[(&[&str], &str, &str, &str)] = &[
        // Fixture values that reach into the scheme of a URL.
        (
            &["blue-sample", "sample postgres"],
            "",
            "blue-sample postgres://user:supersecretpw@db.example.com",
            "#://user:$@db.example.com",
        ),
        (
            &["postgres://user:super"],
            "",
            "x postgres://user:supersecretpw@db.example.com",
            "x $@db.example.com",
        ),
        // One value is glued to the scheme of a URL, which is then too long to be one or starts with a
        // digit, and another value covers the `://`.
        (
            &["sample-0123456789-0123456789-0123456789-"],
            "postgres://us",
            "sample-0123456789-0123456789-0123456789-postgres://user:supersecretpw@db.example.com",
            "#$er:$@db.example.com",
        ),
        (
            &["1-blue-"],
            "res://us",
            "1-blue-postgres://user:supersecretpw@db",
            "#postg$er:$@db",
        ),
        (
            &["res://us"],
            "1-blue-x",
            "1-blue-xpostgres://user:supersecretpw@db",
            "$postg#er:$@db",
        ),
        (
            &["1-blue-", "res://us"],
            "",
            "1-blue-postgres://user:supersecretpw@db",
            "#postg#er:$@db",
        ),
        // A value inside of something that is no scheme does not make it one.
        (
            &["test"],
            "",
            "1-test-42://user:not-a-password@db",
            "1-#-42://user:not-a-password@db",
        ),
        (
            &[],
            "test-secret",
            "1-test-secret-42://user:not-a-password@db",
            "1-$-42://user:not-a-password@db",
        ),
        (
            &["test-"],
            "",
            "1-test-42://user:example_only@db",
            "1-#42://user:example_only@db",
        ),
        // Two values that touch: the second one covers the start of the scheme after the first one.
        (
            &["test-", "postgres"],
            "",
            "1-test-postgres+ssh://user:example_only@db",
            "1-##+ssh://user:$@db",
        ),
        (
            &["postgres"],
            "test-only-",
            "1-test-only-postgres+ssh://user:example_only@db",
            "1-$#+ssh://user:$@db",
        ),
        // But one that hides where a scheme starts or ends can be glued to a valid one.
        (
            &["test-"],
            "",
            "1-test-postgres://user:supersecretpw@db",
            "1-#postgres://user:$@db",
        ),
        (
            &["1-h"],
            "",
            "1-h2://user:supersecretpw@db",
            "#2://user:$@db",
        ),
        (
            &["gres"],
            "",
            "1-postgres://user:supersecretpw@db",
            "1-post#://user:$@db",
        ),
        // One value covers the `://`, and another one a `/` in the password.
        (
            &["b/c"],
            "res://us",
            "postgres://user:ab/cd@db.example.com",
            "postg$er:$@db.example.com",
        ),
        // A fixture value and an environment secret that overlap, in both orders.
        (
            &["left-shared"],
            "shared-right",
            "a left-shared-right b",
            "a $ b",
        ),
        (
            &["shared-right"],
            "left-shared",
            "a left-shared-right b",
            "a $ b",
        ),
        (
            &["inner"],
            "outer-inner-outer",
            "a outer-inner-outer b",
            "a $ b",
        ),
        // A fixture value inside a bearer token.
        (&["AAAA"], "", &format!("bearer {token}."), "bearer $"),
        // These match only after the value before or in them is hidden.
        (&["fixture-1"], "", &format!("fixture-1{key}"), "#$"),
        (&[], "env-secret-1", &format!("env-secret-1{key}"), "$$"),
        (
            &["b/c"],
            "",
            "postgres://user:ab/cd@db.example.com",
            "postgres://user:$@db.example.com",
        ),
        // A hidden value does not use up the length limit of a URL password.
        (
            &[],
            &long,
            &format!("postgres://user:ab{long}cd@db.example.com"),
            "postgres://user:$@db.example.com",
        ),
        // A key shape that takes in an environment secret and a scheme.
        (
            &[],
            "env-secret-1",
            &format!("{key}env-secret-1postgres://user:pw@db.example.com"),
            "$://user:$@db.example.com",
        ),
        // Without an overlap each one keeps its own placeholder.
        (
            &["fixture-1"],
            "env-secret-1",
            "/work/repo/fixture-1 env-secret-1 fixture-1env-secret-1",
            "<workspace>/# $ #$",
        ),
        (
            &["fixture-1"],
            "env-secret-1",
            "nothing here",
            "nothing here",
        ),
    ];
    for (values, env_secret, text, expected) in cases {
        let values: Vec<String> = values.iter().map(ToString::to_string).collect();
        let redactor = create_redactor("/work/repo", None, &values);
        let provider = provider_key_redactor([("API_TOKEN", env_secret)]);
        let expected = expected.replace('#', FIXTURE).replace('$', SECRET);
        assert_eq!(redact_combined(&redactor, &provider, text), expected);

        let json = redact_json_combined(
            &json!({"list": [text], "password": "plain", "count": 1}),
            &redactor,
            &provider,
        );
        assert_eq!(
            json,
            json!({"list": [expected], "password": "<redacted>", "count": 1})
        );
    }
}

// =============================================================================================
// secret_floor, is_key_like_name, provider_key_redactor (100% of apps/cli/test/mcp.test.ts)

#[test]
fn key_like_names_and_floors_match_typescript() {
    assert_eq!(PASSWORD_FLOOR, 4);
    assert_eq!(KEY_FLOOR, 8);

    let key_like = [
        "API_KEY",
        "SSH_KEY",
        "MY_TOKEN",
        "APIKEY",
        "apiKey",
        "githubToken",
        "DB_PASS",
        "DB_PWD",
        "AUTH",
        "SSH_AUTH_SOCK",
        "SESSION",
        "COOKIE",
        "PASSWD",
        "AWS_CREDENTIALS",
        "GPG_PRIVATE",
        "client.secret",
        "x-api-key",
        "XDG_SESSION_TYPE",
        "PGPASSWORD",
        "APITOKEN",
        "ACCESSTOKEN",
        "OPENAIAPIKEY",
        "ANTHROPICAPIKEY",
        "SECRETKEY",
        "AWSSECRETKEY",
        "DBPASS",
        "SSHKEY",
        "TOKEN2",
        "NPM_TOKEN2",
        "KEY2",
        "GITHUB_PAT",
        "JWT",
        "PGPASS",
        "SK",
        "STRIPE_SK",
        "stripeSk",
        "AWS_ACCESSKEY",
        "MYPRIVATEKEY",
    ];
    for name in key_like {
        assert!(is_key_like_name(name), "expected {name} to be key-like");
    }

    let ordinary = [
        "KEYBOARD",
        "MONKEY",
        "KEYS_DIR",
        "SESSIONNAME",
        "PATH",
        "HOME",
        "PWD",
        "OLDPWD",
        "PASSTHROUGH",
        "AUTHOR",
        "PASSAGE",
        "COMPASS",
        "PATCH",
        "PATTERN",
        "SSH_AGENT_PID",
        "USER",
        "SHELL",
    ];
    for name in ordinary {
        assert!(
            !is_key_like_name(name),
            "expected {name} NOT to be key-like"
        );
    }

    assert_eq!(secret_floor("DB_PASSWORD"), Some(4));
    assert_eq!(secret_floor("PGPASSWORD"), Some(4));
    assert_eq!(secret_floor("DB_PASS"), Some(4));
    assert_eq!(secret_floor("MY_PWD"), Some(4));
    assert_eq!(secret_floor("API_TOKEN"), Some(8));
    assert_eq!(secret_floor("API_KEY"), Some(8));
    assert_eq!(secret_floor("PWD"), None);

    let redact = provider_key_redactor([
        ("DB_PASSWORD", "hunter2"),
        ("PGPASSWORD", "qwer"),
        ("DB_PASS", "xyz"),
        ("MY_PWD", "pw12"),
        ("API_TOKEN", "abcdefg"),
        ("API_KEY", "abcdefgh"),
    ]);
    assert_eq!(
        redact.redact("hunter2 qwer xyz pw12 abcdefg abcdefgh"),
        "<redacted-secret> <redacted-secret> xyz <redacted-secret> abcdefg <redacted-secret>"
    );
}

#[test]
fn provider_shapes_and_url_passwords_redacted_while_ordinary_words_preserved() {
    let redact = provider_key_redactor([
        ("KEYBOARD", "dvorak-layout"),
        ("API_TOKEN", "tok3n-Zq81xv07"),
        ("SESSION_SECRET", &"x".repeat(30)),
        ("SHORT_KEY", "abc"),
    ]);

    // Build all token shapes dynamically at runtime so no literal keys sit in source.
    let sk_key = format!("sk-{}", "a1b2c3d4".repeat(4));
    let bearer = format!("Bearer {}", "Ab1.".repeat(8));

    let ordinary_line = format!(
        "Bearer authentication scheme with dvorak-layout and flow-{sk_key} and disk-{} task_{} risk_{}",
        "x".repeat(20),
        "x".repeat(20),
        "y".repeat(20)
    );
    assert_eq!(redact.redact(&ordinary_line), ordinary_line);

    assert_eq!(
        redact.redact(&format!(
            "key {sk_key}, header {bearer}, env tok3n-Zq81xv07 and {}",
            "x".repeat(30)
        )),
        "key <redacted-secret>, header Bearer <redacted-secret>, env <redacted-secret> and <redacted-secret>"
    );

    let empty_redact = provider_key_redactor(std::iter::empty::<(&str, &str)>());
    let samples = [
        format!("{}_{}", "ghp", "a1B2c3D4e5".repeat(4)),
        format!("{}_{}", "gho", "a1B2c3D4e5".repeat(4)),
        format!("{}_{}", "ghs", "a1B2c3D4e5".repeat(4)),
        format!("{}_{}", "ghu", "a1B2c3D4e5".repeat(4)),
        format!("{}_{}", "ghr", "a1B2c3D4e5".repeat(4)),
        format!(
            "{}_{}_{}",
            "github_pat",
            "A1b2C3d4E5".repeat(6),
            "z9".repeat(10)
        ),
        format!("{}{}", "AKIA", "Q7W8E9R2T3Y4U5I6"),
        format!("{}{}", "ASIA", "Q7W8E9R2T3Y4U5I6"),
        format!("{}-{}-{}", "xoxb", "1234567890", "abcdefghij"),
        format!("{}-{}-{}", "xoxp", "1234567890", "abcdefghij"),
        format!("{}-{}-x", "xoxa", "1234567890"),
        format!("{}-{}-x", "xoxr", "1234567890"),
        format!("{}-{}-x", "xoxe", "1234567890"),
        format!("{}-{}-x", "xoxs", "1234567890"),
    ];
    for sample in samples {
        assert_eq!(
            empty_redact.redact(&format!("before {sample} after")),
            "before <redacted-secret> after",
            "expected sample shape to redact"
        );
    }

    let safe_samples = [
        "ghost_story_title_of_the_week".to_string(),
        format!("{}_short", "ghp"),
        "AKIAshort".to_string(),
        format!("M{}{}", "AKIA", "Q7W8E9R2T3Y4U5I6"),
        format!("{}{}X", "AKIA", "Q7W8E9R2T3Y4U5I6"),
        "xoxz-1234567890-abcdefghij".to_string(),
        "xoxe-123".to_string(),
        format!("task_{} ask_{}", "x".repeat(20), "x".repeat(20)),
    ];
    for text in safe_samples {
        assert_eq!(empty_redact.redact(&text), text);
    }

    // Underscore provider keys.
    let live = format!("sk_live_{}", "a1b2c3d4".repeat(3));
    let lower = format!("sk_test_{}", "abcdefgh".repeat(3));
    let pk = format!("pk_live_{}", "q".repeat(20));
    assert_eq!(
        empty_redact.redact(&format!("{live} {lower} ({pk})")),
        "<redacted-secret> <redacted-secret> (<redacted-secret>)"
    );

    // Bearer ASCII word boundary and ECMAScript whitespace: non-ASCII letter preceding `Bearer`
    // and U+FEFF/U+00A0/U+2028 between `Bearer` and the token still redact, while ASCII word chars
    // before `Bearer` or U+0085 (not ES whitespace) do not.
    let bearer_tok = "A".repeat(24);
    assert_eq!(
        empty_redact.redact(&format!("éBearer {bearer_tok}")),
        "éBearer <redacted-secret>"
    );
    assert_eq!(
        empty_redact.redact(&format!("xBearer {bearer_tok}")),
        format!("xBearer {bearer_tok}")
    );
    assert_eq!(
        empty_redact.redact(&format!("Bearer\u{FEFF}{bearer_tok}")),
        "Bearer <redacted-secret>"
    );
    let bearer_sk = format!("Bearer\u{FEFF}{}_{}", "sk_test", "1234567890abcdef");
    assert_eq!(
        empty_redact.redact(&bearer_sk),
        "Bearer\u{FEFF}<redacted-secret>"
    );
    assert_eq!(
        empty_redact.redact(&format!("Bearer\u{0085}{bearer_tok}")),
        format!("Bearer\u{0085}{bearer_tok}")
    );

    // URL passwords.
    assert_eq!(
        empty_redact.redact("postgres://app:s3cr3t-pass@db.internal:5432/app"),
        "postgres://app:<redacted-secret>@db.internal:5432/app"
    );
    assert_eq!(
        empty_redact
            .redact("REDIS_URL=redis://:x@cache:6379 and rediss://default:abc123@cache:6380/0"),
        "REDIS_URL=redis://:<redacted-secret>@cache:6379 and rediss://default:<redacted-secret>@cache:6380/0"
    );
    assert_eq!(
        empty_redact.redact("redis://:secretpw@host:6379"),
        "redis://:<redacted-secret>@host:6379"
    );
    assert_eq!(
        empty_redact.redact("postgres://user:p@ss@host/db"),
        "postgres://user:<redacted-secret>@host/db"
    );
    assert_eq!(
        empty_redact.redact("postgres://user:p%40ss@host:5432/db?x=a@b"),
        "postgres://user:<redacted-secret>@host:5432/db?x=a@b"
    );
    let safe_urls = "https://example.com/path?x=a:b@c and http://user@host/ and https://host:8080/";
    assert_eq!(empty_redact.redact(safe_urls), safe_urls);
}

#[test]
fn redactor_stays_linear_on_1mb_hostile_strings() {
    let redact = provider_key_redactor([
        ("API_TOKEN", "abcdefghijklmnopqrstuv"),
        ("PGPASSWORD", "qwer"),
    ]);
    let megabyte = 1_000_000_usize;
    let repeat = |unit: &str| unit.repeat(megabyte.div_ceil(unit.len()));

    let inputs: Vec<(&str, String)> = vec![
        ("a", repeat("a")),
        ("a.", repeat("a.")),
        ("a-", repeat("a-")),
        ("a+", repeat("a+")),
        ("digits", repeat("1")),
        ("a:", repeat("a:")),
        ("a://", repeat("a://")),
        ("a://:", repeat("a://:")),
        ("a://: x1000", repeat(&format!("a://:{}", "x".repeat(1000)))),
        ("a://u:", repeat("a://u:")),
        ("a@", repeat("a@")),
        ("a:b@", repeat("a:b@")),
        ("scheme user run", format!("a://{}", "u".repeat(megabyte))),
        ("password run", format!("a://u:{}", "p".repeat(megabyte))),
        ("sk", format!("{}-{}", "sk", "a".repeat(megabyte))),
        ("sk_", repeat("sk_")),
        ("sk-", repeat("sk-")),
        ("pk", repeat("pk_a")),
        ("ghp", format!("{}_{}", "ghp", "a".repeat(megabyte))),
        ("ghp_ repeated", repeat("ghp_")),
        (
            "github_pat",
            format!("{}_{}", "github_pat", "a".repeat(megabyte)),
        ),
        ("github_pat_ repeated", repeat("github_pat_")),
        ("AKIA", format!("{}{}", "AKIA", "A".repeat(megabyte))),
        ("AKIA repeated", repeat("AKIA")),
        ("xox", format!("{}-{}", "xoxb", "a".repeat(megabyte))),
        ("xoxb- repeated", repeat("xoxb-")),
        ("Bearer", format!("Bearer {}", "a".repeat(megabyte))),
        ("Bearer repeated", repeat("Bearer ")),
        ("Bearer spaces", format!("Bearer{}", " ".repeat(megabyte))),
        ("secret value", repeat("abcdefghijklmnopqrstu")),
    ];

    let max_ms: u128 = if cfg!(debug_assertions) { 2_000 } else { 200 };
    let mut slow = Vec::new();
    for (name, input) in inputs {
        let started = Instant::now();
        let _ = redact.redact(&input);
        let elapsed_ms = started.elapsed().as_millis();
        // Unoptimized debug builds run `regex-automata` with debug assertions on every byte;
        // quadratic regexes take tens of seconds even in release builds.
        if elapsed_ms >= max_ms {
            slow.push((name, elapsed_ms));
        }
    }
    assert!(slow.is_empty(), "slow hostile redaction cases: {slow:?}");
}

#[test]
fn secrets_found_later_join_those_of_the_environment() {
    let provider = provider_key_redactor([("API_TOKEN", "from-the-environment")]);
    let extended = provider.with_secrets(["fetched-token"]);
    let text = "from-the-environment fetched-token shown";
    let hidden = extended.redact(text);
    assert!(!hidden.contains("from-the-environment"), "{hidden}");
    assert!(!hidden.contains("fetched-token"), "{hidden}");
    assert!(hidden.ends_with(" shown"), "{hidden}");
    assert!(provider.redact(text).contains("fetched-token"));
}
