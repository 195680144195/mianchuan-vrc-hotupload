pub fn protect_diagnostic_url(url: &str) -> String {
    let Some((base, rest)) = url.split_once('?') else {
        return strip_userinfo(url);
    };
    let (query, frag) = match rest.split_once('#') {
        Some((q, _)) => (q, "#redacted"),
        None => (rest, ""),
    };
    let mut parts = Vec::new();
    for pair in query.split('&') {
        if let Some((k, _v)) = pair.split_once('=') {
            let kl = k.to_ascii_lowercase();
            if is_sensitive_key(&kl) || kl.starts_with("x-amz-") || kl.starts_with("x-goog-") {
                parts.push(format!("{k}=redacted"));
            } else {
                parts.push(pair.to_string());
            }
        } else {
            parts.push(pair.to_string());
        }
    }
    format!("{}?{}{}", strip_userinfo(base), parts.join("&"), frag)
}

fn strip_userinfo(url: &str) -> String {
    if let Some(scheme_idx) = url.find("://") {
        let after_scheme = &url[scheme_idx + 3..];
        let host_end = after_scheme.find('/').unwrap_or(after_scheme.len());
        let authority = &after_scheme[..host_end];
        if let Some(at_pos) = authority.rfind('@') {
            return format!(
                "{}redacted@{}",
                &url[..scheme_idx + 3],
                &after_scheme[at_pos + 1..]
            );
        }
    }
    url.to_string()
}

fn is_sensitive_key(lower_key: &str) -> bool {
    matches!(
        lower_key,
        "password"
            | "passwd"
            | "auth"
            | "twofactorauth"
            | "access_token"
            | "refresh_token"
            | "accesstoken"
            | "refreshtoken"
            | "token"
            | "ticket"
            | "authorization"
            | "cookie"
            | "set-cookie"
            | "privatekey"
            | "secretkey"
            | "apikey"
            | "signature"
            | "sig"
            | "credential"
            | "awsaccesskeyid"
    )
}

pub fn protect_diagnostic_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for token in input.split_inclusive(|c: char| {
        c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',')
    }) {
        let trimmed = token.trim_end_matches(|c: char| {
            c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | '[' | ']' | '<' | '>' | ',')
        });
        let suffix = &token[trimmed.len()..];
        let trimmed_lower = trimmed.to_ascii_lowercase();
        if trimmed_lower.starts_with("http://") || trimmed_lower.starts_with("https://") {
            out.push_str(&protect_diagnostic_url(trimmed));
            out.push_str(suffix);
        } else if let Some((k, v)) = trimmed.split_once('=') {
            let kl = k
                .trim_matches(|c: char| !c.is_alphanumeric() && c != '_' && c != '-')
                .to_ascii_lowercase();
            let vl = v.to_ascii_lowercase();
            if is_sensitive_key(&kl) {
                out.push_str(k);
                out.push_str("=<redacted>");
                out.push_str(suffix);
            } else if vl.starts_with("http://") || vl.starts_with("https://") {
                out.push_str(k);
                out.push('=');
                out.push_str(&protect_diagnostic_url(v));
                out.push_str(suffix);
            } else {
                out.push_str(token);
            }
        } else {
            out.push_str(token);
        }
    }
    let out = redact_auth_prefix(&out);
    redact_json_and_header_secrets(&out)
}

fn redact_auth_prefix(text: &str) -> String {
    let mut res = text.to_string();
    for prefix in ["basic ", "bearer ", "auth=", "twofactorauth="] {
        let mut search_from = 0;
        loop {
            let lower = res.to_ascii_lowercase();
            let Some(rel) = lower[search_from..].find(prefix) else {
                break;
            };
            let start = search_from + rel + prefix.len();
            let end = res[start..]
                .find(|c: char| {
                    c.is_whitespace() || matches!(c, ';' | '"' | '\'' | ',' | ')' | ']' | '}')
                })
                .map(|i| start + i)
                .unwrap_or(res.len());
            if end > start && &res[start..end] != "<redacted>" {
                res.replace_range(start..end, "<redacted>");
                search_from = start + "<redacted>".len();
            } else {
                search_from = end.max(start);
            }
        }
    }
    res
}

fn redact_json_and_header_secrets(text: &str) -> String {
    let mut res = text.to_string();
    for key in [
        "password",
        "passwd",
        "auth",
        "twofactorauth",
        "access_token",
        "refresh_token",
        "accesstoken",
        "refreshtoken",
        "token",
        "ticket",
        "authorization",
        "cookie",
        "set-cookie",
        "privatekey",
        "secretkey",
        "apikey",
        "signature",
        "credential",
    ] {
        // Match JSON `"key":"value"` or `"key": "value"` (case-insensitive on key)
        let needle = format!("\"{key}\"");
        let mut search_from = 0;
        loop {
            let lower = res.to_ascii_lowercase();
            let Some(rel) = lower[search_from..].find(&needle) else {
                break;
            };
            let after_key = search_from + rel + needle.len();
            let rest = &res[after_key..];
            let ws1 = rest.len() - rest.trim_start().len();
            let after_ws1 = after_key + ws1;
            if res.as_bytes().get(after_ws1) == Some(&b':') {
                let after_colon = after_ws1 + 1;
                let rest2 = &res[after_colon..];
                let ws2 = rest2.len() - rest2.trim_start().len();
                let val_start = after_colon + ws2;
                if res.as_bytes().get(val_start) == Some(&b'"') {
                    let inner_start = val_start + 1;
                    if let Some(rel_end) = res[inner_start..].find('"') {
                        let inner_end = inner_start + rel_end;
                        if inner_end > inner_start && &res[inner_start..inner_end] != "<redacted>" {
                            res.replace_range(inner_start..inner_end, "<redacted>");
                            search_from = inner_start + "<redacted>".len() + 1;
                            continue;
                        }
                    }
                }
            }
            search_from = after_key;
        }
    }
    res
}

pub fn format_log_entry(message: &str) -> String {
    let ts = chrono::Local::now().format("%Y-%m-%d %H:%M:%S%.3f %:z");
    let safe = protect_diagnostic_text(message);
    let prefix = format!("[{ts}] ");
    let normalized = safe.replace("\r\n", "\n").replace('\r', "\n");
    let mut out = String::new();
    for line in normalized.split('\n') {
        out.push_str(&prefix);
        out.push_str(line);
        out.push_str("\r\n");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn redacts_json_case_insensitive_and_wrapped_urls() {
        let s = r#"err (https://files.vrchat.cloud/x?X-Amz-Signature=topsecret&auth=abc) {"auth": "tok123", "password": "pw!"} basic dXNlcjpwYXNz"#;
        let safe = protect_diagnostic_text(s);
        assert!(!safe.contains("topsecret"), "{safe}");
        assert!(!safe.contains("abc"), "{safe}");
        assert!(!safe.contains("tok123"), "{safe}");
        assert!(!safe.contains("pw!"), "{safe}");
        assert!(!safe.contains("dXNlcjpwYXNz"), "{safe}");
    }
}
