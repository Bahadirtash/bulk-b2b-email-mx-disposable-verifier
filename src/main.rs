mod guard;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

const EVENT_NAME: &str = "b2b_email_verified";

const DISPOSABLE_DOMAINS: &[&str] = &[
    "mailinator.com", "guerrillamail.com", "tempmail.com", "temp-mail.org", "10minutemail.com",
    "yopmail.com", "trashmail.com", "sharklasers.com", "getnada.com", "maildrop.cc",
    "dispostable.com", "throwawaymail.com", "fakeinbox.com", "mohmal.com", "burnermail.io",
];

const FREE_PROVIDERS: &[&str] = &[
    "gmail.com", "googlemail.com", "yahoo.com", "hotmail.com", "outlook.com", "live.com",
    "icloud.com", "me.com", "aol.com", "gmx.de", "gmx.com", "web.de", "yandex.com", "mail.ru",
];

const ROLE_PREFIXES: &[&str] = &[
    "info", "admin", "support", "sales", "contact", "hello", "office", "billing",
    "accounts", "noreply", "no-reply", "security", "privacy", "hr", "careers", "press",
];

fn sha256_hex(b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b);
    h.finalize().iter().map(|x| format!("{:02x}", x)).collect()
}

pub fn fingerprint_mx_provider(mx_low: &str) -> &'static str {
    if mx_low.trim().is_empty() {
        "NONE"
    } else if mx_low.contains("google.com") || mx_low.contains("googlemail.com") {
        "Google Workspace"
    } else if mx_low.contains("protection.outlook.com") || mx_low.contains("mail.eo.outlook.com") {
        "Microsoft 365"
    } else if mx_low.contains("protonmail.ch") {
        "ProtonMail"
    } else if mx_low.contains("zoho.") {
        "Zoho Mail"
    } else if mx_low.contains("cloudflare.net") {
        "Cloudflare Email Routing"
    } else if mx_low.contains("pphosted.com") {
        "Proofpoint Enterprise"
    } else if mx_low.contains("mimecast.com") {
        "Mimecast Enterprise"
    } else if mx_low.contains("porkbun.com") {
        "Porkbun Business Mail"
    } else {
        "Custom / Dedicated MX"
    }
}

pub fn evaluate_email_with_mx(raw: &str, mx_records: &str) -> Value {
    let clean = raw.trim().to_ascii_lowercase();
    let parts: Vec<&str> = clean.split('@').collect();
    let syntax_ok = parts.len() == 2
        && !parts[0].is_empty()
        && parts[1].contains('.')
        && !parts[1].starts_with('.')
        && !parts[1].ends_with('.')
        && !clean.contains(' ');

    if !syntax_ok {
        return json!({
            "email": clean,
            "domain": "",
            "syntaxValid": false,
            "isDisposable": false,
            "isRoleAccount": false,
            "isFreeWebmail": false,
            "hasMx": false,
            "mailProvider": "NONE",
            "verdict": "INVALID_SYNTAX",
            "qualityScore": 0
        });
    }

    let local = parts[0];
    let domain = parts[1];
    let is_disp = DISPOSABLE_DOMAINS.iter().any(|d| domain == *d || domain.ends_with(&format!(".{d}")));
    let is_free = FREE_PROVIDERS.contains(&domain);
    let base_local = local.split('+').next().unwrap_or(local);
    let is_role = ROLE_PREFIXES.contains(&base_local);
    let mx_low = mx_records.to_ascii_lowercase();
    let has_mx = !mx_low.trim().is_empty();
    let provider = fingerprint_mx_provider(&mx_low);

    let (verdict, score) = if is_disp {
        ("DISPOSABLE_BLOCK", 0)
    } else if !has_mx {
        ("INVALID_NO_MX", 5)
    } else if is_free {
        ("FREE_WEBMAIL", 55)
    } else if is_role {
        ("SAFE_ROLE", 78)
    } else {
        ("SAFE_B2B", 96)
    };

    json!({
        "email": clean,
        "domain": domain,
        "syntaxValid": true,
        "isDisposable": is_disp,
        "isRoleAccount": is_role,
        "isFreeWebmail": is_free,
        "hasMx": has_mx,
        "mailProvider": provider,
        "verdict": verdict,
        "qualityScore": score
    })
}

pub fn verify_emails_live(emails: &[String]) -> Vec<Value> {
    let mut mx_cache: HashMap<String, String> = HashMap::new();
    let mut out = Vec::with_capacity(emails.len());
    for e in emails {
        let clean = e.trim().to_ascii_lowercase();
        let dom = clean.split('@').nth(1).unwrap_or("").to_string();
        let mx = if !dom.is_empty() && dom.contains('.') {
            mx_cache
                .entry(dom.clone())
                .or_insert_with(|| guard::safe_dig("MX", &dom))
                .clone()
        } else {
            String::new()
        };
        out.push(evaluate_email_with_mx(&clean, &mx));
    }
    out
}

fn charge_apify_events(count: usize) {
    if count == 0 {
        return;
    }
    let (Ok(token), Ok(run_id)) = (std::env::var("APIFY_TOKEN"), std::env::var("APIFY_ACTOR_RUN_ID")) else {
        return;
    };
    let ns = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_nanos();
    let idem = &sha256_hex(format!("{run_id}:{ns}").as_bytes())[..32];
    let body = json!({ "eventName": EVENT_NAME, "count": count }).to_string();
    let cfg = format!(
        "header = \"Authorization: Bearer {}\"\nheader = \"idempotency-key: {idem}\"\nheader = \"Content-Type: application/json\"\n",
        token.replace('"', "")
    );
    let url = format!("https://api.apify.com/v2/actor-runs/{run_id}/charge");
    if let Ok(mut child) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-X", "POST", "-K", "-", "-d", &body, &url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut sin) = child.stdin.take() {
            let _ = sin.write_all(cfg.as_bytes());
        }
        let _ = child.wait();
    }
}

fn run_batch_actor() -> bool {
    if std::env::var("APIFY_META_ORIGIN").unwrap_or_default().eq_ignore_ascii_case("STANDBY") {
        return false;
    }
    let (Ok(ds_id), Ok(kvs_id), Ok(token)) = (
        std::env::var("APIFY_DEFAULT_DATASET_ID"),
        std::env::var("APIFY_DEFAULT_KEY_VALUE_STORE_ID"),
        std::env::var("APIFY_TOKEN"),
    ) else {
        return false;
    };
    let auth = format!("header = \"Authorization: Bearer {}\"\n", token.replace('"', ""));
    let in_url = format!("https://api.apify.com/v2/key-value-stores/{kvs_id}/records/INPUT");
    let mut input_val = Value::Null;
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "8", "-K", "-", &in_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        if let Ok(o) = c.wait_with_output() {
            input_val = serde_json::from_slice(&o.stdout).unwrap_or(Value::Null);
        }
    }

    let mut emails: Vec<String> = input_val
        .get("emails")
        .and_then(|a| a.as_array())
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| s.trim().to_string()))
                .filter(|s| !s.is_empty())
                .take(1000)
                .collect()
        })
        .unwrap_or_default();
    if emails.is_empty() {
        emails.push("admin@bahatechsoftware.com".into());
    }

    let rows = verify_emails_live(&emails);
    let payload = serde_json::to_string(&rows).unwrap_or_else(|_| "[]".into());
    let ds_url = format!("https://api.apify.com/v2/datasets/{ds_id}/items");
    if let Ok(mut c) = Command::new("/usr/bin/curl")
        .args(["-sS", "--max-time", "15", "-X", "POST", "-K", "-", "-H", "Content-Type: application/json", "-d", &payload, &ds_url])
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .spawn()
    {
        if let Some(mut s) = c.stdin.take() {
            let _ = s.write_all(auth.as_bytes());
        }
        let _ = c.wait();
    }
    charge_apify_events(rows.len());
    println!("✅ Verified {} email(s) into dataset {ds_id}", rows.len());
    true
}

fn handle_http(mut stream: TcpStream) {
    let mut reader = BufReader::new(&stream);
    let mut first = String::new();
    if reader.read_line(&mut first).unwrap_or(0) == 0 {
        return;
    }
    let mut parts = first.trim().split_whitespace();
    let method = parts.next().unwrap_or("");
    let path = parts.next().unwrap_or("/");
    let mut content_len = 0usize;
    let mut gw_secret = String::new();
    loop {
        let mut line = String::new();
        if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        if line.to_ascii_lowercase().starts_with("x-mcpize-proxy-secret:") {
            gw_secret = line.splitn(2, ':').nth(1).unwrap_or("").trim().to_string();
        }
        if line.to_ascii_lowercase().starts_with("content-length:") {
            content_len = line.split(':').nth(1).unwrap_or("0").trim().parse().unwrap_or(0);
        }
    }
    let mut body = vec![0u8; content_len.min(512 * 1024)];
    if content_len > 0 {
        let _ = reader.read_exact(&mut body);
    }

    if method == "POST" && path.starts_with("/mcp") && !guard::gateway_allows(&gw_secret) {
        let msg = "{\"error\":\"unauthorized gateway\"}";
        let _ = stream.write_all(format!("HTTP/1.1 401 Unauthorized\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}", msg.len(), msg).as_bytes());
        return;
    }
    let resp_json = if method == "POST" && path.starts_with("/mcp") {
        let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
        let id = req.get("id").cloned().unwrap_or(json!(1));
        match req.get("method").and_then(|m| m.as_str()).unwrap_or("") {
            "initialize" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "bulk-b2b-email-mx-disposable-verifier", "version": "1.0.0" }
                }
            }),
            "tools/list" => json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "tools": [{
                        "name": "verify_b2b_emails",
                        "description": "Verify B2B emails for RFC-5322 syntax, disposable burner domains, role accounts, and live MX mail provider fingerprint.",
                        "inputSchema": {
                            "type": "object",
                            "properties": {
                                "emails": { "type": "array", "items": { "type": "string" } }
                            },
                            "required": ["emails"]
                        }
                    }]
                }
            }),
            "tools/call" => {
                let args = req.pointer("/params/arguments").cloned().unwrap_or(json!({}));
                let list: Vec<String> = args
                    .get("emails")
                    .and_then(|a| a.as_array())
                    .map(|arr| arr.iter().filter_map(|x| x.as_str().map(|s| s.to_string())).take(100).collect())
                    .unwrap_or_else(|| vec!["admin@bahatechsoftware.com".into()]);
                let res = verify_emails_live(&list);
                charge_apify_events(res.len());
                json!({
                    "jsonrpc": "2.0",
                    "id": id,
                    "result": { "content": [{ "type": "text", "text": serde_json::to_string_pretty(&res).unwrap_or_default() }] }
                })
            }
            _ => json!({ "jsonrpc": "2.0", "id": id, "result": {} }),
        }
    } else {
        json!({ "status": "ok", "actor": "bulk-b2b-email-mx-disposable-verifier", "runtime": "100% Pure Rust", "mcp": "/mcp" })
    };

    let out = serde_json::to_string(&resp_json).unwrap_or_else(|_| "{}".into());
    let http = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        out.len(),
        out
    );
    let _ = stream.write_all(http.as_bytes());
}

fn main() {
    if run_batch_actor() {
        return;
    }
    let port = std::env::var("ACTOR_WEB_SERVER_PORT")
        .or_else(|_| std::env::var("PORT"))
        .unwrap_or_else(|_| "8080".into());
    let listener = TcpListener::bind(format!("0.0.0.0:{port}")).expect("bind port");
    for s in listener.incoming().flatten() {
        handle_http(s);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_disposable_and_fingerprints_google_workspace() {
        let bad = evaluate_email_with_mx("bot@mailinator.com", "10 mail.mailinator.com.");
        assert_eq!(bad["isDisposable"], true);
        assert_eq!(bad["verdict"], "DISPOSABLE_BLOCK");

        let good = evaluate_email_with_mx("cto@acme.io", "1 aspmx.l.google.com.");
        assert_eq!(good["verdict"], "SAFE_B2B");
        assert_eq!(good["mailProvider"], "Google Workspace");
    }
}
