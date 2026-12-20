//! SSRF guard + MCPize gateway proxy-secret check shared by all BahaTech fleet servers.
//! Copied verbatim into each crate as `src/guard.rs` (std only, no extra deps).
#![allow(dead_code)]

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, ToSocketAddrs};
use std::process::Command;

pub fn is_public_ipv4(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || ip.is_broadcast()
        || ip.is_multicast()
        || ip.is_documentation()
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        || o[0] == 0
        || o[0] >= 240
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))) // benchmarking
}

pub fn is_public_ipv6(ip: &Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return is_public_ipv4(&v4);
    }
    let seg = ip.segments();
    !(ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_multicast()
        || (seg[0] & 0xfe00) == 0xfc00 // fc00::/7 unique local
        || (seg[0] & 0xffc0) == 0xfe80 // fe80::/10 link-local
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)) // documentation
}

pub fn is_public_ip(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_public_ipv4(v4),
        IpAddr::V6(v6) => is_public_ipv6(v6),
    }
}

/// (scheme, host, port, is_ip_literal)
pub fn parse_url(url: &str) -> Option<(String, String, u16, bool)> {
    let (scheme, rest) = if let Some(r) = url.strip_prefix("https://") {
        ("https", r)
    } else if let Some(r) = url.strip_prefix("http://") {
        ("http", r)
    } else {
        return None;
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    if authority.is_empty() || authority.contains('@') {
        return None; // block user-info tricks like http://good.com@127.0.0.1/
    }
    let (host, port) = if let Some(stripped) = authority.strip_prefix('[') {
        let end = stripped.find(']')?;
        let h = &stripped[..end];
        let p = stripped[end + 1..].strip_prefix(':').and_then(|p| p.parse::<u16>().ok());
        (h.to_string(), p)
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        (h.to_string(), p.parse::<u16>().ok())
    } else {
        (authority.to_string(), None)
    };
    let port = port.unwrap_or(if scheme == "https" { 443 } else { 80 });
    if host.is_empty() || host.starts_with('-') {
        return None;
    }
    let lit = host.parse::<IpAddr>().is_ok();
    Some((scheme.to_string(), host.to_ascii_lowercase(), port, lit))
}

fn blocked_name(host: &str) -> bool {
    host == "localhost"
        || host.ends_with(".localhost")
        || host.ends_with(".local")
        || host.ends_with(".internal")
        || host.ends_with(".lan")
        || host == "metadata"
        || !host.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == ':')
}

/// Resolve and return only if EVERY resolved address is public.
pub fn resolve_public(host: &str, port: u16) -> Option<IpAddr> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        return if is_public_ip(&ip) { Some(ip) } else { None };
    }
    if blocked_name(host) {
        return None;
    }
    let addrs: Vec<IpAddr> = (host, port).to_socket_addrs().ok()?.map(|s| s.ip()).collect();
    if addrs.is_empty() || !addrs.iter().all(is_public_ip) {
        return None;
    }
    addrs.iter().find(|a| a.is_ipv4()).copied().or_else(|| addrs.first().copied())
}

/// SSRF-safe fetch. Follows up to 5 redirects manually, validating every hop,
/// pinning the vetted IP with `--resolve` (defeats DNS rebinding), http(s) on 80/443/8080/8443 only.
/// `head_only=true` returns response headers (curl -I); otherwise returns headers+body when `with_headers`.
pub fn safe_curl(url: &str, ua: &str, timeout_secs: u32, head_only: bool, with_headers: bool) -> String {
    let mut current = url.trim().to_string();
    for _ in 0..6 {
        let Some((scheme, host, port, lit)) = parse_url(&current) else {
            return String::new();
        };
        if ![80u16, 443, 8080, 8443].contains(&port) {
            return String::new();
        }
        let Some(ip) = resolve_public(&host, port) else {
            return String::new();
        };
        let mut args: Vec<String> = vec![
            "-sS".into(),
            "--max-time".into(),
            timeout_secs.to_string(),
            "--max-filesize".into(),
            "3000000".into(),
            "--proto".into(),
            "=http,https".into(),
            "--proto-redir".into(),
            "=http,https".into(),
            "-A".into(),
            ua.into(),
            "-w".into(),
            "\n@@REDIR@@%{redirect_url}\n".into(),
        ];
        if head_only {
            args.push("-I".into());
        } else if with_headers {
            args.push("-i".into());
        }
        if !lit {
            let ip_s = match ip {
                IpAddr::V4(v) => v.to_string(),
                IpAddr::V6(v) => format!("[{v}]"),
            };
            args.push("--resolve".into());
            args.push(format!("{host}:{port}:{ip_s}"));
        }
        let _ = scheme;
        args.push("--".into());
        args.push(current.clone());
        let out = Command::new("/usr/bin/curl")
            .args(&args)
            .output()
            .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
            .unwrap_or_default();
        match out.rfind("\n@@REDIR@@") {
            Some(pos) => {
                let body = out[..pos].to_string();
                let redir = out[pos + 10..].trim().to_string();
                if redir.is_empty() {
                    return body;
                }
                current = redir;
            }
            None => return out,
        }
    }
    String::new()
}

/// dig wrapper that refuses option-injection and non-hostname input.
pub fn safe_dig(record_type: &str, name: &str) -> String {
    let ok = !name.is_empty()
        && name.len() <= 253
        && !name.starts_with('-')
        && !name.starts_with('.')
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-' || c == '_');
    if !ok || !["MX", "TXT", "A"].contains(&record_type) {
        return String::new();
    }
    Command::new("dig")
        .args(["+short", "+time=3", "+tries=1", record_type, name])
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).into_owned())
        .unwrap_or_default()
}

/// Constant-time compare.
fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut d = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        d |= x ^ y;
    }
    d == 0
}

/// When MCPIZE_PROXY_SECRET is set (self-hosted behind the MCPize gateway), a request is allowed only
/// if header `x-mcpize-proxy-secret` matches. When unset (Apify Standby / local), requests pass.
pub fn gateway_allows(header_secret: &str) -> bool {
    match std::env::var("MCPIZE_PROXY_SECRET") {
        Ok(expected) if !expected.is_empty() => ct_eq(expected.as_bytes(), header_secret.trim().as_bytes()),
        _ => true,
    }
}

#[cfg(test)]
mod guard_tests {
    use super::*;

    #[test]
    fn blocks_private_and_metadata_targets() {
        assert!(resolve_public("127.0.0.1", 80).is_none());
        assert!(resolve_public("169.254.169.254", 80).is_none());
        assert!(resolve_public("10.0.0.5", 80).is_none());
        assert!(resolve_public("192.168.1.1", 80).is_none());
        assert!(resolve_public("100.64.0.1", 80).is_none());
        assert!(resolve_public("::1", 80).is_none());
        assert!(resolve_public("fd00::1", 80).is_none());
        assert!(resolve_public("localhost", 80).is_none());
        assert!(resolve_public("metadata.google.internal", 80).is_none());
        assert!(resolve_public("8.8.8.8", 80).is_some());
    }

    #[test]
    fn rejects_userinfo_and_bad_schemes() {
        assert!(parse_url("http://good.com@127.0.0.1/").is_none());
        assert!(parse_url("file:///etc/passwd").is_none());
        assert!(parse_url("gopher://x/").is_none());
        assert_eq!(parse_url("https://example.com/a").unwrap().2, 443);
        assert_eq!(safe_curl("http://127.0.0.1:80/", "t", 2, false, false), "");
        assert_eq!(safe_dig("TXT", "-f/etc/passwd"), "");
    }

    #[test]
    fn proxy_secret_logic() {
        std::env::remove_var("MCPIZE_PROXY_SECRET");
        assert!(gateway_allows(""));
        std::env::set_var("MCPIZE_PROXY_SECRET", "abc123");
        assert!(gateway_allows("abc123"));
        assert!(!gateway_allows("wrong"));
        assert!(!gateway_allows(""));
        std::env::remove_var("MCPIZE_PROXY_SECRET");
    }
}
