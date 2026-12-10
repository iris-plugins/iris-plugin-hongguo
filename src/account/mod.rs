// SPDX-License-Identifier: GPL-3.0-only
//! Hongguo web passport QR login: request builders, response parsers, a private login cookie
//! jar, and the compact credential kept in the Iris secret store.
//!
//! Everything here is pure (no host calls) so the login protocol stays unit-testable. Cookie and
//! token values must never be logged or rendered.

pub mod cloud;
pub mod qr;

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::api::{
    CHROME_UA, HttpRequestSpec, is_safe_cookie_value, matches_host_or_subdomain, parse_authority,
    split_http_url,
};
use crate::crypto::url_encode_query_component;

/// Secret-store key (Plugin bucket) holding the logged-in account credential.
pub const ACCOUNT_SECRET_KEY: &str = "hongguo_account";
/// Interval between `check_qrconnect` polls while the login modal is visible.
pub const QR_POLL_INTERVAL_MS: u32 = 2_000;
/// Hard cap on one QR login attempt (scan + confirm) before it is abandoned.
pub const QR_ATTEMPT_TTL_MS: u64 = 600_000;
/// Maximum manual redirect hops followed after the QR login is confirmed.
pub const MAX_LOGIN_REDIRECT_HOPS: u8 = 5;
/// Iris secret values are capped at 2048 bytes.
pub const MAX_CREDENTIAL_BYTES: usize = 2048;
/// Display name used when the account has no nickname.
pub const DEFAULT_ACCOUNT_NAME: &str = "红果用户";

const PASSPORT_ORIGIN: &str = "https://hongguoduanju.com";
const PASSPORT_DOMAIN: &str = "hongguoduanju.com";
/// Base for a relative `redirect_url` in a confirmed QR login.
pub const PASSPORT_HOME_URL: &str = "https://hongguoduanju.com/";
const MAX_QR_PNG_BYTES: usize = 512 * 1024;
const MAX_TOKEN_BYTES: usize = 512;
const MAX_COOKIE_NAME_BYTES: usize = 64;
const MAX_COOKIE_VALUE_BYTES: usize = 1024;
const MAX_JAR_COOKIES: usize = 48;
const PASSPORT_COMMON_QUERY: [(&str, &str); 7] = [
    ("aid", "513755"),
    ("passport_jssdk_version", "3.4.10"),
    ("passport_jssdk_type", "normal"),
    ("account_sdk_source", "web"),
    ("is_from_ttaccountsdk", "1"),
    ("language", "zh"),
    ("next", "https://hongguoduanju.com/"),
];

/// Session cookies first, so a credential trimmed to fit the secret cap keeps what matters.
const COOKIE_PRIORITY: [&str; 12] = [
    "sessionid",
    "sessionid_ss",
    "sid_tt",
    "uid_tt",
    "uid_tt_ss",
    "sid_guard",
    "odin_tt",
    "sid_ucp_v1",
    "ssid_ucp_v1",
    "passport_csrf_token",
    "passport_csrf_token_default",
    "ttwid",
];

/// Device identity cookies the plugin supplies itself; never stored with the account.
const DEVICE_COOKIE_NAMES: [&str; 4] = ["install_id", "store-region", "store-region-src", "ttreq"];

fn passport_url(path: &str, extra: &[(&str, &str)]) -> String {
    let mut url = format!("{PASSPORT_ORIGIN}{path}?");
    for (i, (k, v)) in extra.iter().chain(PASSPORT_COMMON_QUERY.iter()).enumerate() {
        if i > 0 {
            url.push('&');
        }
        url.push_str(k);
        url.push('=');
        url.push_str(&url_encode_query_component(v));
    }
    url
}

fn passport_headers(accept: &str, cookie: &str) -> Vec<(String, String)> {
    let mut headers = vec![
        ("User-Agent".to_string(), CHROME_UA.to_string()),
        ("Accept".to_string(), accept.to_string()),
        ("Accept-Language".to_string(), "zh-CN,zh;q=0.9".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("Referer".to_string(), format!("{PASSPORT_ORIGIN}/")),
        ("Origin".to_string(), PASSPORT_ORIGIN.to_string()),
    ];
    if !cookie.is_empty() {
        headers.push(("Cookie".to_string(), cookie.to_string()));
    }
    headers
}

const JSON_ACCEPT: &str = "application/json, text/javascript";
const HTML_ACCEPT: &str = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8";

/// `GET /passport/web/get_qrcode/`: starts a QR login attempt.
pub fn build_get_qrcode_request() -> HttpRequestSpec {
    HttpRequestSpec {
        url: passport_url("/passport/web/get_qrcode/", &[]),
        method: "GET",
        headers: passport_headers(JSON_ACCEPT, ""),
        body: None,
    }
}

/// `GET /passport/web/check_qrconnect/`: polls the scan / confirm state of `token`.
pub fn build_check_qrconnect_request(
    token: &str,
    jar: &CookieJar,
) -> Result<HttpRequestSpec, String> {
    let token = token.trim();
    if !is_valid_token(token) {
        return Err("invalid QR token".to_string());
    }
    Ok(HttpRequestSpec {
        url: passport_url("/passport/web/check_qrconnect/", &[("token", token)]),
        method: "GET",
        headers: passport_headers(JSON_ACCEPT, &jar.header()),
        body: None,
    })
}

/// One manually followed redirect hop after the login was confirmed.
pub fn build_login_hop_request(url: &str, jar: &CookieJar) -> Result<HttpRequestSpec, String> {
    if !is_login_hop_allowed(url) {
        return Err("login redirect left hongguoduanju.com".to_string());
    }
    Ok(HttpRequestSpec {
        url: url.to_string(),
        method: "GET",
        headers: passport_headers(HTML_ACCEPT, &jar.header()),
        body: None,
    })
}

/// `GET /passport/account/info/v2/`: profile of the session in `cookie`.
pub fn build_account_info_request(cookie: &str) -> HttpRequestSpec {
    HttpRequestSpec {
        url: passport_url("/passport/account/info/v2/", &[]),
        method: "GET",
        headers: passport_headers(JSON_ACCEPT, cookie),
        body: None,
    }
}

/// `GET /passport/web/logout/`: ends the web session (answers with a 302).
pub fn build_logout_request(cookie: &str) -> HttpRequestSpec {
    HttpRequestSpec {
        url: passport_url("/passport/web/logout/", &[]),
        method: "GET",
        headers: passport_headers(JSON_ACCEPT, cookie),
        body: None,
    }
}

fn is_valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= MAX_TOKEN_BYTES
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~'))
}

/// A freshly issued QR code: poll token, PNG bytes and server expiry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QrTicket {
    pub token: String,
    pub png: Vec<u8>,
    pub expire_at_ms: Option<u64>,
}

/// State reported by one `check_qrconnect` poll.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum QrPollStatus {
    Waiting,
    Scanned,
    Cancelled,
    Expired { refreshed: Option<QrTicket> },
    Confirmed { redirect_url: String },
}

/// Profile returned by `account/info/v2`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AccountInfo {
    pub uid: String,
    pub name: String,
}

fn json_i64(v: Option<&Value>) -> Option<i64> {
    match v? {
        Value::Number(n) => n.as_i64(),
        Value::String(s) => s.trim().parse().ok(),
        _ => None,
    }
}

fn json_string(v: Option<&Value>) -> Option<String> {
    match v? {
        Value::String(s) => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

/// Short, single-line server description suitable for an error message.
fn short_description(raw: &str) -> String {
    raw.chars()
        .filter(|c| !c.is_control())
        .take(60)
        .collect::<String>()
}

/// Unwraps the passport `{data, message}` envelope; success needs `message == "success"` and a
/// zero (or absent) `error_code`.
fn passport_data(body: &[u8]) -> Result<serde_json::Map<String, Value>, String> {
    let root: Value =
        serde_json::from_slice(body).map_err(|e| format!("passport invalid JSON: {e}"))?;
    let message = root.get("message").and_then(Value::as_str).unwrap_or("");
    let data = root
        .get("data")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let code = json_i64(data.get("error_code"))
        .or_else(|| json_i64(root.get("error_code")))
        .unwrap_or(0);
    if message != "success" || code != 0 {
        let desc = data
            .get("description")
            .and_then(Value::as_str)
            .map(short_description)
            .unwrap_or_default();
        return Err(if desc.is_empty() {
            format!("passport error {code}")
        } else {
            format!("passport error {code}: {desc}")
        });
    }
    Ok(data)
}

fn parse_qr_ticket(data: &serde_json::Map<String, Value>) -> Result<QrTicket, String> {
    let token = json_string(data.get("token")).unwrap_or_default();
    if !is_valid_token(&token) {
        return Err("QR response missing token".to_string());
    }
    let qrcode = data.get("qrcode").and_then(Value::as_str).unwrap_or("");
    let b64 = qrcode
        .strip_prefix("data:image/png;base64,")
        .ok_or_else(|| "QR response is not a PNG data URL".to_string())?;
    if b64.len() > MAX_QR_PNG_BYTES * 4 / 3 + 4 {
        return Err("QR image too large".to_string());
    }
    let png = base64::engine::general_purpose::STANDARD
        .decode(b64.trim())
        .map_err(|e| format!("QR image base64: {e}"))?;
    let expire_at_ms = json_i64(data.get("expire_time"))
        .filter(|&s| s > 0)
        .map(|s| s as u64 * 1000);
    Ok(QrTicket {
        token,
        png,
        expire_at_ms,
    })
}

/// Parses `get_qrcode`.
pub fn parse_get_qrcode_response(body: &[u8]) -> Result<QrTicket, String> {
    parse_qr_ticket(&passport_data(body)?)
}

/// Parses `check_qrconnect`.
pub fn parse_check_qrconnect_response(body: &[u8]) -> Result<QrPollStatus, String> {
    let data = passport_data(body)?;
    let status = json_string(data.get("status")).unwrap_or_default();
    match status.as_str() {
        "" | "1" | "new" | "pending" => Ok(QrPollStatus::Waiting),
        "2" | "scanned" => Ok(QrPollStatus::Scanned),
        "3" | "confirmed" => {
            let redirect_url = json_string(data.get("redirect_url")).unwrap_or_default();
            if redirect_url.is_empty() {
                return Err("confirmed login without redirect_url".to_string());
            }
            Ok(QrPollStatus::Confirmed { redirect_url })
        }
        "4" | "refuse" | "cancelled" => Ok(QrPollStatus::Cancelled),
        "5" | "expired" => Ok(QrPollStatus::Expired {
            refreshed: parse_qr_ticket(&data).ok(),
        }),
        other => Err(format!("unknown QR status {}", short_description(other))),
    }
}

/// Parses `account/info/v2`; a guest session is an error.
pub fn parse_account_info_response(body: &[u8]) -> Result<AccountInfo, String> {
    let data = passport_data(body)?;
    let uid_str = json_string(data.get("user_id_str")).filter(|s| !s.is_empty());
    let uid_num = json_string(data.get("user_id")).filter(|s| !s.is_empty());
    if let (Some(a), Some(b)) = (&uid_str, &uid_num)
        && a != b
    {
        return Err("account uid mismatch".to_string());
    }
    let uid = uid_str
        .or(uid_num)
        .ok_or_else(|| "account info missing uid".to_string())?;
    if uid.len() > 24 || !uid.bytes().all(|b| b.is_ascii_digit()) || uid.bytes().all(|b| b == b'0')
    {
        return Err("account uid is not a positive number".to_string());
    }
    let name = ["name", "screen_name", "username"]
        .iter()
        .filter_map(|k| data.get(*k).and_then(Value::as_str))
        .map(|s| {
            s.chars()
                .filter(|c| !c.is_control())
                .take(24)
                .collect::<String>()
                .trim()
                .to_string()
        })
        .find(|s| !s.is_empty())
        .unwrap_or_else(|| DEFAULT_ACCOUNT_NAME.to_string());
    Ok(AccountInfo { uid, name })
}

/// `true` for `https://hongguoduanju.com` (or a subdomain) on the default port.
pub fn is_login_hop_allowed(url: &str) -> bool {
    let Some((scheme, authority, _)) = split_http_url(url) else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    let Some((host, port)) = parse_authority(authority) else {
        return false;
    };
    port.is_none_or(|p| p == "443") && matches_host_or_subdomain(&host, PASSPORT_DOMAIN)
}

/// Resolves a `Location` header against the URL that returned it (https results only).
pub fn resolve_location(base: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty()
        || loc.len() > 4096
        || loc
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'<' || b == b'>')
    {
        return None;
    }
    let scheme_end = loc.find(['/', '?', '#']).unwrap_or(loc.len());
    let has_scheme = loc[..scheme_end].contains(':');
    let resolved = if has_scheme {
        let lower = loc
            .get(..8)
            .map(str::to_ascii_lowercase)
            .unwrap_or_default();
        if !lower.starts_with("https://") {
            return None;
        }
        loc.to_string()
    } else if let Some(rest) = loc.strip_prefix("//") {
        format!("https://{rest}")
    } else {
        let (scheme, authority, path) = split_http_url(base)?;
        if scheme != "https" {
            return None;
        }
        if loc.starts_with('/') {
            format!("https://{authority}{loc}")
        } else if loc.starts_with('?') {
            format!("https://{authority}{path}{loc}")
        } else {
            let dir = path.rfind('/').map(|i| &path[..=i]).unwrap_or("/");
            format!("https://{authority}{dir}{loc}")
        }
    };
    split_http_url(&resolved).filter(|(s, _, _)| *s == "https")?;
    Some(resolved)
}

/// Private cookie jar used only during one QR login attempt.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CookieJar {
    entries: Vec<(String, String)>,
}

fn is_cookie_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_COOKIE_NAME_BYTES
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
}

impl CookieJar {
    /// Applies every `Set-Cookie` header of a response (header names compared case-insensitively).
    pub fn absorb_response_headers(&mut self, headers: &[(String, String)]) {
        for (name, value) in headers {
            if name.eq_ignore_ascii_case("set-cookie") {
                for line in value.split('\n') {
                    self.absorb_set_cookie(line);
                }
            }
        }
    }

    /// Applies one `Set-Cookie` value; `Max-Age<=0` or a 1970 expiry deletes the cookie.
    pub fn absorb_set_cookie(&mut self, raw: &str) {
        let mut parts = raw.split(';');
        let Some((name, value)) = parts.next().and_then(|p| p.split_once('=')) else {
            return;
        };
        let name = name.trim();
        let value = value.trim().trim_matches('"');
        if !is_cookie_name(name) {
            return;
        }
        let mut expired = value.is_empty();
        for attr in parts {
            if let Some((k, v)) = attr.split_once('=') {
                let k = k.trim();
                if k.eq_ignore_ascii_case("max-age") {
                    expired |= v.trim().parse::<i64>().is_ok_and(|n| n <= 0);
                } else if k.eq_ignore_ascii_case("expires") {
                    expired |= v.contains("1970");
                }
            }
        }
        self.entries.retain(|(n, _)| n != name);
        if !expired
            && value.len() <= MAX_COOKIE_VALUE_BYTES
            && is_safe_cookie_value(value)
            && self.entries.len() < MAX_JAR_COOKIES
        {
            self.entries.push((name.to_string(), value.to_string()));
        }
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.entries
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    /// `true` once a passport session cookie is present.
    pub fn has_session(&self) -> bool {
        ["sessionid", "sessionid_ss"]
            .iter()
            .any(|n| self.get(n).is_some_and(|v| !v.is_empty()))
    }

    /// `Cookie` request header value (`a=1; b=2`).
    pub fn header(&self) -> String {
        self.entries
            .iter()
            .map(|(n, v)| format!("{n}={v}"))
            .collect::<Vec<_>>()
            .join("; ")
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Logged-in credential stored (≤ 2048 bytes of JSON) in the Iris secret store.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCredential {
    pub uid: String,
    pub cookie: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for StoredCredential {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("StoredCredential")
            .field("uid", &self.uid)
            .field("cookie", &"<redacted>")
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

impl StoredCredential {
    /// Account cookies without the device identity cookies the plugin supplies itself.
    pub fn account_cookie_pairs(&self) -> impl Iterator<Item = (&str, &str)> {
        self.cookie.split(';').filter_map(|seg| {
            let (n, v) = seg.trim().split_once('=')?;
            let n = n.trim();
            (!DEVICE_COOKIE_NAMES
                .iter()
                .any(|d| d.eq_ignore_ascii_case(n)))
            .then_some((n, v.trim()))
        })
    }
}

/// Builds the stored credential from the login jar, keeping the most important cookies when the
/// full jar would not fit in a secret.
pub fn encode_credential(
    uid: &str,
    jar: &CookieJar,
    token: Option<&str>,
) -> Result<String, String> {
    if !jar.has_session() {
        return Err("login finished without a session cookie".to_string());
    }
    let token = token
        .map(str::trim)
        .filter(|t| !t.is_empty() && t.len() <= MAX_TOKEN_BYTES && is_safe_cookie_value(t))
        .map(str::to_string);
    let mut ordered: Vec<&(String, String)> = Vec::new();
    for name in COOKIE_PRIORITY {
        ordered.extend(jar.entries.iter().filter(|(n, _)| n == name));
    }
    ordered.extend(jar.entries.iter().filter(|(n, _)| {
        !COOKIE_PRIORITY.contains(&n.as_str())
            && !DEVICE_COOKIE_NAMES
                .iter()
                .any(|d| d.eq_ignore_ascii_case(n))
    }));

    let mut cred = StoredCredential {
        uid: uid.to_string(),
        cookie: String::new(),
        token,
    };
    let encoded_len = |c: &StoredCredential| {
        serde_json::to_string(c)
            .map(|s| s.len())
            .unwrap_or(usize::MAX)
    };
    if encoded_len(&cred) > MAX_CREDENTIAL_BYTES {
        cred.token = None;
    }
    for (name, value) in ordered {
        let before = cred.cookie.len();
        if !cred.cookie.is_empty() {
            cred.cookie.push_str("; ");
        }
        cred.cookie.push_str(name);
        cred.cookie.push('=');
        cred.cookie.push_str(value);
        if encoded_len(&cred) > MAX_CREDENTIAL_BYTES {
            cred.cookie.truncate(before);
        }
    }
    let has_session = cred
        .account_cookie_pairs()
        .any(|(n, v)| (n == "sessionid" || n == "sessionid_ss") && !v.is_empty());
    if !has_session {
        return Err("session cookie does not fit in the secret store".to_string());
    }
    serde_json::to_string(&cred).map_err(|e| format!("encode credential: {e}"))
}

/// Parses and validates a credential read back from the secret store.
pub fn decode_credential(raw: &str) -> Result<StoredCredential, String> {
    if raw.len() > MAX_CREDENTIAL_BYTES {
        return Err("stored credential too large".to_string());
    }
    let cred: StoredCredential =
        serde_json::from_str(raw).map_err(|_| "stored credential is not valid JSON".to_string())?;
    if cred.uid.is_empty() || !cred.uid.bytes().all(|b| b.is_ascii_digit()) {
        return Err("stored credential has an invalid uid".to_string());
    }
    let mut has_session = false;
    for (name, value) in cred.account_cookie_pairs() {
        if !is_cookie_name(name) || !is_safe_cookie_value(value) {
            return Err("stored credential has an invalid cookie".to_string());
        }
        has_session |= name == "sessionid" || name == "sessionid_ss";
    }
    if !has_session {
        return Err("stored credential has no session cookie".to_string());
    }
    if cred
        .token
        .as_deref()
        .is_some_and(|t| t.is_empty() || !is_safe_cookie_value(t))
    {
        return Err("stored credential has an invalid token".to_string());
    }
    Ok(cred)
}

/// `X-Tt-Token` response header, if the passport handed one out.
pub fn response_tt_token(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("x-tt-token"))
        .map(|(_, v)| v.trim().to_string())
        .filter(|v| !v.is_empty() && v.len() <= MAX_TOKEN_BYTES && is_safe_cookie_value(v))
}

/// `Location` response header.
pub fn response_location(headers: &[(String, String)]) -> Option<&str> {
    headers
        .iter()
        .find(|(n, _)| n.eq_ignore_ascii_case("location"))
        .map(|(_, v)| v.as_str())
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG_STUB: &str = "iVBORw0KGgo=";

    #[test]
    fn passport_requests_carry_web_sdk_query_and_headers() {
        let qr = build_get_qrcode_request();
        assert!(
            qr.url
                .starts_with("https://hongguoduanju.com/passport/web/get_qrcode/?aid=513755&")
        );
        assert!(qr.url.contains("next=https%3A%2F%2Fhongguoduanju.com%2F"));
        assert!(!qr.headers.iter().any(|(k, _)| k == "Cookie"));
        assert!(
            qr.headers
                .iter()
                .any(|(k, v)| k == "Origin" && v == "https://hongguoduanju.com")
        );

        let mut jar = CookieJar::default();
        jar.absorb_set_cookie("passport_csrf_token=abc123; Path=/; Max-Age=5184000; Secure");
        let poll = build_check_qrconnect_request("tok-EN_1", &jar).unwrap();
        assert!(
            poll.url
                .contains("check_qrconnect/?token=tok-EN_1&aid=513755")
        );
        assert!(
            poll.headers
                .iter()
                .any(|(k, v)| k == "Cookie" && v == "passport_csrf_token=abc123")
        );
        assert!(build_check_qrconnect_request("bad token", &jar).is_err());
        assert!(build_check_qrconnect_request("", &jar).is_err());

        assert!(build_login_hop_request("https://hongguoduanju.com/cb?x=1", &jar).is_ok());
        assert!(build_login_hop_request("https://sso.hongguoduanju.com/cb", &jar).is_ok());
        assert!(build_login_hop_request("https://evil.com/?hongguoduanju.com", &jar).is_err());
        assert!(build_login_hop_request("http://hongguoduanju.com/", &jar).is_err());
        assert!(build_login_hop_request("https://hongguoduanju.com:8443/", &jar).is_err());
        assert!(build_login_hop_request("https://nothongguoduanju.com/", &jar).is_err());
    }

    #[test]
    fn qr_responses_parse_every_status() {
        let issued = format!(
            r#"{{"data":{{"token":"t1","qrcode":"data:image/png;base64,{PNG_STUB}","expire_time":1796810714,"error_code":0}},"message":"success"}}"#
        );
        let ticket = parse_get_qrcode_response(issued.as_bytes()).unwrap();
        assert_eq!(ticket.token, "t1");
        assert_eq!(&ticket.png[..4], b"\x89PNG");
        assert_eq!(ticket.expire_at_ms, Some(1_796_810_714_000));

        let poll = |status: &str, extra: &str| {
            parse_check_qrconnect_response(
                format!(r#"{{"data":{{"status":{status}{extra}}},"message":"success"}}"#)
                    .as_bytes(),
            )
        };
        assert_eq!(poll("\"1\"", ""), Ok(QrPollStatus::Waiting));
        assert_eq!(poll("\"new\"", ""), Ok(QrPollStatus::Waiting));
        assert_eq!(poll("2", ""), Ok(QrPollStatus::Scanned));
        assert_eq!(poll("\"4\"", ""), Ok(QrPollStatus::Cancelled));
        assert_eq!(
            poll("\"5\"", ""),
            Ok(QrPollStatus::Expired { refreshed: None })
        );
        let refreshed = poll(
            "\"5\"",
            &format!(r#","token":"t2","qrcode":"data:image/png;base64,{PNG_STUB}""#),
        )
        .unwrap();
        assert!(matches!(
            refreshed,
            QrPollStatus::Expired { refreshed: Some(ref t) } if t.token == "t2"
        ));
        assert_eq!(
            poll("\"3\"", r#","redirect_url":"https://hongguoduanju.com/cb""#),
            Ok(QrPollStatus::Confirmed {
                redirect_url: "https://hongguoduanju.com/cb".into()
            })
        );
        assert!(poll("\"3\"", "").is_err());
        assert!(poll("\"9\"", "").is_err());

        let rejected = r#"{"data":{"captcha":"","description":"请求过于频繁","error_code":7},"message":"error"}"#.as_bytes();
        let err = parse_check_qrconnect_response(rejected).unwrap_err();
        assert!(err.contains("7"), "{err}");
        assert!(parse_get_qrcode_response(b"not json").is_err());
        assert!(
            parse_get_qrcode_response(
                br#"{"data":{"token":"t","qrcode":"https://x/y.png"},"message":"success"}"#
            )
            .is_err()
        );
    }

    #[test]
    fn account_info_requires_a_real_positive_uid() {
        let ok = r#"{"data":{"user_id":1234567890123,"user_id_str":"1234567890123","name":"小红","avatar_url":"https://p3.byteimg.com/a.jpeg"},"message":"success"}"#.as_bytes();
        assert_eq!(
            parse_account_info_response(ok).unwrap(),
            AccountInfo {
                uid: "1234567890123".into(),
                name: "小红".into()
            }
        );
        let unnamed = br#"{"data":{"user_id_str":"42","name":"  "},"message":"success"}"#;
        assert_eq!(
            parse_account_info_response(unnamed).unwrap().name,
            DEFAULT_ACCOUNT_NAME
        );
        let mismatch = br#"{"data":{"user_id":1,"user_id_str":"2"},"message":"success"}"#;
        assert!(parse_account_info_response(mismatch).is_err());
        let zero = br#"{"data":{"user_id_str":"000"},"message":"success"}"#;
        assert!(parse_account_info_response(zero).is_err());
        let guest =
            r#"{"data":{"description":"未登录","error_code":13},"message":"error"}"#.as_bytes();
        assert!(parse_account_info_response(guest).is_err());
    }

    #[test]
    fn location_resolution_stays_on_https() {
        let base = "https://hongguoduanju.com/passport/sso/cb/?a=1";
        assert_eq!(
            resolve_location(base, "/next?x=1").as_deref(),
            Some("https://hongguoduanju.com/next?x=1")
        );
        assert_eq!(
            resolve_location(base, "done").as_deref(),
            Some("https://hongguoduanju.com/passport/sso/cb/done")
        );
        assert_eq!(
            resolve_location(base, "?b=2").as_deref(),
            Some("https://hongguoduanju.com/passport/sso/cb/?b=2")
        );
        assert_eq!(
            resolve_location(base, "//www.hongguoduanju.com/").as_deref(),
            Some("https://www.hongguoduanju.com/")
        );
        assert_eq!(
            resolve_location(base, "HTTPS://hongguoduanju.com/").as_deref(),
            Some("HTTPS://hongguoduanju.com/")
        );
        assert_eq!(resolve_location(base, "http://hongguoduanju.com/"), None);
        assert_eq!(resolve_location(base, "javascript:alert(1)"), None);
        assert_eq!(resolve_location(base, "data:text/html,x"), None);
        assert_eq!(resolve_location(base, "a b"), None);
        assert_eq!(resolve_location(base, ""), None);
    }

    #[test]
    fn cookie_jar_tracks_set_and_delete() {
        let mut jar = CookieJar::default();
        jar.absorb_response_headers(&[
            (
                "set-cookie".into(),
                "sessionid=s1; Path=/; Max-Age=5184000; HttpOnly".into(),
            ),
            ("Set-Cookie".into(), "odin_tt=o1; Path=/".into()),
            ("set-cookie".into(), "bad name=x".into()),
            ("set-cookie".into(), "semi=a,b".into()),
            ("content-type".into(), "text/html".into()),
        ]);
        assert!(jar.has_session());
        assert_eq!(jar.header(), "sessionid=s1; odin_tt=o1");
        jar.absorb_set_cookie("sessionid=s2; Path=/");
        assert_eq!(jar.get("sessionid"), Some("s2"));
        jar.absorb_set_cookie("sessionid=; Max-Age=0");
        assert!(!jar.has_session());
        jar.absorb_set_cookie("odin_tt=gone; expires=Thu, 01 Jan 1970 00:00:00 GMT");
        assert!(jar.is_empty());
    }

    #[test]
    fn credential_roundtrip_prioritizes_session_and_fits_secret_cap() {
        let mut jar = CookieJar::default();
        jar.absorb_set_cookie("install_id=999");
        jar.absorb_set_cookie("passport_csrf_token=c1");
        jar.absorb_set_cookie("sessionid=s1");
        jar.absorb_set_cookie("sid_tt=s1");
        for i in 0..30 {
            jar.absorb_set_cookie(&format!("filler{i}={}", "x".repeat(90)));
        }
        let raw = encode_credential("42", &jar, Some("tt-token")).unwrap();
        assert!(raw.len() <= MAX_CREDENTIAL_BYTES);
        let cred = decode_credential(&raw).unwrap();
        assert_eq!(cred.uid, "42");
        assert_eq!(cred.token.as_deref(), Some("tt-token"));
        assert!(
            cred.cookie
                .starts_with("sessionid=s1; sid_tt=s1; passport_csrf_token=c1")
        );
        assert!(!cred.cookie.contains("install_id"));
        assert!(!format!("{cred:?}").contains("s1"));

        assert!(encode_credential("42", &CookieJar::default(), None).is_err());
        assert!(decode_credential("{}").is_err());
        assert!(decode_credential(r#"{"uid":"42","cookie":"odin_tt=o"}"#).is_err());
        assert!(decode_credential(r#"{"uid":"x","cookie":"sessionid=s"}"#).is_err());
        assert!(decode_credential(r#"{"uid":"42","cookie":"sessionid=s"}"#).is_ok());
    }

    #[test]
    fn response_header_helpers() {
        let headers = vec![
            ("location".to_string(), "/a".to_string()),
            ("x-tt-token".to_string(), " tok ".to_string()),
        ];
        assert_eq!(response_location(&headers), Some("/a"));
        assert_eq!(response_tt_token(&headers).as_deref(), Some("tok"));
        assert_eq!(response_tt_token(&[]), None);
    }
}
