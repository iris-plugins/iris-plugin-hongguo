// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust, zero-WASI Hongguo API request builders, response parsers, and stream selector.

pub mod parser;
pub mod requests;

/// Keep status and host codes available for callers that need to classify failures.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HttpFailure {
    Status(u16),
    Operation(&'static str, iris_plugin_sdk::api::v2::ErrorCode),
    Response(String),
}

impl std::fmt::Display for HttpFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Status(status) => write!(f, "HTTP {status}"),
            Self::Operation(op, code) => write!(f, "{op} error: {code}"),
            Self::Response(message) => f.write_str(message),
        }
    }
}

/// Fully prepared HTTP request ready for Iris `Task::HttpStart`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequestSpec {
    pub url: String,
    pub method: &'static str,
    pub headers: Vec<(String, String)>,
    pub body: Option<Vec<u8>>,
}

/// Desktop Chrome User-Agent for unsigned `hongguoduanju.com` web requests.
pub const CHROME_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/122.0.0.0 Safari/537.36";

/// Realistic Android phone profile rotated across anonymous device registrations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeviceProfile {
    pub id: &'static str,
    pub model: &'static str,
    pub brand: &'static str,
    pub manufacturer: &'static str,
    pub os_version: &'static str,
    pub os_api: &'static str,
    pub dpi: &'static str,
    pub resolution_x: &'static str,
    pub resolution_star: &'static str,
    pub rom: &'static str,
    pub rom_version: &'static str,
    pub build_id: &'static str,
    pub channel: &'static str,
}

impl DeviceProfile {
    pub fn cronet_ua(self, version_code: &str) -> String {
        format!(
            "com.phoenix.read/{version_code} (Linux; U; Android {}; zh_CN; {}; Build/{}; Cronet/TTNetVersion:8d40f833 2026-03-03 QuicVersion:21ac1950 2025-11-18)",
            self.os_version, self.model, self.build_id
        )
    }

    pub fn simple_ua(self, version_code: &str) -> String {
        format!(
            "com.phoenix.read/{version_code} (Linux; U; Android {}; zh_CN; {}; Build/{})",
            self.os_version, self.model, self.build_id
        )
    }
}

/// Curated real-device Android profiles rotated across anonymous `device_register` sessions.
pub const DEVICE_PROFILES: [DeviceProfile; 6] = [
    DeviceProfile {
        id: "redmi-25053rt47c",
        model: "25053RT47C",
        brand: "Redmi",
        manufacturer: "Redmi",
        os_version: "16",
        os_api: "36",
        dpi: "520",
        resolution_x: "1280x2772",
        resolution_star: "1280*2772",
        rom: "eng.root.20231116.160340",
        rom_version: "W528JS release-keys",
        build_id: "BP2A.250605.031.A3",
        channel: "xiaomi_8662_64",
    },
    DeviceProfile {
        id: "xiaomi-24117rk2cc",
        model: "24117RK2CC",
        brand: "Xiaomi",
        manufacturer: "Xiaomi",
        os_version: "15",
        os_api: "35",
        dpi: "480",
        resolution_x: "1440x3200",
        resolution_star: "1440*3200",
        rom: "V816.0.12.0.VOKCNXM",
        rom_version: "AQ3A.240829.003 release-keys",
        build_id: "AQ3A.240829.003",
        channel: "xiaomi_8662_64",
    },
    DeviceProfile {
        id: "oppo-pkb110",
        model: "PKB110",
        brand: "OPPO",
        manufacturer: "OPPO",
        os_version: "15",
        os_api: "35",
        dpi: "480",
        resolution_x: "1264x2780",
        resolution_star: "1264*2780",
        rom: "PKB110_15.0.0.401",
        rom_version: "AP3A.240617.008 release-keys",
        build_id: "AP3A.240617.008",
        channel: "oppo_8662_64",
    },
    DeviceProfile {
        id: "vivo-v2405a",
        model: "V2405A",
        brand: "vivo",
        manufacturer: "vivo",
        os_version: "15",
        os_api: "35",
        dpi: "480",
        resolution_x: "1260x2800",
        resolution_star: "1260*2800",
        rom: "PD2405_A_15.0.9.5",
        rom_version: "AP3A.240905.015 release-keys",
        build_id: "AP3A.240905.015",
        channel: "vivo_8662_64",
    },
    DeviceProfile {
        id: "honor-ptp-an10",
        model: "PTP-AN10",
        brand: "HONOR",
        manufacturer: "HONOR",
        os_version: "15",
        os_api: "35",
        dpi: "480",
        resolution_x: "1280x2800",
        resolution_star: "1280*2800",
        rom: "MagicOS 9.0.0.145",
        rom_version: "HONORPTP-AN10 release-keys",
        build_id: "HONORPTP-AN10",
        channel: "honor_8662_64",
    },
    DeviceProfile {
        id: "oneplus-pjz110",
        model: "PJZ110",
        brand: "OnePlus",
        manufacturer: "OnePlus",
        os_version: "15",
        os_api: "35",
        dpi: "560",
        resolution_x: "1440x3168",
        resolution_star: "1440*3168",
        rom: "PJZ110_15.0.0.305",
        rom_version: "AP3A.240617.008 release-keys",
        build_id: "AP3A.240617.008",
        channel: "oppo_8662_64",
    },
];

/// Looks up a [`DeviceProfile`] by `profile_id`, defaulting cleanly to `DEVICE_PROFILES[0]`.
pub fn device_profile_by_id(profile_id: &str) -> &'static DeviceProfile {
    let id = profile_id.trim();
    DEVICE_PROFILES
        .iter()
        .find(|p| p.id == id)
        .unwrap_or(&DEVICE_PROFILES[0])
}

/// Picks a random [`DeviceProfile`] (optionally avoiding `exclude_id` when rotating).
pub fn pick_device_profile(
    exclude_id: Option<&str>,
    rng: &mut dyn FnMut(&mut [u8]),
) -> &'static DeviceProfile {
    let mut raw = [0u8; 4];
    rng(&mut raw);
    let idx = (u32::from_le_bytes(raw) as usize) % DEVICE_PROFILES.len();
    let chosen = &DEVICE_PROFILES[idx];
    if exclude_id.is_some_and(|ex| !ex.is_empty() && ex == chosen.id) {
        &DEVICE_PROFILES[(idx + 1) % DEVICE_PROFILES.len()]
    } else {
        chosen
    }
}

/// Official Hongguo Android app version metadata aligned to real-device v7.4.9.32.
pub const APP_VERSION_CODE: &str = "74932";
pub const APP_VERSION_CODE_NUM: u32 = 74932;
pub const APP_VERSION_NAME: &str = "7.4.9.32";

/// Maximum episode `vid` count batched into one `multi_video_model/player/v1` request.
pub const MAX_PLAYER_V5_BATCH: usize = 5;

/// Default mobile playback User-Agent (used for CDN media Range GETs).
pub const V5_PLAYBACK_UA: &str = "com.phoenix.read/74932 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3; Cronet/TTNetVersion:8d40f833 2026-03-03 QuicVersion:21ac1950 2025-11-18)";

/// Anonymous `POST /service/2/device_register/` hosts in priority order.
pub const DEVICE_REGISTER_HOSTS: [&str; 5] = [
    "log5-applog-lf.fqnovel.com",
    "log5-applog-lq.fqnovel.com",
    "log5-applog-hl.fqnovel.com",
    "log3-applog-lf.fqnovel.com",
    "log.snssdk.com",
];

/// Signed playback hosts (`video_tab` and `multi_video_model/player/v1`) in priority order.
pub const VIDEO_TAB_HOSTS: [&str; 4] = [
    "api5-normal-sinfonlineb.fqnovel.com",
    "api5-normal-hl.fqnovel.com",
    "api5-normal-lf.fqnovel.com",
    "api5-normal-sinfonlinea.fqnovel.com",
];

/// Signed episode-list hosts (`video_detail/v1/` primary and `multi_video_detail/preload/v1` fallback).
pub const DETAIL_HOSTS: [&str; 6] = [
    "api5-normal-sinfonlineb.fqnovel.com",
    "api5-normal-sinfonlinea.fqnovel.com",
    "api5-normal-sinfonlinec.fqnovel.com",
    "api5-normal-hl.fqnovel.com",
    "api5-normal-lf.fqnovel.com",
    "reading.snssdk.com",
];

/// Internal User-Agent for fallback play API requests (`7.1.3.32`).
pub(crate) const FALLBACK_VIDEO_UA: &str = "com.phoenix.read/71332 (Linux; U; Android 16; zh_CN; 25053RT47C; Build/BP2A.250605.031.A3; Cronet/TTNetVersion:04657795 2026-01-23 QuicVersion:c67e9834 2025-09-08)";

const PUBLIC_COVER_ORIGIN: &str = "https://p3-novel.byteimg.com";

/// Unescapes common JSON/HTML URL escapes (`\u002F`, `\/`, `\u0026`, `&amp;`).
pub(crate) fn clean_escaped_url(raw: &str) -> String {
    let trimmed = raw.trim();
    if !trimmed.contains('\\') && !trimmed.contains("&amp;") {
        return trimmed.to_string();
    }
    trimmed
        .replace("\\u002F", "/")
        .replace("\\u002f", "/")
        .replace("\\/", "/")
        .replace("\\u0026", "&")
        .replace("&amp;", "&")
}

/// Parses an HTTP(S) URL into `(scheme_lower, authority, path_only)` without external crates.
pub(crate) fn split_http_url(url: &str) -> Option<(&'static str, &str, &str)> {
    let (scheme, rest) = if let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| strip_ascii_prefix(url, "https://"))
    {
        ("https", rest)
    } else {
        let rest = url
            .strip_prefix("http://")
            .or_else(|| strip_ascii_prefix(url, "http://"))?;
        ("http", rest)
    };

    if rest.is_empty()
        || rest
            .bytes()
            .any(|b| b <= 0x20 || b == 0x7f || b == b'\\' || b == b'<' || b == b'>')
    {
        return None;
    }

    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..auth_end];
    if authority.is_empty() {
        return None;
    }
    let after_auth = &rest[auth_end..];
    let path_end = after_auth.find(['?', '#']).unwrap_or(after_auth.len());
    let path = &after_auth[..path_end];
    Some((scheme, authority, path))
}

fn strip_ascii_prefix<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    let head = s.get(..prefix.len())?;
    if head.eq_ignore_ascii_case(prefix) {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Extracts `(host_lower, optional_port)` from an authority, rejecting embedded credentials.
pub(crate) fn parse_authority(authority: &str) -> Option<(String, Option<&str>)> {
    if authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let (host_raw, port) = match authority.split_once(':') {
        Some((h, p)) => {
            if p.is_empty() || !p.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            (h, Some(p))
        }
        None => (authority, None),
    };
    let host = host_raw.to_ascii_lowercase();
    if host.is_empty()
        || host.starts_with('.')
        || host.ends_with('.')
        || host.contains("..")
        || !host
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'.')
    {
        return None;
    }
    Some((host, port))
}

/// Extracts the lowercased hostname from an `http://` or `https://` URL.
pub(crate) fn extract_url_host(url: &str) -> Option<String> {
    let (_, authority, _) = split_http_url(url)?;
    let (host, _) = parse_authority(authority)?;
    Some(host)
}

pub(crate) fn matches_host_or_subdomain(host: &str, domain: &str) -> bool {
    host == domain
        || (host.len() > domain.len() + 1
            && host.ends_with(domain)
            && host.as_bytes()[host.len() - domain.len() - 1] == b'.')
}

fn matches_strict_subdomain(host: &str, domain: &str) -> bool {
    host.len() > domain.len() + 1
        && host.ends_with(domain)
        && host.as_bytes()[host.len() - domain.len() - 1] == b'.'
}

/// Rewrites signed/HEIC ByteDance `/novel-pic/*` cover URLs on `*.fqnovelpic.com` or
/// `*.byteimg.com` to public JPEG variants (`https://p3-novel.byteimg.com/novel-pic/<id>~tplv-shrink:640:0.image`),
/// upgrades `http://` to `https://` for trusted cover hosts (`*.byteimg.com`, `*.fqnovelpic.com`,
/// `*.douyinpic.com`), and preserves other valid `http(s)` URLs verbatim.
pub fn normalize_cover_url(url: &str) -> String {
    let cleaned = clean_escaped_url(url);
    if cleaned.is_empty() {
        return String::new();
    }
    let Some((scheme, authority, path)) = split_http_url(&cleaned) else {
        return String::new();
    };
    let Some((host, _)) = parse_authority(authority) else {
        return String::new();
    };
    let is_novel_pic_host = matches_host_or_subdomain(&host, "fqnovelpic.com")
        || matches_host_or_subdomain(&host, "byteimg.com");
    let is_trusted_cover_host =
        is_novel_pic_host || matches_host_or_subdomain(&host, "douyinpic.com");

    if is_novel_pic_host && path.starts_with("/novel-pic/") {
        let before_tilde = path.split('~').next().unwrap_or(path);
        let mut base_path = before_tilde;
        for ext in [".heic", ".jpeg", ".jpg", ".png", ".webp"] {
            if base_path.len() > ext.len()
                && base_path[base_path.len() - ext.len()..].eq_ignore_ascii_case(ext)
            {
                base_path = &base_path[..base_path.len() - ext.len()];
                break;
            }
        }
        if base_path.len() > "/novel-pic/".len() {
            return format!("{PUBLIC_COVER_ORIGIN}{base_path}~tplv-shrink:640:0.image");
        }
    }

    if scheme == "http" && is_trusted_cover_host {
        return format!("https://{}", &cleaned["http://".len()..]);
    }
    cleaned
}

pub(crate) fn is_safe_cookie_value(val: &str) -> bool {
    !val.is_empty()
        && val
            .bytes()
            .all(|b| (0x21..=0x7e).contains(&b) && b != b';' && b != b',')
}

/// Sanitizes `Set-Cookie` (or semicolon-separated `Cookie`) headers into the safe Hongguo
/// identity cookie string.
///
/// ALWAYS strips `ttreq` (single-use token that breaks subsequent requests when persisted) and
/// retains only protocol identity cookies (`store-region`, `store-region-src`, `install_id`),
/// falling back to `store-region=cn-bj; store-region-src=did; install_id=<install_id>`.
pub fn sanitize_set_cookies(set_cookie_headers: &[String], install_id: &str) -> String {
    let mut store_region: Option<String> = None;
    let mut store_region_src: Option<String> = None;
    let mut cookie_install_id: Option<String> = None;

    for raw in set_cookie_headers {
        for segment in raw.split(';') {
            let trimmed = segment.trim();
            let Some((key_raw, val_raw)) = trimmed.split_once('=') else {
                continue;
            };
            let key = key_raw.trim();
            let val = val_raw.trim();
            if !is_safe_cookie_value(val) || key.eq_ignore_ascii_case("ttreq") {
                continue;
            }
            if key.eq_ignore_ascii_case("store-region") {
                store_region = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("store-region-src") {
                store_region_src = Some(val.to_string());
            } else if key.eq_ignore_ascii_case("install_id") {
                cookie_install_id = Some(val.to_string());
            }
        }
    }

    let iid = cookie_install_id.or_else(|| {
        let trimmed = install_id.trim();
        if is_safe_cookie_value(trimmed) {
            Some(trimmed.to_string())
        } else {
            None
        }
    });

    if store_region.is_none() && store_region_src.is_none() && iid.is_none() {
        return String::new();
    }

    let region = store_region.unwrap_or_else(|| "cn-bj".to_string());
    let region_src = store_region_src.unwrap_or_else(|| "did".to_string());

    let mut parts = Vec::with_capacity(3);
    parts.push(format!("store-region={region}"));
    parts.push(format!("store-region-src={region_src}"));
    if let Some(iid_val) = iid {
        parts.push(format!("install_id={iid_val}"));
    }
    parts.join("; ")
}

/// Generates an RFC 4122 version 4 UUID string using caller-provided randomness (zero WASI).
pub fn generate_uuid_v4(rng: &mut dyn FnMut(&mut [u8])) -> String {
    let mut bytes = [0u8; 16];
    rng(&mut bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let hex = crate::crypto::tt_encrypt::encode_hex_lower(&bytes);
    format!(
        "{}-{}-{}-{}-{}",
        &hex[0..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..32]
    )
}

/// Returns `true` when `url` is a valid `https://` URL (port 443 or omitted, no credentials)
/// pointing to one of the allowed Hongguo image CDN host suffixes declared in `plugin.json`
/// (`*.byteimg.com`, `*.fqnovelpic.com`, `*.douyinpic.com`).
pub fn is_allowed_cover_url(url: &str) -> bool {
    let Some((scheme, authority, _)) = split_http_url(url) else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    let Some((host, port)) = parse_authority(authority) else {
        return false;
    };
    if let Some(p) = port
        && p != "443"
    {
        return false;
    }
    matches_strict_subdomain(&host, "byteimg.com")
        || matches_strict_subdomain(&host, "fqnovelpic.com")
        || matches_strict_subdomain(&host, "douyinpic.com")
}

/// Returns `true` when `url` is a valid `https://` URL (port 443 or omitted, no credentials)
/// pointing to one of the allowed Hongguo VOD CDN host suffixes declared in `plugin.json`
/// (`*.qznovelvod.com`, `*.fqnovelvod.com`, `*.douyinvod.com`).
pub fn is_allowed_media_url(url: &str) -> bool {
    let Some((scheme, authority, _)) = split_http_url(url) else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    let Some((host, port)) = parse_authority(authority) else {
        return false;
    };
    if let Some(p) = port
        && p != "443"
    {
        return false;
    }
    matches_strict_subdomain(&host, "qznovelvod.com")
        || matches_strict_subdomain(&host, "fqnovelvod.com")
        || matches_strict_subdomain(&host, "douyinvod.com")
}

/// Validates that an API hostname or URL points to an allowlisted Hongguo API domain
/// (`*.fqnovel.com` or `*.snssdk.com`).
pub(crate) fn is_allowed_api_host(host: &str) -> bool {
    let Some((normalized, port)) = parse_authority(host) else {
        return false;
    };
    if port.is_some() {
        return false;
    }
    matches_strict_subdomain(&normalized, "fqnovel.com")
        || matches_strict_subdomain(&normalized, "snssdk.com")
}

/// Validates that a `fallback_api` URL is `https://` on an allowlisted API host.
pub(crate) fn is_allowed_fallback_api_url(url: &str) -> bool {
    let Some((scheme, authority, _)) = split_http_url(url) else {
        return false;
    };
    if scheme != "https" {
        return false;
    }
    let Some((host, port)) = parse_authority(authority) else {
        return false;
    };
    if let Some(p) = port
        && p != "443"
    {
        return false;
    }
    matches_strict_subdomain(&host, "fqnovel.com") || matches_strict_subdomain(&host, "snssdk.com")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_cover_url_rewrites_heic_and_preserves_other_https() {
        let signed_heic = "https://p3-reading-sign.fqnovelpic.com/novel-pic/d317065735fdf8c89fa43e5766d515a4~tplv-81nmtwyey9-superreso-aifit:400:0.heic?lk3s=ae45642e&x-expires=1801983640&x-signature=abc";
        assert_eq!(
            normalize_cover_url(signed_heic),
            "https://p3-novel.byteimg.com/novel-pic/d317065735fdf8c89fa43e5766d515a4~tplv-shrink:640:0.image"
        );

        let byteimg_png =
            "https://p6-novel.byteimg.com/novel-pic/59930ba5fc285e698119363af67f0b71.PNG?x=1";
        assert_eq!(
            normalize_cover_url(byteimg_png),
            "https://p3-novel.byteimg.com/novel-pic/59930ba5fc285e698119363af67f0b71~tplv-shrink:640:0.image"
        );

        // Escaped URL slashes and ampersands.
        let escaped = r"https:\/\/p6-novel.byteimg.com\/novel-pic\/abc123~tplv-shrink:300:0.image?a=1\u0026b=2";
        assert_eq!(
            normalize_cover_url(escaped),
            "https://p3-novel.byteimg.com/novel-pic/abc123~tplv-shrink:640:0.image"
        );

        // Non-/novel-pic/ byteimg banner URL is preserved verbatim, and HTTP is upgraded to HTTPS.
        let banner = "https://p11-novel-seo.byteimg.com/tos-cn-i-wu9im5hjhw/home/17cb1811364ca40499b124ac8515efdf.png~tplv-wu9im5hjhw-image.image";
        assert_eq!(normalize_cover_url(banner), banner);
        assert_eq!(
            normalize_cover_url(
                "http://p11-novel-seo.byteimg.com/tos-cn-i-wu9im5hjhw/home/banner.png"
            ),
            "https://p11-novel-seo.byteimg.com/tos-cn-i-wu9im5hjhw/home/banner.png"
        );
        assert_eq!(
            normalize_cover_url("HTTP://p26-sign.douyinpic.com/tos-cn-v-6fcc8e/thumb.jpeg"),
            "https://p26-sign.douyinpic.com/tos-cn-v-6fcc8e/thumb.jpeg"
        );

        // Non-ByteDance valid HTTPS URL is preserved.
        let external = "https://cdn.example.com/posters/123.jpg";
        assert_eq!(normalize_cover_url(external), external);

        // Empty or invalid scheme returns empty string.
        assert_eq!(normalize_cover_url(""), "");
        assert_eq!(normalize_cover_url("javascript:alert(1)"), "");
    }

    #[test]
    fn is_allowed_cover_url_enforces_https_and_image_cdn_suffixes() {
        assert!(is_allowed_cover_url(
            "https://p3-novel.byteimg.com/novel-pic/abc~tplv-shrink:640:0.image"
        ));
        assert!(is_allowed_cover_url(
            "https://p3-reading-sign.fqnovelpic.com:443/novel-pic/abc.jpeg"
        ));
        assert!(is_allowed_cover_url(
            "https://p26-sign.douyinpic.com/tos-cn-v-6fcc8e/thumb.jpeg"
        ));

        // Reject HTTP, bare apex, credentials, non-443 ports, and unknown hosts.
        assert!(!is_allowed_cover_url(
            "http://p3-novel.byteimg.com/novel-pic/abc.jpg"
        ));
        assert!(!is_allowed_cover_url(
            "https://byteimg.com/novel-pic/abc.jpg"
        ));
        assert!(!is_allowed_cover_url(
            "https://user:pass@p3-novel.byteimg.com/novel-pic/abc.jpg"
        ));
        assert!(!is_allowed_cover_url(
            "https://p3-novel.byteimg.com:8443/novel-pic/abc.jpg"
        ));
        assert!(!is_allowed_cover_url(
            "https://evil-byteimg.com/novel-pic/abc.jpg"
        ));
        assert!(!is_allowed_cover_url(
            "https://cdn.example.com/posters/123.jpg"
        ));
    }

    #[test]
    fn sanitize_set_cookies_always_strips_ttreq_and_applies_fallback() {
        let headers = vec![
            "ttreq=1$secret_single_use_token; Path=/; Domain=.fqnovel.com; HttpOnly".to_string(),
            "store-region=cn-sh; Path=/; Max-Age=86400".to_string(),
            "store-region-src=did; Path=/".to_string(),
            "install_id=3427596767624122; Path=/; Secure".to_string(),
            "TTREQ=UPPER_TOKEN; Path=/".to_string(),
        ];
        let out = sanitize_set_cookies(&headers, "9999999999");
        assert!(!out.to_ascii_lowercase().contains("ttreq"));
        assert_eq!(
            out,
            "store-region=cn-sh; store-region-src=did; install_id=3427596767624122"
        );

        // Only ttreq present -> fallback uses provided install_id and defaults.
        let only_ttreq = vec!["ttreq=1$abc; Path=/".to_string()];
        assert_eq!(
            sanitize_set_cookies(&only_ttreq, "3427596767624122"),
            "store-region=cn-bj; store-region-src=did; install_id=3427596767624122"
        );

        // Reject control characters / header injection attempts in cookie values.
        let injected = vec!["store-region=cn-bj\r\nX-Evil: 1; Path=/".to_string()];
        assert_eq!(
            sanitize_set_cookies(&injected, "3427596767624122"),
            "store-region=cn-bj; store-region-src=did; install_id=3427596767624122"
        );

        // Empty everything -> empty string.
        assert_eq!(sanitize_set_cookies(&[], ""), "");
    }

    #[test]
    fn generate_uuid_v4_formats_rfc4122_version_and_variant() {
        let mut seed: u8 = 0;
        let uuid = generate_uuid_v4(&mut |buf| {
            for b in buf.iter_mut() {
                *b = seed;
                seed = seed.wrapping_add(17);
            }
        });
        assert_eq!(uuid.len(), 36);
        let parts: Vec<&str> = uuid.split('-').collect();
        assert_eq!(parts.len(), 5);
        assert_eq!(parts[0].len(), 8);
        assert_eq!(parts[1].len(), 4);
        assert_eq!(parts[2].len(), 4);
        assert_eq!(parts[3].len(), 4);
        assert_eq!(parts[4].len(), 12);
        assert!(
            parts[2].starts_with('4'),
            "version nibble must be 4: {uuid}"
        );
        let variant_char = parts[3].chars().next().unwrap();
        assert!(
            matches!(variant_char, '8' | '9' | 'a' | 'b'),
            "variant nibble must be 8/9/a/b: {uuid}"
        );
    }

    #[test]
    fn is_allowed_media_url_enforces_https_and_vod_suffixes() {
        assert!(is_allowed_media_url(
            "https://v26-reading-videocdn302.qznovelvod.com/path/video.mp4?mime_type=video_mp4"
        ));
        assert!(is_allowed_media_url(
            "https://v5-reading-video-a.fqnovelvod.com:443/stream.mp4"
        ));
        assert!(is_allowed_media_url(
            "https://v3-dy.douyinvod.com/stream.mp4"
        ));

        // Reject HTTP, bare apex, credentials, non-443 ports, and unknown hosts.
        assert!(!is_allowed_media_url(
            "http://v26-reading-videocdn302.qznovelvod.com/path.mp4"
        ));
        assert!(!is_allowed_media_url("https://qznovelvod.com/path.mp4"));
        assert!(!is_allowed_media_url(
            "https://user:pass@v26-reading-videocdn302.qznovelvod.com/path.mp4"
        ));
        assert!(!is_allowed_media_url(
            "https://v26-reading-videocdn302.qznovelvod.com:8443/path.mp4"
        ));
        assert!(!is_allowed_media_url(
            "https://evil-qznovelvod.com/path.mp4"
        ));
        assert!(!is_allowed_media_url("https://127.0.0.1/video.mp4"));
    }
}
