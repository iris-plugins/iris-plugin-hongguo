// SPDX-License-Identifier: GPL-3.0-only
//! Pure-Rust HTTP request builders for Hongguo web SSR, v3 App catalog/search,
//! v5 mobile playback/detail, anonymous device registration, and timed danmaku.

use serde::Serialize;
use serde_json::json;

use crate::api::{
    APP_VERSION_CODE, APP_VERSION_CODE_NUM, APP_VERSION_NAME, CHROME_UA, DeviceProfile,
    FALLBACK_VIDEO_UA, HttpRequestSpec, MAX_PLAYER_V5_BATCH, V5_PLAYBACK_UA, device_profile_by_id,
    generate_uuid_v4, is_allowed_api_host, sanitize_set_cookies,
};
use crate::crypto::encode_query_pairs;
use crate::crypto::sign_danmaku::sign_danmaku_request;
use crate::crypto::sign_player::sign_player_headers;
use crate::crypto::sign_v3::sign_v3_request;
use crate::crypto::sign_v5::sign_playback_v5;
use crate::crypto::tt_encrypt::{
    encode_hex_lower, gzip_compress, md5_upper_hex, tt_encrypt_device_register,
};
use crate::crypto::url_encode_query_component;
use crate::state::{CategorySlug, ChartSlug, DeviceSession, FeedCursor};

const SITE_ORIGIN: &str = "https://hongguoduanju.com";
const DEVICE_REGISTER_PATH: &str = "/service/2/device_register/?tt_data=a&cronet_version=8d40f833_2026-03-03&ttnet_version=4.2.243.31-douyin&use_store_region_cookie=1";
const APP_RANK_URL: &str =
    "https://api5-normal-sinfonlineb.fqnovel.com/reading/bookapi/bookmall/cell/change/v";
const APP_CATEGORY_URL: &str =
    "https://api5-normal-sinfonlineb.fqnovel.com/reading/distribution/category/landpage/v/";
const APP_SEARCH_URL: &str =
    "https://api5-normal-sinfonlinea.fqnovel.com/reading/bookapi/search/tab/v";
const DANMAKU_HOST: &str = "https://api5-normal-sinfonlineb.fqnovel.com";

/// Chart selector tuple `(selected_items, sub_selected_items)` for `cell/change/v`.
pub(crate) const fn chart_selector_pair(chart: ChartSlug) -> (&'static str, &'static str) {
    match chart {
        ChartSlug::RecommendDrama => ("all", "ranklist_hot_sc"),
        ChartSlug::HotDrama => ("all", "ranklist_hot_play_sc"),
        ChartSlug::NewDrama => ("all", "ranklist_new_rank_sc"),
        ChartSlug::HotSearchDrama => ("all", "ranklist_hot_search_sc"),
        ChartSlug::MustWatchDrama => ("all", "ranklist_must_watch"),
        ChartSlug::SeriesAlbum => ("series_album", "series_album_hot_sc"),
        ChartSlug::HotRealDrama => ("human", "human_hot_play"),
        ChartSlug::HotComicDrama => ("comic_series_rank", "comic_series_hot_play"),
        ChartSlug::HotAiDrama => ("ai_playlet", "ai_playlet_hot_play"),
    }
}

/// Category tuple `(req_scene, genre)` for `category/landpage/v/`.
const fn category_request_pair(category: CategorySlug) -> (&'static str, &'static str) {
    match category {
        CategorySlug::RealDrama => ("default", "short_play"),
        CategorySlug::ComicDrama => ("comic_series", "comic_series"),
        CategorySlug::AiDrama => ("ai_series", "ai_series"),
    }
}

fn push_header(headers: &mut Vec<(String, String)>, name: &str, value: impl Into<String>) {
    let val = value.into();
    if let Some((_, existing)) = headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
    {
        *existing = val;
    } else {
        headers.push((name.to_string(), val));
    }
}

fn merge_headers(headers: &mut Vec<(String, String)>, extra: Vec<(String, String)>) {
    for (k, v) in extra {
        push_header(headers, &k, v);
    }
}

fn attach_device_cookie(headers: &mut Vec<(String, String)>, device: &DeviceSession) {
    let cookie = if device.cookie.trim().is_empty() {
        sanitize_set_cookies(&[], &device.install_id)
    } else {
        sanitize_set_cookies(std::slice::from_ref(&device.cookie), &device.install_id)
    };
    if !cookie.is_empty() {
        push_header(headers, "Cookie", cookie);
    }
}

fn web_html_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".to_string(), CHROME_UA.to_string()),
        (
            "Accept".to_string(),
            "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8".to_string(),
        ),
        ("Accept-Language".to_string(), "zh-CN,zh;q=0.9".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("Referer".to_string(), format!("{SITE_ORIGIN}/")),
    ]
}

/// Appends standard v3 `DEVICE` query parameters matching `app-source.js`.
fn append_v3_device_query(
    pairs: &mut Vec<(String, String)>,
    device: &DeviceSession,
    version_code: &str,
    version_name: &str,
) {
    let profile = device_profile_by_id(&device.profile_id);
    let fixed: [(&str, &str); 23] = [
        ("ac", "wifi"),
        ("channel", "update_64"),
        ("aid", "8662"),
        ("app_name", "novelread"),
        ("version_code", version_code),
        ("version_name", version_name),
        ("device_platform", "android"),
        ("os", "android"),
        ("ssmix", "a"),
        ("device_type", profile.model),
        ("device_brand", profile.brand),
        ("language", "zh"),
        ("os_api", profile.os_api),
        ("os_version", profile.os_version),
        ("manifest_version_code", version_code),
        ("resolution", profile.resolution_star),
        ("dpi", profile.dpi),
        ("update_version_code", version_code),
        ("host_abi", "arm64-v8a"),
        ("dragon_device_type", "phone"),
        ("pv_player", version_code),
        ("compliance_status", "0"),
        ("need_personal_recommend", "1"),
    ];
    for (k, v) in fixed {
        pairs.push((k.to_string(), v.to_string()));
    }
    pairs.push(("player_so_load".to_string(), "1".to_string()));
    pairs.push(("is_android_pad_screen".to_string(), "0".to_string()));
    pairs.push(("iid".to_string(), device.install_id.clone()));
    pairs.push(("device_id".to_string(), device.device_id.clone()));
    if !device.cdid.trim().is_empty() {
        pairs.push(("cdid".to_string(), device.cdid.clone()));
    }
}

fn is_valid_numeric_id(s: &str) -> bool {
    let trimmed = s.trim();
    !trimmed.is_empty()
        && trimmed.len() <= 30
        && trimmed.bytes().all(|b| b.is_ascii_digit())
        && trimmed.bytes().any(|b| b != b'0')
}

pub(crate) fn is_valid_theme_id(theme_id: &str) -> bool {
    let Some(digits) = theme_id.strip_prefix("cate_") else {
        return false;
    };
    !digits.is_empty() && digits.len() <= 8 && digits.bytes().all(|b| b.is_ascii_digit())
}

#[derive(Serialize)]
struct DeviceRegisterCustom<'a> {
    account_region_src: &'a str,
    account_region: &'a str,
    host_bit: u32,
    dragon_device_type: &'a str,
}

#[derive(Serialize)]
struct DeviceRegisterHeader<'a> {
    display_name: &'a str,
    update_version_code: u32,
    manifest_version_code: u32,
    app_version_minor: &'a str,
    aid: u32,
    channel: &'a str,
    package: &'a str,
    app_version: &'a str,
    version_code: u32,
    sdk_version: &'a str,
    sdk_target_version: u32,
    git_hash: &'a str,
    os: &'a str,
    os_version: &'a str,
    os_api: u32,
    device_model: &'a str,
    device_brand: &'a str,
    device_manufacturer: &'a str,
    cpu_abi: &'a str,
    release_build: &'a str,
    density_dpi: u32,
    display_density: &'a str,
    resolution: &'a str,
    language: &'a str,
    timezone: i32,
    access: &'a str,
    not_request_sender: u32,
    carrier: &'a str,
    mcc_mnc: &'a str,
    rom: &'a str,
    rom_version: &'a str,
    cdid: &'a str,
    sig_hash: &'a str,
    openudid: &'a str,
    clientudid: &'a str,
    ipv6_list: [&'a str; 0],
    region: &'a str,
    tz_name: &'a str,
    tz_offset: i32,
    sim_region: &'a str,
    sim_serial_number: [&'a str; 0],
    oaid_may_support: bool,
    req_id: &'a str,
    device_platform: &'a str,
    custom: DeviceRegisterCustom<'a>,
    pre_installed_channel: &'a str,
    apk_first_install_time: u64,
    is_system_app: u32,
    sdk_flavor: &'a str,
    guest_mode: u32,
}

#[derive(Serialize)]
struct DeviceRegisterPayload<'a> {
    magic_tag: &'a str,
    header: DeviceRegisterHeader<'a>,
    _gen_time: u64,
}

/// Builds the encrypted `POST /service/2/device_register/` request for anonymous device bootstrap
/// against an allowlisted registration `host` and Android [`DeviceProfile`].
///
/// Returns `(HttpRequestSpec, cdid)` so the caller persists `cdid` and `profile.id` alongside the
/// server-issued `device_id` and `install_id`.
pub fn build_device_register_request(
    host: &str,
    profile: &DeviceProfile,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<(HttpRequestSpec, String), String> {
    let clean_host = host.trim().to_ascii_lowercase();
    if !is_allowed_api_host(&clean_host) {
        return Err(format!("disallowed device_register host: {host}"));
    }
    let cdid = generate_uuid_v4(rng);
    let mut openudid_raw = [0u8; 8];
    rng(&mut openudid_raw);
    let openudid = encode_hex_lower(&openudid_raw);
    let clientudid = generate_uuid_v4(rng);
    let req_id = generate_uuid_v4(rng);
    let os_api: u32 = profile.os_api.parse().unwrap_or(35);
    let density_dpi: u32 = profile.dpi.parse().unwrap_or(480);

    let payload = DeviceRegisterPayload {
        magic_tag: "ss_app_log",
        header: DeviceRegisterHeader {
            display_name: "红果免费短剧",
            update_version_code: APP_VERSION_CODE_NUM,
            manifest_version_code: APP_VERSION_CODE_NUM,
            app_version_minor: APP_VERSION_NAME,
            aid: 8662,
            channel: "update_64",
            package: "com.phoenix.read",
            app_version: APP_VERSION_NAME,
            version_code: APP_VERSION_CODE_NUM,
            sdk_version: "3.7.0-rc.34-fanqie-xiaoshuo",
            sdk_target_version: 29,
            git_hash: "3a88f4e",
            os: "Android",
            os_version: profile.os_version,
            os_api,
            device_model: profile.model,
            device_brand: profile.brand,
            device_manufacturer: profile.manufacturer,
            cpu_abi: "arm64-v8a",
            release_build: "b5e187f",
            density_dpi,
            display_density: "mdpi",
            resolution: profile.resolution_x,
            language: "zh",
            timezone: 8,
            access: "wifi",
            not_request_sender: 0,
            carrier: "CHINA MOBILE",
            mcc_mnc: "46000",
            rom: profile.rom,
            rom_version: profile.rom_version,
            cdid: &cdid,
            sig_hash: "56a962410c494bbaf0b58dba20cae56f",
            openudid: &openudid,
            clientudid: &clientudid,
            ipv6_list: [],
            region: "CN",
            tz_name: "Asia/Shanghai",
            tz_offset: 28800,
            sim_region: "cn",
            sim_serial_number: [],
            oaid_may_support: false,
            req_id: &req_id,
            device_platform: "android",
            custom: DeviceRegisterCustom {
                account_region_src: "fallback",
                account_region: "cn",
                host_bit: 64,
                dragon_device_type: "phone",
            },
            pre_installed_channel: "",
            apk_first_install_time: now_ms,
            is_system_app: 0,
            sdk_flavor: "china",
            guest_mode: 0,
        },
        _gen_time: now_ms,
    };

    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize device_register payload: {e}"))?;
    let mut random_salt = [0u8; 32];
    rng(&mut random_salt);
    let body = tt_encrypt_device_register(&json_bytes, &random_salt)?;
    let stub = md5_upper_hex(&body);

    let headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        (
            "Content-Type".to_string(),
            "application/octet-stream;tt-data=a".to_string(),
        ),
        ("log-encode-type".to_string(), "gzip".to_string()),
        ("x-ss-dp".to_string(), "8662".to_string()),
        ("x-ss-req-ticket".to_string(), now_ms.to_string()),
        (
            "x-vc-bdturing-sdk-version".to_string(),
            "4.0.3.cn".to_string(),
        ),
        ("lc".to_string(), "101".to_string()),
        ("sdk-version".to_string(), "2".to_string()),
        ("passport-sdk-version".to_string(), "5051452".to_string()),
        (
            "x-neptune".to_string(),
            "-8|50:51:59:30:40:47:49:39".to_string(),
        ),
        ("x-ss-stub".to_string(), stub),
    ];

    Ok((
        HttpRequestSpec {
            url: format!("https://{clean_host}{DEVICE_REGISTER_PATH}"),
            method: "POST",
            headers,
            body: Some(body),
        },
        cdid,
    ))
}

/// Builds the unsigned SSR home page request (`GET https://hongguoduanju.com/`).
pub fn build_web_home_request() -> HttpRequestSpec {
    HttpRequestSpec {
        url: format!("{SITE_ORIGIN}/"),
        method: "GET",
        headers: web_html_headers(),
        body: None,
    }
}

/// Builds the unsigned SSR hot-ranking request (`GET https://hongguoduanju.com/rank/{slug}`).
pub fn build_web_rank_request(chart: ChartSlug, page: u32) -> HttpRequestSpec {
    let pg = page.clamp(1, 50);
    let slug = chart.web_slug();
    let url = if pg <= 1 {
        format!("{SITE_ORIGIN}/rank/{slug}")
    } else {
        format!("{SITE_ORIGIN}/rank/{slug}?page={pg}")
    };
    HttpRequestSpec {
        url,
        method: "GET",
        headers: web_html_headers(),
        body: None,
    }
}

/// Builds the unsigned SSR category request (`GET https://hongguoduanju.com/category/{slug}`).
pub fn build_web_category_request(category: CategorySlug, page: u32) -> HttpRequestSpec {
    let pg = page.clamp(1, 50);
    let url = if pg <= 1 {
        format!("{SITE_ORIGIN}/category/{}", category.as_str())
    } else {
        format!("{SITE_ORIGIN}/category/{}?page={pg}", category.as_str())
    };
    HttpRequestSpec {
        url,
        method: "GET",
        headers: web_html_headers(),
        body: None,
    }
}

/// Builds a v3-signed App hot-ranking request (`GET /reading/bookapi/bookmall/cell/change/v`).
pub fn build_app_rank_request(
    device: &DeviceSession,
    chart: ChartSlug,
    cursor: &FeedCursor,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> HttpRequestSpec {
    let (selected_items, sub_selected_items) = chart_selector_pair(chart);
    let is_first_page = cursor.page <= 1 && cursor.offset == 0 && cursor.session_id.is_empty();

    let mut pairs = vec![
        (
            "tab_type".to_string(),
            if is_first_page { "26" } else { "18" }.to_string(),
        ),
        ("client_req_type".to_string(), "2".to_string()),
        ("client_template".to_string(), "2".to_string()),
        ("background_selected_items".to_string(), String::new()),
        ("category_id".to_string(), "0".to_string()),
        ("limit".to_string(), "20".to_string()),
        ("cell_sub_id".to_string(), "0".to_string()),
        ("gender".to_string(), "2".to_string()),
        ("cell_id".to_string(), "7470092475068071998".to_string()),
        ("selected_items".to_string(), selected_items.to_string()),
        (
            "sub_selected_items".to_string(),
            sub_selected_items.to_string(),
        ),
        ("panel_selected_items".to_string(), String::new()),
        ("offset".to_string(), cursor.offset.to_string()),
        ("session_id".to_string(), cursor.session_id.clone()),
        ("filter_ids".to_string(), String::new()),
        (
            "unlimited_selector_change_type".to_string(),
            "0".to_string(),
        ),
    ];
    append_v3_device_query(&mut pairs, device, "73532", "7.3.5.32");

    let signed = sign_v3_request(APP_RANK_URL, &pairs, None, now_ms, rng);
    let profile = device_profile_by_id(&device.profile_id);
    let mut headers = vec![
        ("User-Agent".to_string(), profile.cronet_ua("73532")),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("x-ss-dp".to_string(), "8662".to_string()),
        ("x-tt-store-region".to_string(), "cn".to_string()),
        ("x-tt-store-region-src".to_string(), "did".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);
    attach_device_cookie(&mut headers, device);

    HttpRequestSpec {
        url: signed.url,
        method: "GET",
        headers,
        body: None,
    }
}

/// Builds a v3-signed App category/theme browse request
/// (`POST /reading/distribution/category/landpage/v/`).
pub fn build_app_category_request(
    device: &DeviceSession,
    category: CategorySlug,
    theme_id: Option<&str>,
    cursor: &FeedCursor,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    let theme_list: Vec<&str> = match theme_id.map(str::trim).filter(|s| !s.is_empty()) {
        Some(tid) => {
            if !is_valid_theme_id(tid) {
                return Err(format!("invalid category theme_id: {tid}"));
            }
            vec![tid]
        }
        None => Vec::new(),
    };

    let (req_scene, genre) = category_request_pair(category);
    let is_first_page = cursor.page <= 1 && cursor.offset == 0 && cursor.session_id.is_empty();

    let payload = json!({
        "filter_ids": "",
        "req_scene": req_scene,
        "offset": cursor.offset,
        "need_selector_panel": is_first_page,
        "limit": 15,
        "select_items": {
            "genre": [genre],
            "sort": ["hot_score"],
            "category_dim_theme": theme_list,
            "category_dim_role": [],
            "category_dim_epoch": [],
            "gender": [],
            "online_time": [],
            "creation_status": []
        },
        "session_id": cursor.session_id,
        "req_type": if is_first_page { "default" } else { "only_content" },
        "client_req_type": 3
    });
    let body = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize category landpage body: {e}"))?;

    let mut pairs = Vec::with_capacity(28);
    append_v3_device_query(&mut pairs, device, "73532", "7.3.5.32");

    let signed = sign_v3_request(APP_CATEGORY_URL, &pairs, Some(&body), now_ms, rng);
    let profile = device_profile_by_id(&device.profile_id);
    let mut headers = vec![
        ("User-Agent".to_string(), profile.cronet_ua("73532")),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("x-ss-dp".to_string(), "8662".to_string()),
        ("x-tt-store-region".to_string(), "cn".to_string()),
        ("x-tt-store-region-src".to_string(), "did".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);
    attach_device_cookie(&mut headers, device);

    Ok(HttpRequestSpec {
        url: signed.url,
        method: "POST",
        headers,
        body: Some(body),
    })
}

/// Builds a v3-signed App search request (`GET /reading/bookapi/search/tab/v`, `7.3.9.32`, `tab_type=29`).
pub fn build_app_search_request(
    device: &DeviceSession,
    query: &str,
    cursor: &FeedCursor,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> HttpRequestSpec {
    let kw: String = query.trim().chars().take(80).collect();
    let mut pairs = Vec::with_capacity(42);
    append_v3_device_query(&mut pairs, device, "73932", "7.3.9.32");

    pairs.push(("query".to_string(), kw));
    pairs.push(("count".to_string(), "20".to_string()));
    pairs.push(("tab_type".to_string(), "29".to_string()));
    pairs.push(("bookshelf_search_plan".to_string(), "4".to_string()));
    pairs.push(("search_source".to_string(), "1".to_string()));
    pairs.push(("tab_name".to_string(), "feed".to_string()));
    pairs.push(("bookstore_tab".to_string(), "16".to_string()));
    pairs.push(("use_correct".to_string(), "true".to_string()));
    pairs.push(("user_is_login".to_string(), "0".to_string()));
    if !cursor.search_id.is_empty() {
        pairs.push(("search_id".to_string(), cursor.search_id.clone()));
    }
    if !cursor.passback.is_empty() {
        pairs.push(("passback".to_string(), cursor.passback.clone()));
    }
    let offset = if cursor.offset > 0 || !cursor.search_id.is_empty() || !cursor.passback.is_empty()
    {
        cursor.offset
    } else {
        (cursor.page.saturating_sub(1) as u64) * 20
    };
    pairs.push(("offset".to_string(), offset.to_string()));

    let signed = sign_v3_request(APP_SEARCH_URL, &pairs, None, now_ms, rng);
    let profile = device_profile_by_id(&device.profile_id);
    let mut headers = vec![
        ("User-Agent".to_string(), profile.simple_ua("73932")),
        (
            "Accept".to_string(),
            "application/json; charset=utf-8,application/x-protobuf".to_string(),
        ),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("x-tt-request-tag".to_string(), "t=0;n=0".to_string()),
        ("passport-sdk-version".to_string(), "50561".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);
    attach_device_cookie(&mut headers, device);

    HttpRequestSpec {
        url: signed.url,
        method: "GET",
        headers,
        body: None,
    }
}

/// Builds an Argus 551 + Ladon signed `POST /novel/player/video_detail/v1/` (`7.4.9.32`) request
/// to fetch the complete episode catalog and social counts for `series_id`.
pub fn build_video_detail_request(
    device: &DeviceSession,
    host: &str,
    series_id: &str,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    let sid = series_id.trim();
    if !is_valid_numeric_id(sid) {
        return Err(format!("invalid numeric series_id: {series_id}"));
    }
    let clean_host = host.trim().to_ascii_lowercase();
    if !is_allowed_api_host(&clean_host) {
        return Err(format!("disallowed detail host: {host}"));
    }

    let profile = device_profile_by_id(&device.profile_id);
    let payload = json!({
        "biz_param": {
            "caller_scene": "single_col",
            "source": 4,
            "video_id_type": 1
        },
        "series_id": sid
    });
    let body = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize video_detail payload: {e}"))?;

    let ts = (now_ms / 1000) as u32;
    let query_pairs = vec![
        ("aid".to_string(), "8662".to_string()),
        ("app_name".to_string(), "dragon_app".to_string()),
        ("version_code".to_string(), APP_VERSION_CODE.to_string()),
        ("version_name".to_string(), APP_VERSION_NAME.to_string()),
        ("channel".to_string(), profile.channel.to_string()),
        ("device_platform".to_string(), "android".to_string()),
        ("os".to_string(), "android".to_string()),
        ("device_type".to_string(), profile.model.to_string()),
        ("device_brand".to_string(), profile.brand.to_string()),
        ("os_version".to_string(), profile.os_version.to_string()),
        ("iid".to_string(), device.install_id.clone()),
        ("cdid".to_string(), device.cdid.clone()),
        ("device_id".to_string(), device.device_id.clone()),
        ("ts".to_string(), ts.to_string()),
        ("_rticket".to_string(), now_ms.to_string()),
    ];
    let query = encode_query_pairs(&query_pairs);
    let sig_headers = sign_player_headers(&query, Some(&body), ts, rng);

    let mut headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        (
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ),
        ("sdk-version".to_string(), "2".to_string()),
        ("x-xs-from-web".to_string(), "0".to_string()),
        ("passport-sdk-version".to_string(), "5051452".to_string()),
        ("x-ss-dp".to_string(), "8662".to_string()),
    ];
    merge_headers(&mut headers, sig_headers);

    Ok(HttpRequestSpec {
        url: format!("https://{clean_host}/novel/player/video_detail/v1/?{query}"),
        method: "POST",
        headers,
        body: Some(body),
    })
}

/// Builds a real-device v5-signed gzipped `POST /novel/player/multi_video_detail/preload/v1`
/// fallback request to fetch the complete episode catalog for `series_id`.
pub fn build_detail_preload_request(
    device: &DeviceSession,
    host: &str,
    series_id: &str,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    let sid = series_id.trim();
    if !is_valid_numeric_id(sid) {
        return Err(format!("invalid numeric series_id: {series_id}"));
    }
    let clean_host = host.trim().to_ascii_lowercase();
    if !is_allowed_api_host(&clean_host) {
        return Err(format!("disallowed detail host: {host}"));
    }

    let profile = device_profile_by_id(&device.profile_id);
    let payload = json!({
        "biz_param": {
            "detail_page_version": 0,
            "device_level": 1,
            "disable_digg_stat": false,
            "disable_video_relate_book": false,
            "need_all_video_definition": true,
            "need_mp4_align": false,
            "use_os_player": false,
            "use_server_dns": false,
            "video_platform": 1024
        },
        "series_id": sid,
        "dr_scene": "preload"
    });
    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize detail preload payload: {e}"))?;
    let body = gzip_compress(&json_bytes)?;

    let query_pairs = vec![
        ("aid".to_string(), "8662".to_string()),
        ("app_name".to_string(), "novelread".to_string()),
        ("version_code".to_string(), APP_VERSION_CODE.to_string()),
        ("version_name".to_string(), APP_VERSION_NAME.to_string()),
        ("channel".to_string(), profile.channel.to_string()),
        ("device_platform".to_string(), "android".to_string()),
        ("device_type".to_string(), profile.model.to_string()),
        ("device_brand".to_string(), profile.brand.to_string()),
        ("os_version".to_string(), profile.os_version.to_string()),
        (
            "update_version_code".to_string(),
            APP_VERSION_CODE.to_string(),
        ),
        ("iid".to_string(), device.install_id.clone()),
        ("cdid".to_string(), device.cdid.clone()),
        ("device_id".to_string(), device.device_id.clone()),
    ];

    let base_url = format!("https://{clean_host}/novel/player/multi_video_detail/preload/v1");
    let signed = sign_playback_v5(&base_url, &query_pairs, Some(&body), now_ms, rng);

    let mut headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("Content-Encoding".to_string(), "gzip".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);
    attach_device_cookie(&mut headers, device);

    Ok(HttpRequestSpec {
        url: signed.url,
        method: "POST",
        headers,
        body: Some(body),
    })
}

/// Builds an Argus 551 + Ladon signed `GET /reading/bookapi/video_tab/multi_video_model/v1/`
/// secondary playback resolution request (`7.4.9.32`, `body = None`).
pub fn build_video_tab_request(
    device: &DeviceSession,
    host: &str,
    vid: &str,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> HttpRequestSpec {
    let clean_host = host.trim().to_ascii_lowercase();
    let profile = device_profile_by_id(&device.profile_id);
    let ts = (now_ms / 1000) as u32;
    let query_pairs = vec![
        ("aid".to_string(), "8662".to_string()),
        ("app_name".to_string(), "novelread".to_string()),
        ("version_code".to_string(), APP_VERSION_CODE.to_string()),
        ("version_name".to_string(), APP_VERSION_NAME.to_string()),
        ("channel".to_string(), profile.channel.to_string()),
        ("device_platform".to_string(), "android".to_string()),
        ("os".to_string(), "android".to_string()),
        ("device_type".to_string(), profile.model.to_string()),
        ("device_brand".to_string(), profile.brand.to_string()),
        ("os_version".to_string(), profile.os_version.to_string()),
        (
            "update_version_code".to_string(),
            APP_VERSION_CODE.to_string(),
        ),
        (
            "manifest_version_code".to_string(),
            APP_VERSION_CODE.to_string(),
        ),
        ("pv_player".to_string(), APP_VERSION_CODE.to_string()),
        ("iid".to_string(), device.install_id.clone()),
        ("cdid".to_string(), device.cdid.clone()),
        ("device_id".to_string(), device.device_id.clone()),
        ("video_id".to_string(), vid.trim().to_string()),
        ("video_id_type".to_string(), "0".to_string()),
        ("device_level".to_string(), "1".to_string()),
        ("need_all_video_definition".to_string(), "1".to_string()),
        ("need_mp4_align".to_string(), "0".to_string()),
        ("use_os_player".to_string(), "0".to_string()),
        ("video_platform".to_string(), "1024".to_string()),
        ("source".to_string(), "0".to_string()),
        ("from_video_id".to_string(), String::new()),
        ("ts".to_string(), ts.to_string()),
        ("_rticket".to_string(), now_ms.to_string()),
    ];

    let query = encode_query_pairs(&query_pairs);
    let sig_headers = sign_player_headers(&query, None, ts, rng);

    let mut headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        (
            "Accept".to_string(),
            "application/json; charset=utf-8,application/x-protobuf".to_string(),
        ),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("sdk-version".to_string(), "2".to_string()),
        ("x-xs-from-web".to_string(), "0".to_string()),
        ("passport-sdk-version".to_string(), "5051452".to_string()),
        ("x-ss-dp".to_string(), "8662".to_string()),
    ];
    merge_headers(&mut headers, sig_headers);

    HttpRequestSpec {
        url: format!(
            "https://{clean_host}/reading/bookapi/video_tab/multi_video_model/v1/?{query}"
        ),
        method: "GET",
        headers,
        body: None,
    }
}

/// Builds a real-device v5-signed gzipped `POST /novel/player/multi_video_model/player/v1`
/// primary batch playback resolution request (`7.4.9.32`, up to [`MAX_PLAYER_V5_BATCH`] `vid`s
/// per round-trip, `device_level = 1` for HEVC/H.264 streams).
pub fn build_player_v5_request(
    device: &DeviceSession,
    host: &str,
    vids: &[&str],
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> Result<HttpRequestSpec, String> {
    let mut clean_vids: Vec<&str> = Vec::with_capacity(vids.len().min(MAX_PLAYER_V5_BATCH));
    for raw in vids {
        let v = raw.trim();
        if !is_valid_numeric_id(v) {
            return Err(format!("invalid numeric vid: {raw}"));
        }
        if !clean_vids.contains(&v) {
            clean_vids.push(v);
            if clean_vids.len() >= MAX_PLAYER_V5_BATCH {
                break;
            }
        }
    }
    if clean_vids.is_empty() {
        return Err("player_v5 batch requires at least one valid vid".to_string());
    }
    let clean_host = host.trim().to_ascii_lowercase();
    if !is_allowed_api_host(&clean_host) {
        return Err(format!("disallowed playback host: {host}"));
    }

    let profile = device_profile_by_id(&device.profile_id);
    let payload = json!({
        "biz_param": {
            "detail_page_version": 0,
            "device_level": 1,
            "disable_digg_stat": false,
            "disable_video_relate_book": false,
            "need_all_video_definition": true,
            "need_mp4_align": false,
            "use_os_player": false,
            "use_server_dns": false,
            "video_platform": 1024
        },
        "mixed_video_id_map": {
            "1004": clean_vids
        },
        "dr_scene": "player"
    });
    let json_bytes = serde_json::to_vec(&payload)
        .map_err(|e| format!("failed to serialize player_v5 payload: {e}"))?;
    let body = gzip_compress(&json_bytes)?;

    let query_pairs = vec![
        ("device_platform".to_string(), "android".to_string()),
        ("os".to_string(), "android".to_string()),
        ("ssmix".to_string(), "a".to_string()),
        ("_rticket".to_string(), String::new()),
        ("cdid".to_string(), device.cdid.clone()),
        ("channel".to_string(), profile.channel.to_string()),
        ("aid".to_string(), "8662".to_string()),
        ("app_name".to_string(), "novelread".to_string()),
        ("version_code".to_string(), APP_VERSION_CODE.to_string()),
        ("version_name".to_string(), APP_VERSION_NAME.to_string()),
        (
            "manifest_version_code".to_string(),
            APP_VERSION_CODE.to_string(),
        ),
        (
            "update_version_code".to_string(),
            APP_VERSION_CODE.to_string(),
        ),
        (
            "resolution".to_string(),
            profile.resolution_star.to_string(),
        ),
        ("dpi".to_string(), profile.dpi.to_string()),
        ("device_type".to_string(), profile.model.to_string()),
        ("device_brand".to_string(), profile.brand.to_string()),
        ("language".to_string(), "zh".to_string()),
        ("os_api".to_string(), profile.os_api.to_string()),
        ("os_version".to_string(), profile.os_version.to_string()),
        ("ac".to_string(), "wifi".to_string()),
        ("host_abi".to_string(), "arm64-v8a".to_string()),
        ("dragon_device_type".to_string(), "phone".to_string()),
        ("pv_player".to_string(), APP_VERSION_CODE.to_string()),
        ("compliance_status".to_string(), "0".to_string()),
        ("need_personal_recommend".to_string(), "1".to_string()),
        ("player_so_load".to_string(), "1".to_string()),
        ("is_android_pad_screen".to_string(), "0".to_string()),
        ("iid".to_string(), device.install_id.clone()),
        ("device_id".to_string(), device.device_id.clone()),
    ];

    let base_url = format!("https://{clean_host}/novel/player/multi_video_model/player/v1");
    let signed = sign_playback_v5(&base_url, &query_pairs, Some(&body), now_ms, rng);

    let mut headers = vec![
        (
            "User-Agent".to_string(),
            profile.cronet_ua(APP_VERSION_CODE),
        ),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("Content-Encoding".to_string(), "gzip".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);

    Ok(HttpRequestSpec {
        url: signed.url,
        method: "POST",
        headers,
        body: Some(body),
    })
}

/// Builds the `GET` request for a `fallback_api` URL returned when `video_list` is empty.
pub fn build_fallback_play_request(fallback_url: &str) -> HttpRequestSpec {
    HttpRequestSpec {
        url: fallback_url.trim().to_string(),
        method: "GET",
        headers: vec![
            ("User-Agent".to_string(), FALLBACK_VIDEO_UA.to_string()),
            ("Accept".to_string(), "application/json".to_string()),
            ("Accept-Encoding".to_string(), "identity".to_string()),
        ],
        body: None,
    }
}

/// Builds a signed danmaku fetch request (`POST /novel/commentapi/comment/list/{vid}/v1/`).
///
/// `series_id` is sent as `business_param.book_id` and `vid` as `group_id` (both are required
/// by the upstream danmaku endpoint; an empty `book_id` is rejected with `code: 103001`).
pub fn build_danmaku_request(
    device: &DeviceSession,
    series_id: &str,
    vid: &str,
    cursor_offset_ms: u64,
    now_ms: u64,
    rng: &mut dyn FnMut(&mut [u8]),
) -> HttpRequestSpec {
    let clean_series_id = series_id.trim();
    let clean_vid = vid.trim();
    let mut nonce = [0u8; 11];
    rng(&mut nonce);

    let signed = sign_danmaku_request(
        clean_vid,
        &device.device_id,
        &device.install_id,
        now_ms,
        &nonce,
    );
    let encoded_vid = url_encode_query_component(clean_vid);
    let url = format!(
        "{DANMAKU_HOST}/novel/commentapi/comment/list/{encoded_vid}/v1/?{}",
        signed.raw_query
    );

    let payload = json!({
        "comment_source": 601,
        "server_channel": 1000,
        "group_id": clean_vid,
        "group_type": 30,
        "comment_type": 20,
        "sort": 1,
        "count": 90,
        "cursor": "",
        "aid": 8662,
        "compliance_status": 0,
        "business_param": {
            "book_id": clean_series_id,
            "start_offset_time": cursor_offset_ms,
            "playlet_item_duration": 3_600_000,
            "need_danmaku_guide_type": [1, 3, 4, 2]
        }
    });
    let body = serde_json::to_vec(&payload).expect("danmaku JSON serialization cannot fail");

    let profile = device_profile_by_id(&device.profile_id);
    let mut headers = vec![
        ("User-Agent".to_string(), profile.cronet_ua("73532")),
        ("Accept".to_string(), "application/json".to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
        ("X-XS-From-Web".to_string(), "0".to_string()),
        ("Sdk-Version".to_string(), "2".to_string()),
        (
            "Content-Type".to_string(),
            "application/json; charset=utf-8".to_string(),
        ),
        ("Comment-Source".to_string(), "601".to_string()),
        ("Server-Channel".to_string(), "1000".to_string()),
    ];
    merge_headers(&mut headers, signed.headers);

    HttpRequestSpec {
        url,
        method: "POST",
        headers,
        body: Some(body),
    }
}

/// Headers for upstream video CDN Range GET requests inside `StreamStore`.
pub fn media_download_headers() -> Vec<(String, String)> {
    vec![
        ("User-Agent".to_string(), V5_PLAYBACK_UA.to_string()),
        ("Accept-Encoding".to_string(), "identity".to_string()),
    ]
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{DETAIL_HOSTS, DEVICE_PROFILES, DEVICE_REGISTER_HOSTS, VIDEO_TAB_HOSTS};
    use crate::crypto::tt_encrypt::gzip_decompress;

    /// Forbidden headers rejected by Iris `Task::HttpStart`.
    const FORBIDDEN_HEADERS: [&str; 10] = [
        "host",
        "connection",
        "content-length",
        "transfer-encoding",
        "te",
        "expect",
        "upgrade",
        "trailer",
        "proxy-connection",
        "proxy-authorization",
    ];

    fn det_rng(state: &mut u64) -> impl FnMut(&mut [u8]) + '_ {
        move |buf: &mut [u8]| {
            for b in buf.iter_mut() {
                *state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                *b = (*state >> 56) as u8;
            }
        }
    }

    fn sample_device() -> DeviceSession {
        DeviceSession {
            device_id: "3427596767620026".to_string(),
            install_id: "3427596767624122".to_string(),
            cdid: "11111111-2222-4333-8444-555555555555".to_string(),
            cookie: "ttreq=1$MUST_BE_STRIPPED; store-region=cn-bj; store-region-src=did; install_id=3427596767624122".to_string(),
            created_at_ms: 1_796_800_000_000,
            sticky_video_tab_host: None,
            sticky_host_until_ms: 0,
            profile_id: DEVICE_PROFILES[0].id.to_string(),
        }
    }

    fn is_tchar(b: u8) -> bool {
        b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
    }

    fn assert_headers_safe(spec: &HttpRequestSpec) {
        assert!(
            spec.headers.len() <= 128,
            "too many headers in {}",
            spec.url
        );
        let mut seen = std::collections::BTreeSet::new();
        for (k, v) in &spec.headers {
            assert!(
                !k.is_empty() && k.bytes().all(is_tchar),
                "invalid RFC 9110 header name `{k}` in {}",
                spec.url
            );
            assert!(
                v.bytes().all(|b| b != 0x7f && (b >= 0x20 || b == b'\t'))
                    && v.chars().all(|c| u32::from(c) <= 255),
                "invalid HTTP header value for `{k}` in {}",
                spec.url
            );
            let lower = k.to_ascii_lowercase();
            assert!(
                !FORBIDDEN_HEADERS.contains(&lower.as_str()),
                "forbidden Iris header `{k}` found in {}",
                spec.url
            );
            assert!(
                seen.insert(lower.clone()),
                "duplicate header `{k}` in {}",
                spec.url
            );
            if lower == "cookie" {
                assert!(
                    !v.to_ascii_lowercase().contains("ttreq"),
                    "ttreq must never be sent in Cookie header: {v}"
                );
            }
        }
    }

    #[test]
    fn all_request_builders_emit_zero_forbidden_headers_and_valid_shapes() {
        let mut seed = 0x1234_5678_9abc_def0u64;
        let now_ms = 1_796_800_123_456u64;
        let dev = sample_device();

        let (reg_spec, cdid) = build_device_register_request(
            DEVICE_REGISTER_HOSTS[0],
            &DEVICE_PROFILES[0],
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        assert_eq!(reg_spec.method, "POST");
        assert_eq!(cdid.len(), 36);
        assert!(
            reg_spec
                .url
                .starts_with("https://log5-applog-lf.fqnovel.com/service/2/device_register/")
        );
        let reg_body = reg_spec.body.as_ref().unwrap();
        assert_eq!(&reg_body[..6], &[0x74, 0x63, 0x05, 0x10, 0x00, 0x00]);
        assert_headers_safe(&reg_spec);

        let home = build_web_home_request();
        assert_eq!(home.url, "https://hongguoduanju.com/");
        assert_headers_safe(&home);

        let web_rank1 = build_web_rank_request(ChartSlug::HotDrama, 1);
        assert_eq!(web_rank1.url, "https://hongguoduanju.com/rank/hot-drama");
        assert_headers_safe(&web_rank1);
        let web_rank2 = build_web_rank_request(ChartSlug::HotComicDrama, 2);
        assert_eq!(
            web_rank2.url,
            "https://hongguoduanju.com/rank/hot-comic-drama?page=2"
        );
        assert_headers_safe(&web_rank2);

        let web_cat = build_web_category_request(CategorySlug::RealDrama, 3);
        assert_eq!(
            web_cat.url,
            "https://hongguoduanju.com/category/real-drama?page=3"
        );
        assert_headers_safe(&web_cat);

        let app_rank = build_app_rank_request(
            &dev,
            ChartSlug::HotDrama,
            &FeedCursor::default(),
            now_ms,
            &mut det_rng(&mut seed),
        );
        assert_eq!(app_rank.method, "GET");
        assert!(app_rank.url.contains("selected_items=all"));
        assert!(
            app_rank
                .url
                .contains("sub_selected_items=ranklist_hot_play_sc")
        );
        assert!(app_rank.url.contains("tab_type=26"));
        assert_headers_safe(&app_rank);

        let app_rank_p2 = build_app_rank_request(
            &dev,
            ChartSlug::HotAiDrama,
            &FeedCursor {
                page: 2,
                offset: 10,
                session_id: "sess_xyz".to_string(),
                has_more: true,
                ..Default::default()
            },
            now_ms,
            &mut det_rng(&mut seed),
        );
        assert!(app_rank_p2.url.contains("tab_type=18"));
        assert!(app_rank_p2.url.contains("offset=10"));
        assert!(app_rank_p2.url.contains("session_id=sess_xyz"));
        assert!(app_rank_p2.url.contains("selected_items=ai_playlet"));
        assert_headers_safe(&app_rank_p2);

        let app_cat = build_app_category_request(
            &dev,
            CategorySlug::ComicDrama,
            Some("cate_5000"),
            &FeedCursor::default(),
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        assert_eq!(app_cat.method, "POST");
        let cat_json: serde_json::Value =
            serde_json::from_slice(app_cat.body.as_ref().unwrap()).unwrap();
        assert_eq!(cat_json["req_scene"], "comic_series");
        assert_eq!(cat_json["select_items"]["genre"][0], "comic_series");
        assert_eq!(
            cat_json["select_items"]["category_dim_theme"][0],
            "cate_5000"
        );
        assert_eq!(cat_json["need_selector_panel"], true);
        assert_eq!(cat_json["req_type"], "default");
        assert_headers_safe(&app_cat);

        let app_cat_p2 = build_app_category_request(
            &dev,
            CategorySlug::RealDrama,
            None,
            &FeedCursor {
                page: 2,
                offset: 15,
                session_id: "cat_sess_2".to_string(),
                has_more: true,
                ..Default::default()
            },
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        let cat_p2_json: serde_json::Value =
            serde_json::from_slice(app_cat_p2.body.as_ref().unwrap()).unwrap();
        assert_eq!(cat_p2_json["need_selector_panel"], false);
        assert_eq!(cat_p2_json["req_type"], "only_content");
        assert_eq!(cat_p2_json["offset"], 15);
        assert_eq!(cat_p2_json["session_id"], "cat_sess_2");
        assert_headers_safe(&app_cat_p2);

        // Invalid theme_id fails closed.
        assert!(
            build_app_category_request(
                &dev,
                CategorySlug::RealDrama,
                Some("bad_theme"),
                &FeedCursor::default(),
                now_ms,
                &mut det_rng(&mut seed),
            )
            .is_err()
        );

        let app_search = build_app_search_request(
            &dev,
            "初见玫瑰",
            &FeedCursor {
                page: 2,
                offset: 6,
                search_id: "sid123".to_string(),
                passback: "pb456".to_string(),
                ..Default::default()
            },
            now_ms,
            &mut det_rng(&mut seed),
        );
        assert!(app_search.url.contains("version_code=73932"));
        assert!(app_search.url.contains("tab_type=29"));
        assert!(app_search.url.contains("search_source=1"));
        assert!(app_search.url.contains("search_id=sid123"));
        assert!(app_search.url.contains("offset=6"));
        assert_headers_safe(&app_search);

        let vdetail = build_video_detail_request(
            &dev,
            DETAIL_HOSTS[0],
            "7710503618658454553",
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        assert_eq!(vdetail.method, "POST");
        assert!(vdetail.url.starts_with(
            "https://api5-normal-sinfonlineb.fqnovel.com/novel/player/video_detail/v1/?"
        ));
        let vdetail_json: serde_json::Value =
            serde_json::from_slice(vdetail.body.as_ref().unwrap()).unwrap();
        assert_eq!(vdetail_json["series_id"], "7710503618658454553");
        assert_eq!(vdetail_json["biz_param"]["caller_scene"], "single_col");
        assert!(
            vdetail
                .headers
                .iter()
                .any(|(k, v)| k == "x-argus" && v.starts_with("8o"))
        );
        assert_headers_safe(&vdetail);

        let detail = build_detail_preload_request(
            &dev,
            "reading.snssdk.com",
            "7710503618658454553",
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        assert_eq!(detail.method, "POST");
        assert!(
            detail.url.starts_with(
                "https://reading.snssdk.com/novel/player/multi_video_detail/preload/v1?"
            )
        );
        let detail_plain = gzip_decompress(detail.body.as_ref().unwrap()).unwrap();
        let detail_json: serde_json::Value = serde_json::from_slice(&detail_plain).unwrap();
        assert_eq!(detail_json["series_id"], "7710503618658454553");
        assert_eq!(detail_json["dr_scene"], "preload");
        assert_headers_safe(&detail);

        // Disallowed host rejected.
        assert!(
            build_detail_preload_request(
                &dev,
                "evil.example.com",
                "7710503618658454553",
                now_ms,
                &mut det_rng(&mut seed),
            )
            .is_err()
        );

        let tab = build_video_tab_request(
            &dev,
            VIDEO_TAB_HOSTS[0],
            "7710505458045291545",
            now_ms,
            &mut det_rng(&mut seed),
        );
        assert_eq!(tab.method, "GET");
        assert!(tab.body.is_none());
        assert!(tab.url.contains("version_name=7.4.9.32"));
        assert!(tab.url.contains("video_id=7710505458045291545"));
        assert!(
            tab.headers
                .iter()
                .any(|(k, v)| k == "x-argus" && v.starts_with("8o"))
        );
        assert_headers_safe(&tab);

        let player_v5 = build_player_v5_request(
            &dev,
            VIDEO_TAB_HOSTS[0],
            &["7710505458045291545", "7710505458045291546"],
            now_ms,
            &mut det_rng(&mut seed),
        )
        .unwrap();
        assert_eq!(player_v5.method, "POST");
        assert!(
            player_v5
                .url
                .contains("/novel/player/multi_video_model/player/v1?")
        );
        assert!(player_v5.url.contains("version_name=7.4.9.32"));
        let pv5_plain = gzip_decompress(player_v5.body.as_ref().unwrap()).unwrap();
        let pv5_json: serde_json::Value = serde_json::from_slice(&pv5_plain).unwrap();
        assert_eq!(pv5_json["dr_scene"], "player");
        assert_eq!(
            pv5_json["mixed_video_id_map"]["1004"],
            json!(["7710505458045291545", "7710505458045291546"])
        );
        assert_headers_safe(&player_v5);

        let fallback = build_fallback_play_request("https://vas-lf-x.snssdk.com/video/fplay/123");
        assert_eq!(fallback.method, "GET");
        assert_headers_safe(&fallback);

        let danmaku = build_danmaku_request(
            &dev,
            "7710503618658454553",
            "7710505458045291545",
            15_000,
            now_ms,
            &mut det_rng(&mut seed),
        );
        assert_eq!(danmaku.method, "POST");
        assert!(danmaku.url.starts_with("https://api5-normal-sinfonlineb.fqnovel.com/novel/commentapi/comment/list/7710505458045291545/v1/?"));
        let dm_json: serde_json::Value =
            serde_json::from_slice(danmaku.body.as_ref().unwrap()).unwrap();
        assert_eq!(dm_json["group_id"], "7710505458045291545");
        assert_eq!(dm_json["business_param"]["book_id"], "7710503618658454553");
        assert_eq!(dm_json["business_param"]["start_offset_time"], 15_000);
        assert_headers_safe(&danmaku);

        let media_hdrs = media_download_headers();
        assert_eq!(media_hdrs.len(), 2);
        assert_headers_safe(&HttpRequestSpec {
            url: "https://v26-reading-videocdn302.qznovelvod.com/stream.mp4".to_string(),
            method: "GET",
            headers: media_hdrs.clone(),
            body: None,
        });
        assert!(
            media_hdrs
                .iter()
                .any(|(k, v)| k == "Accept-Encoding" && v == "identity")
        );
    }
}
