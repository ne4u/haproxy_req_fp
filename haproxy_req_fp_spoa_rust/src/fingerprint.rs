use std::collections::HashMap;

use num_bigint::BigUint;
use num_traits::{ToPrimitive, Zero};
use regex::Regex;
use urlencoding::decode;

const MAX_PARAMS: usize = 32;
const PATH_MAX: usize = 2048;
const B62_CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

lazy_static::lazy_static! {
    static ref RE_HOST_PORT: Regex = Regex::new(r":\d+$").unwrap();
    static ref RE_COOKIE_NAME: Regex = Regex::new(r"^\s*([^=\s]+)").unwrap();
    static ref RE_REFERER_HOST: Regex = Regex::new(r"^https?://([^/?#]+)").unwrap();
    static ref RE_DATETIME: Regex = Regex::new(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}").unwrap();
    static ref RE_DATE: Regex = Regex::new(r"^\d{4}-\d{2}-\d{2}$").unwrap();
    static ref RE_TIME: Regex = Regex::new(r"^\d{2}:\d{2}:\d{2}").unwrap();
    static ref RE_INT: Regex = Regex::new(r"^-?\d+$").unwrap();
    static ref RE_FLOAT: Regex = Regex::new(r"^-?\d*\.\d+$").unwrap();
    static ref RE_TZ: Regex = Regex::new(r"[Zz]$|[\+\-]\d{2}:?\d{2}$").unwrap();
}

fn base62_encode(s: &str) -> String {
    if s.is_empty() {
        return "0".to_string();
    }
    let s = &s[..s.len().min(PATH_MAX)];
    let b = s.as_bytes();
    if b.is_empty() {
        return "0".to_string();
    }
    let mut n = BigUint::from_bytes_be(b);
    if n.is_zero() {
        return "0".to_string();
    }
    let mut out = Vec::new();
    let base = BigUint::from(62u32);
    let zero = BigUint::zero();
    while n > zero {
        let (q, r) = (&n / &base, (&n % &base).to_u32().unwrap_or(0) as usize);
        out.push(B62_CHARS[r] as char);
        n = q;
    }
    out.reverse();
    out.into_iter().collect()
}

fn url_decode(s: &str) -> String {
    decode(&s.replace('+', " "))
        .unwrap_or_else(|_| s.into())
        .into_owned()
}

fn detect_type(v: &str) -> &'static str {
    if v.is_empty() {
        return "e";
    }
    if v.starts_with('{') {
        return "o";
    }
    if v.starts_with('[') {
        return "l";
    }
    let lv = v.to_lowercase();
    if lv == "true" || lv == "false" {
        return "b";
    }
    if RE_DATETIME.is_match(v) && RE_TZ.is_match(v) {
        return "z";
    }
    if RE_DATE.is_match(v) {
        return "d";
    }
    if RE_TIME.is_match(v) {
        return "t";
    }
    if RE_INT.is_match(v) {
        return "i";
    }
    if RE_FLOAT.is_match(v) {
        return "f";
    }
    if v.len() == 1 {
        return "c";
    }
    "s"
}

fn parse_params(qs: &str) -> Vec<(String, String)> {
    let mut params = Vec::new();
    if qs.is_empty() {
        return params;
    }
    for kv in qs.split('&') {
        if kv.is_empty() || params.len() >= MAX_PARAMS {
            continue;
        }
        let (k, v) = if let Some(pos) = kv.find('=') {
            (&kv[..pos], &kv[pos + 1..])
        } else {
            (kv, "")
        };
        let k = url_decode(k);
        let v = url_decode(v);
        if !k.is_empty() {
            params.push((k, v));
        }
    }
    params.sort_by(|a, b| a.0.cmp(&b.0));
    params
}

fn http_ver_code(ver: &str) -> &'static str {
    match ver {
        "0.9" => "09",
        "1.0" => "10",
        "1.1" => "11",
        "2" | "2.0" => "20",
        "3" | "3.0" => "30",
        _ => "11",
    }
}

fn get_path_depth(path: &str) -> usize {
    path.matches('/').count().min(99)
}

fn get_req_ctype(req_hdrs: &HashMap<String, Vec<String>>) -> String {
    let ct = match req_hdrs.get("content-type") {
        Some(v) if !v.is_empty() => v[0].clone(),
        _ => return "0000".to_string(),
    };
    let subtype = if let Some(pos) = ct.find('/') {
        &ct[pos + 1..]
    } else {
        &ct
    };
    let subtype = subtype.split(';').next().unwrap_or(subtype);
    let mut out: Vec<char> = subtype
        .chars()
        .filter(|c| c.is_alphabetic())
        .take(4)
        .map(|c| c.to_ascii_lowercase())
        .collect();
    while out.len() < 4 {
        out.push('0');
    }
    out.into_iter().collect()
}

fn get_accept_lang(req_hdrs: &HashMap<String, Vec<String>>) -> String {
    let al = match req_hdrs.get("accept-language") {
        Some(v) if !v.is_empty() => v[0].clone(),
        _ => return "0000".to_string(),
    };
    let mut out = Vec::new();
    for c in al.chars() {
        if c == ',' || c == ';' {
            break;
        }
        if c.is_alphabetic() {
            out.push(c.to_ascii_lowercase());
            if out.len() == 4 {
                break;
            }
        }
    }
    while out.len() < 4 {
        out.push('0');
    }
    out.into_iter().collect()
}

fn get_auth_type(req_hdrs: &HashMap<String, Vec<String>>) -> &'static str {
    let auth = match req_hdrs.get("authorization") {
        Some(v) if !v.is_empty() => v[0].to_lowercase(),
        _ => return "n",
    };
    if auth.starts_with("basic") {
        "b"
    } else if auth.starts_with("bearer") {
        "t"
    } else if auth.starts_with("digest") {
        "d"
    } else {
        "o"
    }
}

fn normalize_host(h: &str) -> String {
    RE_HOST_PORT.replace(h, "").to_lowercase()
}

fn get_referer_flag(req_hdrs: &HashMap<String, Vec<String>>) -> &'static str {
    let referer = match req_hdrs.get("referer") {
        Some(v) if !v.is_empty() => &v[0],
        _ => return "n",
    };
    let host_hdr = match req_hdrs.get("host") {
        Some(v) if !v.is_empty() => &v[0],
        _ => return "x",
    };
    let srv_host = normalize_host(host_hdr);
    let ref_host = match RE_REFERER_HOST.captures(&referer.to_lowercase()) {
        Some(caps) => normalize_host(caps.get(1).unwrap().as_str()),
        None => return "x",
    };
    if ref_host == srv_host {
        "s"
    } else {
        "x"
    }
}

fn get_header_list(req_hdrs: &HashMap<String, Vec<String>>) -> String {
    let mut chars: Vec<char> = req_hdrs
        .keys()
        .filter(|name| !name.is_empty())
        .take(MAX_PARAMS)
        .map(|name| name.chars().next().unwrap())
        .collect();
    if chars.is_empty() {
        return "nil".to_string();
    }
    chars.sort_unstable();
    chars.into_iter().collect()
}

fn get_cookie_fields(req_hdrs: &HashMap<String, Vec<String>>) -> String {
    let cookies = match req_hdrs.get("cookie") {
        Some(v) if !v.is_empty() => v,
        _ => return "nil".to_string(),
    };
    let mut chars = Vec::new();
    for hdr in cookies {
        for pair in hdr.split(';') {
            if let Some(m) = RE_COOKIE_NAME.captures(pair) {
                if let Some(name) = m.get(1) {
                    chars.push(name.as_str().chars().next().unwrap().to_ascii_lowercase());
                    if chars.len() >= MAX_PARAMS {
                        break;
                    }
                }
            }
        }
        if chars.len() >= MAX_PARAMS {
            break;
        }
    }
    if chars.is_empty() {
        return "nil".to_string();
    }
    chars.sort_unstable();
    chars.into_iter().collect()
}

fn get_header_count(req_hdrs: &HashMap<String, Vec<String>>) -> usize {
    let count: usize = req_hdrs.values().map(|v| v.len()).sum();
    count.min(99)
}

fn parse_hdrs(hdrs: &str) -> HashMap<String, Vec<String>> {
    let mut parsed: HashMap<String, Vec<String>> = HashMap::new();
    if hdrs.is_empty() {
        return parsed;
    }
    for line in hdrs.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        if line.is_empty() {
            continue;
        }
        let Some(pos) = line.find(':') else { continue };
        let (name, val) = (&line[..pos], &line[pos + 1..]);
        let name = name.trim();
        let val = val.trim();
        if name.is_empty() {
            continue;
        }
        parsed
            .entry(name.to_lowercase())
            .or_default()
            .push(val.to_string());
    }
    parsed
}

pub fn build_fingerprint(
    path: &str,
    method: &str,
    ver: &str,
    query: &str,
    status: &str,
    req_hdrs: &str,
    res_cl: Option<&str>,
) -> String {
    let path = if path.is_empty() { "/" } else { path };
    let method = if method.is_empty() { "GET" } else { method };
    let ver = if ver.is_empty() { "1.1" } else { ver };
    let query = if query.is_empty() { "" } else { query };
    let status = if status.is_empty() { "0" } else { status };

    let req = parse_hdrs(req_hdrs);
    let mut parts = Vec::new();

    parts.push(base62_encode(path));
    parts.push(method[..method.len().min(2)].to_lowercase());
    parts.push(http_ver_code(ver).to_string());
    parts.push(format!("{:02}", get_path_depth(path)));

    let params = parse_params(query);
    if params.is_empty() {
        parts.extend(["nil".to_string(), "nil".to_string(), "0".to_string()]);
    } else {
        let mut keys = String::new();
        let mut types = String::new();
        let mut lens: Vec<String> = Vec::new();
        for (k, v) in params {
            keys.push(k.chars().next().unwrap_or('_'));
            types.push_str(detect_type(&v));
            lens.push(v.len().to_string());
        }
        parts.push(keys);
        parts.push(types);
        parts.push(lens.join("-"));
    }

    parts.push(get_req_ctype(&req));
    parts.push(format!("{:02}", get_header_count(&req)));
    parts.push(get_header_list(&req));
    parts.push(get_accept_lang(&req));
    parts.push(get_auth_type(&req).to_string());
    parts.push(if req.contains_key("cookie") { "c" } else { "n" }.to_string());
    parts.push(get_cookie_fields(&req));
    parts.push(get_referer_flag(&req).to_string());
    parts.push(status.to_string());

    let mut bytes = 0usize;
    if let Some(cl) = res_cl {
        if let Ok(n) = cl.parse::<usize>() {
            bytes = n;
        }
    }
    parts.push(bytes.to_string());

    parts.join("_")
}
