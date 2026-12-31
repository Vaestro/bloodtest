//! Zero-dependency multi-threaded Rust reference baseline for apples-to-apples parity benchmarking
//! against bloodtest on the synthetic CLI transcript corpus.
//! Implements the exact same Pillar 4 streaming scanner (2 MiB chunk + 16 KiB tail overlap,
//! IEEE CRC32 + Base62 GitHub classic validator, RFC 4648 Base32 AWS Account-ID decoder,
//! Base64URL JWT classifier, PEM private key detector, remote DB URI detector, SHA-256 dedup).

use std::collections::HashSet;
use std::env;
use std::fs::{self, File};
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::thread;
use std::time::Instant;

const CHUNK_SIZE: usize = 2 * 1024 * 1024;
const TAIL_OVERLAP: usize = 16 * 1024;

// Minimal pure-Rust SHA-256 (first 16 hex chars) for zero-crate offline compilation parity
fn sha256_short(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
    ];
    let mut msg = Vec::with_capacity(data.len() + 72);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while (msg.len() % 64) != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([chunk[4*i], chunk[4*i+1], chunk[4*i+2], chunk[4*i+3]]);
        }
        for i in 16..64 {
            let s0 = w[i-15].rotate_right(7) ^ w[i-15].rotate_right(18) ^ (w[i-15] >> 3);
            let s1 = w[i-2].rotate_right(17) ^ w[i-2].rotate_right(19) ^ (w[i-2] >> 10);
            w[i] = w[i-16].wrapping_add(s0).wrapping_add(w[i-7]).wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh.wrapping_add(s1).wrapping_add(ch).wrapping_add(K[i]).wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g; g = f; f = e; e = d.wrapping_add(t1);
            d = c; c = b; b = a; a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a); h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c); h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e); h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g); h[7] = h[7].wrapping_add(hh);
    }
    format!("{:08x}{:08x}", h[0], h[1])
}

fn crc32_ieee(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            if (crc & 1) != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}

#[inline]
fn is_token_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

#[inline]
fn is_b64url_char(b: u8) -> bool {
    is_token_char(b) || b == b'.'
}

#[inline]
fn is_uri_char(b: u8) -> bool {
    b > 0x20 && b < 0x7f && !matches!(b, b'"' | b'\'' | b'<' | b'>' | b'\\' | b'`' | b')' | b']' | b'}' | b',')
}

#[inline]
fn is_boundary_before(buf: &[u8], pos: usize) -> bool {
    if pos == 0 { return true; }
    let prev = buf[pos - 1];
    if !is_token_char(prev) { return true; }
    if pos >= 2 && matches!(prev, b'n' | b'r' | b't') && buf[pos - 2] == b'\\' {
        let mut bs = 0usize;
        let mut j = pos - 2;
        loop {
            if buf[j] == b'\\' { bs += 1; } else { break; }
            if j == 0 { break; }
            j -= 1;
        }
        return (bs % 2) == 1;
    }
    false
}

fn base62_val(b: u8) -> Option<u64> {
    match b {
        b'0'..=b'9' => Some((b - b'0') as u64),
        b'A'..=b'Z' => Some((b - b'A') as u64 + 10),
        b'a'..=b'z' => Some((b - b'a') as u64 + 36),
        _ => None,
    }
}

fn validate_gh_classic(tok: &[u8]) -> bool {
    if tok.len() != 40 || tok[3] != b'_' { return false; }
    for &b in &tok[4..40] {
        if base62_val(b).is_none() { return false; }
    }
    let crc = crc32_ieee(&tok[4..34]) as u64;
    let mut val = 0u64;
    for &b in &tok[34..40] {
        val = val * 62 + base62_val(b).unwrap();
    }
    val == crc
}

fn validate_aws(tok: &[u8]) -> bool {
    if tok.len() != 20 { return false; }
    let s = match std::str::from_utf8(tok) { Ok(v) => v, Err(_) => return false };
    if s == "AKIAIOSFODNN7EXAMPLE" || s == "AKIAI44QH8DHBEXAMPLE" || s.contains("EXAMPLE") {
        return false;
    }
    let mut bytes = [0u8; 10];
    let mut bits = 0u64;
    let mut bit_count = 0u32;
    let mut out_idx = 0usize;
    for &b in &tok[4..20] {
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u64,
            b'2'..=b'7' => (b - b'2' + 26) as u64,
            _ => return false,
        };
        bits = (bits << 5) | v;
        bit_count += 5;
        if bit_count >= 8 {
            bit_count -= 8;
            if out_idx < 10 {
                bytes[out_idx] = ((bits >> bit_count) & 0xFF) as u8;
                out_idx += 1;
            }
        }
    }
    let raw = ((bytes[0] as u64) << 40)
        | ((bytes[1] as u64) << 32)
        | ((bytes[2] as u64) << 24)
        | ((bytes[3] as u64) << 16)
        | ((bytes[4] as u64) << 8)
        | (bytes[5] as u64);
    let acct = (raw & 0x7fff_ffff_ff80) >> 7;
    acct > 0 && acct <= 999_999_999_999
}

fn b64url_decode(inp: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity((inp.len() * 3) / 4);
    let mut buf = 0u32;
    let mut bits = 0u32;
    for &b in inp {
        let v = match b {
            b'A'..=b'Z' => (b - b'A') as u32,
            b'a'..=b'z' => (b - b'a' + 26) as u32,
            b'0'..=b'9' => (b - b'0' + 52) as u32,
            b'-' => 62,
            b'_' => 63,
            b'=' => continue,
            _ => return None,
        };
        buf = (buf << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xFF) as u8);
        }
    }
    Some(out)
}

fn classify_jwt(tok: &[u8]) -> u8 {
    // 0 = invalid/ignore, 1 = service_role, 2 = signed
    let mut parts = tok.split(|&b| b == b'.');
    let p0 = match parts.next() { Some(p) if p.len() >= 8 => p, _ => return 0 };
    let p1 = match parts.next() { Some(p) if p.len() >= 8 => p, _ => return 0 };
    let p2 = match parts.next() { Some(p) if p.len() >= 16 => p, _ => return 0 };
    if parts.next().is_some() { return 0; }
    let _ = p2;
    let hdr = match b64url_decode(p0).and_then(|v| String::from_utf8(v).ok()) { Some(s) => s, None => return 0 };
    let pay = match b64url_decode(p1).and_then(|v| String::from_utf8(v).ok()) { Some(s) => s, None => return 0 };
    let hlo = hdr.to_ascii_lowercase();
    if !hlo.contains("\"alg\"") || hlo.contains("\"alg\":\"none\"") || hlo.contains("\"alg\": \"none\"") {
        return 0;
    }
    let plo = pay.to_ascii_lowercase();
    if plo.contains("\"service_role\"") { return 1; }
    if plo.contains("\"anon\"") && plo.contains("supabase") { return 0; }
    2
}

fn is_placeholder(s: &str) -> bool {
    let lo = s.to_ascii_lowercase();
    lo.contains("example") || lo.contains("dummy") || lo.contains("changeme") || lo.contains("12345678")
        || lo.starts_with("sk_test_") || lo.starts_with("pk_test_") || lo.starts_with("rk_test_")
}

fn scan_chunk(buf: &[u8], emit_lim: usize, hits: &mut HashSet<(String, String)>) {
    let n = buf.len();
    let lim = emit_lim.min(n);
    let mut i = 0usize;
    while i < lim {
        let b = buf[i];
        match b {
            b'g' => {
                if is_boundary_before(buf, i) {
                    if i + 40 <= n && (buf[i..].starts_with(b"ghp_") || buf[i..].starts_with(b"gho_") || buf[i..].starts_with(b"ghu_") || buf[i..].starts_with(b"ghs_") || buf[i..].starts_with(b"ghr_")) {
                        let mut end = i;
                        while end < n.min(i + 44) && is_token_char(buf[end]) { end += 1; }
                        if end - i == 40 && validate_gh_classic(&buf[i..end]) {
                            hits.insert(("secret-github-classic".into(), sha256_short(&buf[i..end])));
                            i = end;
                            continue;
                        }
                    }
                }
            }
            b'A' => {
                if is_boundary_before(buf, i) && i + 20 <= n && (buf[i..].starts_with(b"AKIA") || buf[i..].starts_with(b"ASIA")) {
                    let mut end = i;
                    while end < n.min(i + 24) && is_token_char(buf[end]) { end += 1; }
                    if end - i == 20 && validate_aws(&buf[i..end]) {
                        hits.insert(("secret-aws-access-key".into(), sha256_short(&buf[i..end])));
                        i = end;
                        continue;
                    }
                }
            }
            b's' => {
                if is_boundary_before(buf, i) {
                    if buf[i..].starts_with(b"sk-ant-") || buf[i..].starts_with(b"sk-proj-") || buf[i..].starts_with(b"sk-svcacct-") || buf[i..].starts_with(b"sk-admin-") {
                        let mut end = i;
                        while end < n.min(i + 220) && is_token_char(buf[end]) { end += 1; }
                        if end - i >= 36 {
                            if let Ok(s) = std::str::from_utf8(&buf[i..end]) {
                                if !is_placeholder(s) {
                                    hits.insert(("secret-ai-api-key".into(), sha256_short(&buf[i..end])));
                                    i = end;
                                    continue;
                                }
                            }
                        }
                    } else if buf[i..].starts_with(b"sk_live_") {
                        let mut end = i;
                        while end < n.min(i + 128) && is_token_char(buf[end]) { end += 1; }
                        if end - i >= 32 {
                            if let Ok(s) = std::str::from_utf8(&buf[i..end]) {
                                if !is_placeholder(s) {
                                    hits.insert(("secret-stripe-live-key".into(), sha256_short(&buf[i..end])));
                                    i = end;
                                    continue;
                                }
                            }
                        }
                    } else if buf[i..].starts_with(b"sntrys_") {
                        let mut end = i;
                        while end < n.min(i + 128) && is_token_char(buf[end]) { end += 1; }
                        if end - i >= 40 {
                            if let Ok(s) = std::str::from_utf8(&buf[i..end]) {
                                if !is_placeholder(s) {
                                    hits.insert(("secret-observability-token".into(), sha256_short(&buf[i..end])));
                                    i = end;
                                    continue;
                                }
                            }
                        }
                    }
                }
            }
            b'x' => {
                if is_boundary_before(buf, i) && (buf[i..].starts_with(b"xoxb-") || buf[i..].starts_with(b"xoxp-") || buf[i..].starts_with(b"xapp-")) {
                    let mut end = i;
                    while end < n.min(i + 128) && is_token_char(buf[end]) { end += 1; }
                    if end - i >= 28 {
                        if let Ok(s) = std::str::from_utf8(&buf[i..end]) {
                            if !is_placeholder(s) {
                                hits.insert(("secret-slack-token".into(), sha256_short(&buf[i..end])));
                                i = end;
                                continue;
                            }
                        }
                    }
                }
            }
            b'p' | b'm' | b'r' => {
                if is_boundary_before(buf, i)
                    && (buf[i..].starts_with(b"postgres://") || buf[i..].starts_with(b"postgresql://")
                        || buf[i..].starts_with(b"mongodb://") || buf[i..].starts_with(b"mongodb+srv://")
                        || buf[i..].starts_with(b"mysql://") || buf[i..].starts_with(b"redis://"))
                {
                    let mut end = i;
                    while end < n.min(i + 320) && is_uri_char(buf[end]) { end += 1; }
                    if let Ok(uri) = std::str::from_utf8(&buf[i..end]) {
                        if let Some((scheme, rest)) = uri.split_once("://") {
                            if let Some((auth, host_part)) = rest.split_once('@') {
                                if let Some((user, pw)) = auth.split_once(':') {
                                    let host = host_part.split(&['/', ':', '?'][..]).next().unwrap_or("").to_ascii_lowercase();
                                    if pw.len() >= 4 && !is_placeholder(pw) && !matches!(host.as_str(), "" | "localhost" | "127.0.0.1" | "0.0.0.0" | "::1") {
                                        hits.insert(("secret-database-uri".into(), sha256_short(format!("{}|{}|{}", scheme, user, host).as_bytes())));
                                        i = end;
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                }
            }
            b'-' => {
                if buf[i..].starts_with(b"-----BEGIN ") {
                    let window_end = (i + 80).min(n);
                    if let Some(pos) = buf[i..window_end].windows(16).position(|w| w == b"PRIVATE KEY-----") {
                        let sample_end = (i + pos + 16 + 96).min(n);
                        if let Ok(s) = std::str::from_utf8(&buf[i..sample_end]) {
                            if !is_placeholder(s) {
                                hits.insert(("secret-private-key-pem".into(), sha256_short(&buf[i..sample_end])));
                                i += pos + 16;
                                continue;
                            }
                        }
                    }
                }
            }
            b'e' => {
                if is_boundary_before(buf, i) && buf[i..].starts_with(b"eyJ") {
                    let mut end = i;
                    while end < n.min(i + 2048) && is_b64url_char(buf[end]) { end += 1; }
                    if end - i >= 60 {
                        let kind = classify_jwt(&buf[i..end]);
                        if kind == 1 {
                            hits.insert(("secret-jwt-service-role".into(), sha256_short(&buf[i..end])));
                            i = end;
                            continue;
                        } else if kind == 2 && end - i >= 120 {
                            hits.insert(("secret-jwt-signed".into(), sha256_short(&buf[i..end])));
                            i = end;
                            continue;
                        }
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }
}

fn scan_file(path: &Path) -> (u64, HashSet<(String, String)>) {
    let mut hits = HashSet::new();
    let f = match File::open(path) { Ok(f) => f, Err(_) => return (0, hits) };
    let size = match f.metadata() { Ok(m) => m.len(), Err(_) => return (0, hits) };
    if size == 0 { return (0, hits); }
    let mut buf = vec![0u8; CHUNK_SIZE + TAIL_OVERLAP];
    let mut offset = 0u64;
    while offset < size {
        let rem = (size - offset) as usize;
        let want = rem.min(CHUNK_SIZE + TAIL_OVERLAP);
        let got = match f.read_at(&mut buf[..want], offset) { Ok(n) if n > 0 => n, _ => break };
        if offset == 0 && buf[..got.min(4096)].contains(&0) {
            return (0, hits);
        }
        let emit_lim = rem.min(CHUNK_SIZE).min(got);
        scan_chunk(&buf[..got], emit_lim, &mut hits);
        if rem <= CHUNK_SIZE { break; }
        offset += CHUNK_SIZE as u64;
    }
    (size, hits)
}

fn walk_jsonl(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = match fs::read_dir(dir) { Ok(e) => e, Err(_) => return };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir() {
            walk_jsonl(&p, out);
        } else if p.is_file() && p.extension().and_then(|s| s.to_str()) == Some("jsonl") {
            out.push(p);
        }
    }
}

fn main() {
    let args: Vec<String> = env::args().collect();
    let path_idx = args.iter().position(|a| a == "--path").expect("pass --path <dir>");
    let root = PathBuf::from(&args[path_idx + 1]);

    let t0 = Instant::now();
    let mut files = Vec::new();
    for prov in [".claude", ".codex", ".cursor", ".gemini"] {
        let d = root.join(prov);
        if d.is_dir() {
            walk_jsonl(&d, &mut files);
        }
    }

    let num_threads = thread::available_parallelism().map(|n| n.get()).unwrap_or(4).min(files.len().max(1));
    let next_idx = AtomicUsize::new(0);
    let results = thread::scope(|s| {
        let mut handles = Vec::with_capacity(num_threads);
        for _ in 0..num_threads {
            let files_ref = &files;
            let idx_ref = &next_idx;
            handles.push(s.spawn(move || {
                let mut local_bytes = 0u64;
                let mut local_hits = HashSet::new();
                loop {
                    let i = idx_ref.fetch_add(1, Ordering::Relaxed);
                    if i >= files_ref.len() { break; }
                    let (b, h) = scan_file(&files_ref[i]);
                    local_bytes += b;
                    local_hits.extend(h);
                }
                (local_bytes, local_hits)
            }));
        }
        let mut total_bytes = 0u64;
        let mut all_hits = HashSet::new();
        for h in handles {
            let (b, hh) = h.join().unwrap();
            total_bytes += b;
            all_hits.extend(hh);
        }
        (total_bytes, all_hits)
    });

    let dt_ms = t0.elapsed().as_secs_f64() * 1000.0;
    println!(
        "{{\"engine\":\"rust\",\"files_scanned\":{},\"bytes_scanned\":{},\"unique_transcript_secrets\":{},\"duration_ms\":{:.2}}}",
        files.len(),
        results.0,
        results.1.len(),
        dt_ms
    );
}
