#!/usr/bin/env python3
"""
Python reference baseline for apples-to-apples parity benchmarking against bloodtest.
Implements the same Pillar 4 transcript secret detectors (including exact GitHub CRC32+Base62,
AWS Base32 Account-ID decode, JWT Base64URL decode, PEM keys, DB URIs) + Pillar 2/3 checks.
"""
import argparse
import base64
import hashlib
import json
import os
import re
import time
import zlib

BASE62_MAP = {c: i for i, c in enumerate("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz")}

GH_CLASSIC_RE = re.compile(rb"(?:(?<![A-Za-z0-9_-])|(?<=\\n))(gh[pousr]_[A-Za-z0-9]{36})(?![A-Za-z0-9_-])")
GH_PAT_RE = re.compile(rb"(?:(?<![A-Za-z0-9_-])|(?<=\\n))(github_pat_[A-Za-z0-9_]{69,99})(?![A-Za-z0-9_-])")
AWS_RE = re.compile(rb"(?:(?<![A-Za-z0-9_-])|(?<=\\n))((?:AKIA|ASIA)[A-Z2-7]{16})(?![A-Za-z0-9_-])")
AI_KEY_RE = re.compile(rb"(?<![A-Za-z0-9_-])((?:sk-ant-|sk-proj-|sk-svcacct-|sk-admin-)[A-Za-z0-9_-]{28,200})(?![A-Za-z0-9_-])")
STRIPE_RE = re.compile(rb"(?<![A-Za-z0-9_-])((?:sk_live_|rk_live_)[A-Za-z0-9_-]{24,120})(?![A-Za-z0-9_-])")
SLACK_RE = re.compile(rb"(?<![A-Za-z0-9_-])((?:xoxb-|xoxp-|xapp-)[A-Za-z0-9_-]{23,120})(?![A-Za-z0-9_-])")
SENTRY_RE = re.compile(rb"(?<![A-Za-z0-9_-])(sntrys_[A-Za-z0-9_-]{33,120})(?![A-Za-z0-9_-])")
DB_URI_RE = re.compile(rb"(?<![A-Za-z0-9_-])((?:postgres|postgresql|mongodb|mongodb\+srv|mysql|redis|rediss)://[^\s\"'<>\\`,)\]]{10,300})")
PEM_RE = re.compile(rb"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY-----")
JWT_RE = re.compile(rb"(?<![A-Za-z0-9_.-])(eyJ[A-Za-z0-9_-]{6,}\.eyJ[A-Za-z0-9_-]{6,}\.[A-Za-z0-9_-]{16,})")

PLACEHOLDERS = ("example", "dummy", "changeme", "your_", "placeholder", "redacted", "xxxxxxxx", "00000000", "12345678")


def is_placeholder(s: str) -> bool:
    lo = s.lower()
    return any(p in lo for p in PLACEHOLDERS) or lo.startswith(("sk_test_", "pk_test_", "rk_test_", "sk-test-"))


def validate_gh_classic(tok: bytes) -> bool:
    if len(tok) != 40:
        return False
    crc = zlib.crc32(tok[4:34]) & 0xFFFFFFFF
    val = 0
    for b in tok[34:40]:
        c = chr(b)
        if c not in BASE62_MAP:
            return False
        val = val * 62 + BASE62_MAP[c]
    return val == crc


def validate_aws(tok: bytes) -> bool:
    s = tok.decode("ascii", errors="ignore")
    if s in ("AKIAIOSFODNN7EXAMPLE", "AKIAI44QH8DHBEXAMPLE", "ASIAIOSFODNN7EXAMPLE") or "EXAMPLE" in s:
        return False
    try:
        dec = base64.b32decode(tok[4:20])
    except Exception:
        return False
    if len(dec) < 6:
        return False
    raw = (dec[0] << 40) | (dec[1] << 32) | (dec[2] << 24) | (dec[3] << 16) | (dec[4] << 8) | dec[5]
    acct = (raw & 0x7FFFFFFFFF80) >> 7
    return 0 < acct <= 999_999_999_999


def classify_jwt(tok: bytes) -> str:
    parts = tok.split(b".")
    if len(parts) != 3:
        return "invalid"
    try:
        def dec(p):
            pad = b"=" * ((4 - len(p) % 4) % 4)
            return json.loads(base64.urlsafe_b64decode(p + pad).decode("utf-8"))
        hdr = dec(parts[0])
        pay = dec(parts[1])
    except Exception:
        return "invalid"
    alg = str(hdr.get("alg", "")).lower()
    if not alg or alg == "none":
        return "none"
    role = str(pay.get("role", "")).lower()
    iss = str(pay.get("iss", "")).lower()
    if role == "service_role":
        return "service_role"
    if role == "anon" and "supabase" in iss:
        return "anon"
    return "signed"


def scan_transcript_file(path: str) -> tuple[int, set[tuple[str, str]]]:
    hits: set[tuple[str, str]] = set()
    size = os.path.getsize(path)
    chunk_size = 2 * 1024 * 1024
    overlap = 16 * 1024
    with open(path, "rb") as f:
        head = f.read(4096)
        if b"\x00" in head:
            return 0, hits
        f.seek(0)
        offset = 0
        while offset < size:
            f.seek(offset)
            buf = f.read(chunk_size + overlap)
            if not buf:
                break
            emit_lim = min(chunk_size, len(buf))
            for m in GH_CLASSIC_RE.finditer(buf):
                if m.start(1) < emit_lim and validate_gh_classic(m.group(1)):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-github-classic", fp))
            for m in AWS_RE.finditer(buf):
                if m.start(1) < emit_lim and validate_aws(m.group(1)):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-aws-access-key", fp))
            for m in AI_KEY_RE.finditer(buf):
                if m.start(1) < emit_lim and not is_placeholder(m.group(1).decode("ascii", "ignore")):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-ai-api-key", fp))
            for m in STRIPE_RE.finditer(buf):
                if m.start(1) < emit_lim and not is_placeholder(m.group(1).decode("ascii", "ignore")):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-stripe-live-key", fp))
            for m in SLACK_RE.finditer(buf):
                if m.start(1) < emit_lim and not is_placeholder(m.group(1).decode("ascii", "ignore")):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-slack-token", fp))
            for m in SENTRY_RE.finditer(buf):
                if m.start(1) < emit_lim and not is_placeholder(m.group(1).decode("ascii", "ignore")):
                    fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                    hits.add(("secret-observability-token", fp))
            for m in DB_URI_RE.finditer(buf):
                if m.start(1) < emit_lim:
                    uri = m.group(1).decode("ascii", "ignore")
                    if "://" in uri and "@" in uri:
                        scheme, rest = uri.split("://", 1)
                        auth, host_part = rest.split("@", 1)
                        if ":" in auth:
                            user, pw = auth.split(":", 1)
                            host = re.split(r"[/:?]", host_part)[0].lower()
                            if len(pw) >= 4 and not is_placeholder(pw) and host not in ("localhost", "127.0.0.1", "0.0.0.0", "::1"):
                                fp = hashlib.sha256(f"{scheme}|{user}|{host}".encode()).hexdigest()[:16]
                                hits.add(("secret-database-uri", fp))
            for m in PEM_RE.finditer(buf):
                if m.start() < emit_lim:
                    sample = buf[m.start():m.start() + 96]
                    if not is_placeholder(sample.decode("ascii", "ignore")):
                        fp = hashlib.sha256(sample).hexdigest()[:16]
                        hits.add(("secret-private-key-pem", fp))
            for m in JWT_RE.finditer(buf):
                if m.start(1) < emit_lim:
                    kind = classify_jwt(m.group(1))
                    if kind == "service_role":
                        fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                        hits.add(("secret-jwt-service-role", fp))
                    elif kind == "signed" and len(m.group(1)) >= 120:
                        fp = hashlib.sha256(m.group(1)).hexdigest()[:16]
                        hits.add(("secret-jwt-signed", fp))
            if offset + chunk_size >= size:
                break
            offset += chunk_size
    return size, hits


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--path", required=True)
    args = ap.parse_args()
    t0 = time.perf_counter()
    total_bytes = 0
    total_files = 0
    unique_hits: set[tuple[str, str]] = set()
    for prov in (".claude", ".codex", ".cursor", ".gemini"):
        pdir = os.path.join(args.path, prov)
        if not os.path.isdir(pdir):
            continue
        for root, _, files in os.walk(pdir):
            for fn in files:
                if fn in (".credentials.json", "auth.json", "oauth_creds.json"):
                    continue
                fp = os.path.join(root, fn)
                if os.path.isfile(fp) and fp.endswith(".jsonl"):
                    sz, hits = scan_transcript_file(fp)
                    total_bytes += sz
                    total_files += 1
                    unique_hits.update(hits)
    dt_ms = (time.perf_counter() - t0) * 1000.0
    print(json.dumps({
        "engine": "python",
        "files_scanned": total_files,
        "bytes_scanned": total_bytes,
        "unique_transcript_secrets": len(unique_hits),
        "duration_ms": round(dt_ms, 2),
    }))


if __name__ == "__main__":
    main()
