#!/usr/bin/env python3
"""Generate a Mihomo proxy-provider pool from the public VPN Gate list.

Japan is the primary pool; Korea is only an emergency fallback pool.
Only TCP OpenVPN nodes are emitted, because the pool is meant to be dialed
through an airport (proxy) front hop, and most such fronts cannot carry UDP.

Ranking, best first:
  1. non-public-vpn, ip-api hosting=false, proxy=false  (clean residential)
  2. non-public-vpn, hosting=false, proxy=true          (seen as VPN exit)
  3. ip-api verdict unknown
  4. hosting=true or public-vpn relays                   (spare tier only,
     used solely to top a pool up to the minimum size)

Within a tier: TCP-reachable first, then VPN Gate Score descending.
If a run produces no Japanese nodes at all, it exits non-zero and leaves
the previous output file untouched.

Standard library only, so it runs unchanged on a GitHub Actions runner.
Node-supplied strings are whitelist-validated before they enter the YAML;
anything unexpected drops the node instead of being sanitized into place.
"""

import argparse
import base64
import csv
import hashlib
import io
import json
import os
import re
import socket
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

API_URL = "https://www.vpngate.net/api/iphone/"
# HTTPS mirror of the same official CSV, refreshed every 30 minutes.
# Only used when the official endpoint is unreachable; the response is
# structure-validated before use either way. No plain-HTTP fallback.
MIRROR_URL = ("https://cdn.jsdelivr.net/gh/GeorgeXie2333/"
              "vpngate-list-mirror@latest/data/vpngate.csv")
IP_API_BATCH = ("http://ip-api.com/batch?fields=query,status,countryCode,"
                "isp,org,as,reverse,mobile,proxy,hosting")

# Residential broadband ISPs whose address space is genuinely household
# lines. Anything outside this list can still enter the pool, but only
# in a lower tier: purity first, pool size second.
RESIDENTIAL_ISP = {
    "JP": ("ntt", "softbank", "kddi", "jcom", "optage", "sony network",
           "chubu", "arteria", "tokai", "kansai", "kyushu", "tohoku",
           "hokkaido", "shikoku", "okinawa", "biglobe", "nifty",
           "so-net", "ocn", "plala", "gmo", "eo", "commufa", "pikara",
           "mega egg", "bbiq", "cnci", "catv"),
    "KR": ("korea telecom", "lg hellovision", "lg uplus", "sk broadband",
           "dreamline", "sejong", "cj hellovision", "kt "),
    "US": ("comcast", "at&t", "verizon", "spectrum", "charter", "cox",
           "centurylink", "lumen", "frontier", "optimum", "xfinity",
           "mediacom", "windstream", "earthlink", "rcn", "wow"),
    "SG": ("singtel", "starhub", "m1", "myrepublic", "viewqwest",
           "simba", "whizcomms"),
    "MY": ("telekom malaysia", "tm net", "maxis", "celcom", "digi",
           "time dotcom", "unifi", "allo", "yoodo"),
}
# A volunteer node carrying more simultaneous sessions than this has
# been used by many people and is more likely to be flagged.
LOW_SESSIONS = 80
FETCH_TIMEOUT = 30
MAX_CSV_BYTES = 32 * 1024 * 1024
CANDIDATES_PER_COUNTRY = 64
PUBLIC_CANDIDATES = 6
TCP_TIMEOUT = 4.0

ALLOWED_CIPHERS = {
    "AES-128-GCM", "AES-256-GCM", "AES-128-CBC", "AES-256-CBC",
    "CHACHA20-POLY1305",
}
CIPHER_ALIASES = {"AES-CBC": "AES-128-CBC", "AES-GCM": "AES-128-GCM"}
ALLOWED_AUTH = {"MD5", "SHA1", "SHA256", "SHA384", "SHA512"}
TOKEN_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
PEM_RE = re.compile(
    r"^-----BEGIN [A-Z ]+-----[A-Za-z0-9+/=\s]+-----END [A-Z ]+-----$")


def log(*args):
    print(*args, file=sys.stderr)


def _fetch_one(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as resp:
        data = resp.read(MAX_CSV_BYTES + 1)
    if len(data) > MAX_CSV_BYTES:
        raise ValueError("VPN Gate list larger than expected, refusing")
    text = data.decode("utf-8", errors="replace")
    # Structure check: a poisoned or truncated list must not replace
    # the previous good pool.
    if "#HostName,IP,Score" not in text[:512]:
        raise ValueError("unexpected VPN Gate CSV header")
    if text.count(",Japan,JP,") < 5:
        raise ValueError("suspiciously few JP rows in VPN Gate list")
    return text


def fetch_csv(path):
    if path:
        with open(path, "rb") as f:
            return f.read().decode("utf-8", errors="replace")
    last_err = None
    for url in (API_URL, API_URL, MIRROR_URL):
        try:
            text = _fetch_one(url)
            if url == MIRROR_URL:
                log("WARN: official VPN Gate API unreachable, "
                    "used HTTPS mirror")
            return text
        except Exception as e:
            last_err = e
            log("WARN: fetch from %s failed (%s)"
                % (url, type(e).__name__))
    raise RuntimeError("could not fetch VPN Gate list: %s" % last_err)


def parse_rows(raw, country):
    lines = [l for l in raw.splitlines() if l and not l.startswith("*")]
    lines = [l[1:] if l.startswith("#") else l for l in lines]
    reader = csv.DictReader(io.StringIO("\n".join(lines)))
    rows = []
    for r in reader:
        if r.get("CountryShort") != country:
            continue
        try:
            r["_score"] = int(r["Score"])
            r["_speed"] = int(r["Speed"])
            r["_sessions"] = int(r["NumVpnSessions"])
            r["_ping"] = int(r["Ping"])
        except (KeyError, TypeError, ValueError):
            continue
        if not r.get("IP") or not r.get("OpenVPN_ConfigData_Base64"):
            continue
        rows.append(r)
    rows.sort(key=lambda r: -r["_score"])
    # One slot per physical IP: keep the highest-Score row.
    seen, deduped = set(), []
    for r in rows:
        if r["IP"] in seen:
            continue
        seen.add(r["IP"])
        deduped.append(r)
    return deduped


def parse_ovpn(b64):
    cfg = base64.b64decode(b64, validate=False).decode(
        "utf-8", errors="replace")

    def block(tag):
        m = re.search(r"<%s>\s*(.*?)\s*</%s>" % (tag, tag), cfg, re.S)
        return m.group(1).strip() if m else None

    def directive(name):
        m = re.search(r"^%s\s+(\S+)" % name, cfg, re.M)
        return m.group(1) if m else None

    remote = re.search(r"^remote\s+(\S+)\s+(\d+)", cfg, re.M)
    if not remote:
        return None
    proto = (directive("proto") or "tcp").lower()
    proto = {"tcp-client": "tcp", "tcp-server": "tcp"}.get(proto, proto)
    cipher = (directive("cipher") or "AES-128-CBC").upper()
    cipher = CIPHER_ALIASES.get(cipher, cipher)
    auth = (directive("auth") or "SHA1").upper()
    comp = (directive("comp-lzo") or "no").lower()
    if comp not in ("yes", "no", "adaptive"):
        comp = "no"
    out = {
        "server": remote.group(1),
        "port": int(remote.group(2)),
        "proto": proto,
        "cipher": cipher,
        "auth": auth,
        "comp_lzo": comp,
        "ca": block("ca"),
        "cert": block("cert"),
        "key": block("key"),
    }
    # Validate everything node-supplied before it can enter the YAML.
    if proto != "tcp":
        return None
    if not (1 <= out["port"] <= 65535):
        return None
    if not TOKEN_RE.match(out["server"]):
        return None
    if cipher not in ALLOWED_CIPHERS or auth not in ALLOWED_AUTH:
        return None
    if not out["ca"] or not PEM_RE.match(out["ca"]):
        return None
    for tag in ("cert", "key"):
        if out[tag] and not PEM_RE.match(out[tag]):
            out[tag] = None
    if bool(out["cert"]) != bool(out["key"]):
        out["cert"] = out["key"] = None
    return out


def ip_check(ips):
    """ip -> {proxy, hosting, isp, country} or None when unknown."""
    verdicts = {ip: None for ip in dict.fromkeys(ips)}
    todo = list(verdicts)
    try:
        for i in range(0, len(todo), 100):
            chunk = todo[i:i + 100]
            body = json.dumps([{"query": ip} for ip in chunk]).encode()
            data = None
            for attempt in range(3):
                try:
                    req = urllib.request.Request(
                        IP_API_BATCH, data=body,
                        headers={"Content-Type": "application/json",
                                 "User-Agent": "Mozilla/5.0"})
                    with urllib.request.urlopen(req, timeout=30) as resp:
                        data = json.loads(resp.read().decode(
                            "utf-8", errors="replace"))
                    break
                except Exception:
                    if attempt == 2:
                        raise
                    time.sleep(2 * (attempt + 1))
            if not isinstance(data, list):
                raise ValueError("ip-api batch returned non-list")
            for item in data:
                if not isinstance(item, dict):
                    continue
                ip = item.get("query")
                if ip in verdicts and item.get("status") == "success":
                    verdicts[ip] = {
                        "proxy": bool(item.get("proxy")),
                        "hosting": bool(item.get("hosting")),
                        "mobile": bool(item.get("mobile")),
                        "isp": item.get("isp") or "",
                        "org": item.get("org") or "",
                        "as": item.get("as") or "",
                        "reverse": item.get("reverse") or "",
                        "country": item.get("countryCode") or "",
                    }
    except Exception as e:  # ranking aid only; never block generation
        log("WARN: ip-api check failed (%s); ranking without it"
            % type(e).__name__)
        return {ip: None for ip in verdicts}
    return verdicts


def tcp_reachable(target):
    ip, port = target
    t0 = time.monotonic()
    try:
        with socket.create_connection((ip, port), timeout=TCP_TIMEOUT):
            return (ip, port), int((time.monotonic() - t0) * 1000)
    except OSError:
        return (ip, port), None


def clean_name_part(s, limit=24):
    s = re.sub(r"[^A-Za-z0-9._-]", "-", str(s or ""))
    s = re.sub(r"-{2,}", "-", s).strip("-._")[:limit].strip("-._")
    return s or "node"


def build_pool(raw, country, top_n, min_main, tcp_test):
    rows = parse_rows(raw, country)
    parsed = []
    for r in rows:
        try:
            ovpn = parse_ovpn(r["OpenVPN_ConfigData_Base64"])
        except Exception:
            ovpn = None
        if ovpn is None:  # includes every UDP node
            continue
        r["_ovpn"] = ovpn
        r["_public"] = str(r.get("HostName", "")).startswith("public-vpn")
        parsed.append(r)

    regular = [r for r in parsed if not r["_public"]]
    public = [r for r in parsed if r["_public"]]
    candidates = (regular[:CANDIDATES_PER_COUNTRY]
                  + public[:PUBLIC_CANDIDATES])

    verdicts = ip_check([r["IP"] for r in candidates])

    reach = {}
    if tcp_test and candidates:
        targets = [(r["IP"], r["_ovpn"]["port"]) for r in candidates]
        with ThreadPoolExecutor(max_workers=16) as ex:
            for target, ms in ex.map(tcp_reachable, targets):
                reach[target] = ms
    reachable_n = sum(1 for v in reach.values() if v is not None)
    # If almost nothing is reachable, the test egress itself is likely
    # blocked; keep ranked nodes rather than emitting an empty pool.
    tcp_degraded = bool(tcp_test and candidates
                        and reachable_n < min_main)
    if tcp_degraded:
        log("WARN: %s TCP test reached only %d/%d; keeping ranked nodes"
            % (country, reachable_n, len(candidates)))

    def residential(r):
        v = verdicts.get(r["IP"]) or {}
        hay = ("%s %s %s" % (v.get("isp", ""), v.get("org", ""),
                              v.get("as", ""))).lower()
        return any(k in hay for k in RESIDENTIAL_ISP.get(country, ()))

    def tier(r):
        # 0 clean residential ISP, quiet node: the pure pool
        # 1 clean residential ISP, busier node
        # 2 residential ISP but already seen as a VPN exit
        # 3 clean-looking but unknown / non-residential ISP
        # 4 hosting, mobile carrier NAT, public relay: spare only
        if r["_public"]:
            return 4
        v = verdicts.get(r["IP"])
        if v is None:
            return 3
        if v["hosting"] or v.get("mobile"):
            return 4
        if residential(r):
            if v["proxy"]:
                return 2
            return 0 if r["_sessions"] <= LOW_SESSIONS else 1
        return 3 if not v["proxy"] else 4

    def sort_key(r):
        ms = reach.get((r["IP"], r["_ovpn"]["port"]))
        unreachable = 0 if (ms is not None or tcp_degraded
                            or not tcp_test) else 1
        # Within a cleanliness tier prefer fat pipes: line speed first,
        # then low ping, then VPN Gate score.
        return (tier(r), unreachable, -r["_speed"], r["_ping"],
                -r["_score"], r["_sessions"])

    ordered = sorted(candidates, key=sort_key)
    main = [r for r in ordered if tier(r) < 4][:top_n]
    spares = []
    if len(main) < min_main:
        spares = [r for r in ordered if tier(r) == 4][:min_main - len(main)]
    selected = main + spares
    spare_ids = {id(r) for r in spares}

    nodes, report = [], []
    for i, r in enumerate(selected, 1):
        ovpn = r["_ovpn"]
        host = str(r.get("HostName", "")).replace("public-vpn", "pubvpn")
        suffix = hashlib.sha1(
            ("%s|%s" % (r["IP"], host)).encode()).hexdigest()[:4]
        is_spare = id(r) in spare_ids
        name = "%s-%02d-%s-%s%s" % (
            country, i, clean_name_part(host), suffix,
            "-备胎" if is_spare else "")
        v = verdicts.get(r["IP"]) or {}
        nodes.append((name, ovpn))
        report.append({
            "name": name,
            "tier": tier(r),
            "spare": is_spare,
            "score": r["_score"],
            "sessions": r["_sessions"],
            "isp": v.get("isp", ""),
            "proxy": v.get("proxy"),
            "hosting": v.get("hosting"),
            "residential": residential(r),
            "tcp_ms": reach.get((r["IP"], ovpn["port"])),
        })
    log("%s: %d candidates -> %d nodes (%d main, %d spare)"
        % (country, len(candidates), len(nodes), len(main), len(spares)))
    return nodes, report


def yaml_quote(s):
    return json.dumps(str(s), ensure_ascii=False)


def render(nodes_by_country, reports):
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    lines = [
        "# VPN Gate home-broadband pool (JP primary, KR emergency fallback)",
        "# Generated %s by generate_pool.py; do not edit by hand." % now,
        "# TCP OpenVPN nodes only; dial them through a front proxy hop.",
    ]
    for cc, report in reports.items():
        lines.append("# %s: %d nodes" % (cc, len(report)))
    lines.append("proxies:")
    for country, nodes in nodes_by_country.items():
        for name, o in nodes:
            lines.append("  - name: %s" % yaml_quote(name))
            lines.append("    type: openvpn")
            lines.append("    server: %s" % yaml_quote(o["server"]))
            lines.append("    port: %d" % o["port"])
            lines.append("    proto: tcp")
            lines.append("    udp: false")
            lines.append('    username: "vpn"')
            lines.append('    password: "vpn"')
            # Only the node's own cipher: listing another cipher first
            # handshakes fine but blackholes data traffic on Mihomo.
            lines.append("    cipher: %s" % o["cipher"])
            lines.append("    data-ciphers: [%s]" % o["cipher"])
            lines.append("    data-ciphers-fallback: %s" % o["cipher"])
            lines.append("    auth: %s" % o["auth"])
            lines.append("    comp-lzo: %s" % yaml_quote(o["comp_lzo"]))
            lines.append("    handshake-timeout: 30")
            for tag in ("ca", "cert", "key"):
                if o[tag]:
                    lines.append("    %s: |" % tag)
                    for line in o[tag].splitlines():
                        lines.append("      " + line.strip())
    return "\n".join(lines) + "\n"


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="vpngate-pool.yaml")
    ap.add_argument("--jp-top", type=int, default=12)
    ap.add_argument("--kr-top", type=int, default=8)
    ap.add_argument("--us-top", type=int, default=8)
    ap.add_argument("--sg-top", type=int, default=5)
    ap.add_argument("--my-top", type=int, default=5)
    ap.add_argument("--min-main", type=int, default=3)
    ap.add_argument("--csv", default=None,
                    help="local VPN Gate CSV snapshot instead of fetching")
    ap.add_argument("--no-tcp-test", action="store_true")
    args = ap.parse_args()

    raw = fetch_csv(args.csv)
    plan = [("JP", args.jp_top), ("KR", args.kr_top), ("US", args.us_top),
            ("SG", args.sg_top), ("MY", args.my_top)]
    nodes_by_country, reports = {}, {}
    for country, top_n in plan:
        nodes, report = build_pool(
            raw, country, top_n, args.min_main,
            tcp_test=not args.no_tcp_test)
        nodes_by_country[country] = nodes
        reports[country] = report

    if not nodes_by_country["JP"]:
        log("ERROR: no usable JP nodes; keeping previous %s untouched"
            % args.out)
        return 1
    for cc in ("KR", "US", "SG", "MY"):
        if not nodes_by_country[cc]:
            log("WARN: %s pool empty this run; other pools still emitted" % cc)

    text = render(nodes_by_country, reports)
    tmp = "%s.tmp.%d" % (args.out, os.getpid())
    try:
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, args.out)
    except Exception:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise

    print(json.dumps({
        "out": args.out,
        "counts": {cc: len(r) for cc, r in reports.items()},
        "report": reports,
    }, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    sys.exit(main())
