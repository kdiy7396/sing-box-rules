#!/usr/bin/env python3
"""Merge frozen blackmatrix + live MetaCubeX (+ extra high-star sets).

Domain and IP entries are always emitted as separate sing-box rule-sets:
  <name>.json     domain / domain_suffix / domain_keyword / domain_regex
  <name>-ip.json  ip_cidr only
Never a Classical-style mixed set.
"""
import ipaddress
import json
import os
import re
import subprocess
import sys
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "out", "rule")
WATERMARK = ("skk.moe", "5ukk4w", "ru1353t", "rul353t", "7h15.")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8", "replace")


def empty():
    return {"domain": set(), "domain_suffix": set(), "domain_keyword": set(),
            "domain_regex": set(), "ip_cidr": set()}


def add(dst, kind, value):
    v = str(value).strip().strip("'\"").lower() if kind != "domain_regex" else str(value).strip()
    if not v or any(w in v.lower() for w in WATERMARK):
        return
    dst[kind].add(v)


def parse_singbox_json(text, dst):
    data = json.loads(text)
    # Google official ipranges format: {"prefixes":[{"ipv4Prefix":...},...]}
    for p in data.get("prefixes", []):
        cidr = p.get("ipv4Prefix") or p.get("ipv6Prefix")
        if cidr:
            add(dst, "ip_cidr", cidr)
    for rule in data.get("rules", []):
        for kind in dst:
            if kind in rule:
                vals = rule[kind]
                for v in (vals if isinstance(vals, list) else [vals]):
                    add(dst, kind, v)


def parse_clash_like(text, dst):
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#") or line == "payload:":
            continue
        line = re.sub(r"^-\s*", "", line).strip("'\"")
        if "," in line:
            parts = [p.strip() for p in line.split(",")]
            t, target = parts[0].upper(), parts[1] if len(parts) > 1 else ""
            mapping = {"DOMAIN": "domain", "HOST": "domain",
                       "DOMAIN-SUFFIX": "domain_suffix", "HOST-SUFFIX": "domain_suffix",
                       "DOMAIN-KEYWORD": "domain_keyword", "HOST-KEYWORD": "domain_keyword",
                       "DOMAIN-REGEX": "domain_regex",
                       "IP-CIDR": "ip_cidr", "IP-CIDR6": "ip_cidr", "IP6-CIDR": "ip_cidr"}
            if t in mapping and target:
                add(dst, mapping[t], target)
            continue
        # plain list: domain, +.domain, full:/domain:/keyword:/regexp:, or CIDR
        if line.startswith("full:"):
            add(dst, "domain", line[5:])
        elif line.startswith("domain:"):
            add(dst, "domain_suffix", line[7:])
        elif line.startswith("keyword:"):
            add(dst, "domain_keyword", line[8:])
        elif line.startswith("regexp:"):
            add(dst, "domain_regex", line[7:])
        elif line.startswith("+."):
            add(dst, "domain_suffix", line[2:])
        else:
            try:
                ipaddress.ip_network(line, strict=False)
                add(dst, "ip_cidr", line)
            except ValueError:
                add(dst, "domain_suffix", line.lstrip("."))


def parse_any(text, dst):
    if text.lstrip("\ufeff \n").startswith("{"):
        parse_singbox_json(text, dst)
    else:
        parse_clash_like(text, dst)


def covered_by_suffix(dom, suffixes):
    parts = dom.split(".")
    return any(".".join(parts[i:]) in suffixes for i in range(len(parts) - 1))


def prune_redundant_domains(d):
    """Drop exact domains already covered by a domain_suffix in same set,
    except keep them if caller marked set as keep_exact (Schwab app list)."""
    suf = d["domain_suffix"]
    d["domain"] = {x for x in d["domain"] if not covered_by_suffix(x, suf)}


def emit(name, d, keep_exact=False):
    os.makedirs(OUT, exist_ok=True)
    if not keep_exact:
        prune_redundant_domains(d)
    dom = {k: sorted(d[k]) for k in ("domain", "domain_suffix", "domain_keyword", "domain_regex") if d[k]}
    written = []
    if dom:
        version = 1 if set(dom) == {"domain"} else 2
        path = os.path.join(OUT, name + ".json")
        json.dump({"version": version, "rules": [dom]}, open(path, "w"), ensure_ascii=False, indent=2)
        written.append(path)
    if d["ip_cidr"]:
        ip_name = name if name.endswith("-ip") else name + "-ip"
        path = os.path.join(OUT, ip_name + ".json")
        json.dump({"version": 1, "rules": [{"ip_cidr": sorted(d["ip_cidr"])}]},
                  open(path, "w"), ensure_ascii=False, indent=2)
        written.append(path)
    return written


def counts(d):
    return {k: len(v) for k, v in d.items() if v}


OVERSEAS_TLD = {"hk", "tw", "sg", "jp", "kr", "us", "uk", "de", "fr", "au",
                "ca", "in", "id", "my", "th", "vn", "ph", "br", "ru", "eu",
                "es", "it", "nl", "nz", "ae", "sa", "tr", "mx", "ar", "za"}
INTL_MARKERS = ("intl", "oversea", "aliexpress", "lazada", "daraz", "wetv",
                "iflix", "joybuy", "biliintl", "wsoversea", "oss-eu-",
                "oss-us-", "oss-ap-", "eu-frankfurt", "eu-moscow",
                "myhuaweicloud.com", "dbankcloud.ru")
# myhuaweicloud handled by region label below, not blanket:
INTL_MARKERS = tuple(m for m in INTL_MARKERS if m != "myhuaweicloud.com")


def is_overseas_domain(dom):
    d = dom.lower().rstrip(".")
    if d.endswith(".cn"):
        return False
    tld = d.rsplit(".", 1)[-1]
    if tld in OVERSEAS_TLD:
        return True
    if any(m in d for m in INTL_MARKERS):
        return True
    # cloud region labels: eu-west-1.*, us-east-1.*, ap-southeast-1.*
    first = d.split(".")[0]
    if re.match(r"^(eu|us|ap|sa|me|af|ca)-[a-z]+-\d", first):
        return True
    if re.match(r"^(eu|us|ap)-[a-z]+", first) and ("myqcloud" in d or "tencentcos" in d
                                                     or "myhuaweicloud" in d or "aliyuncs" in d):
        return True
    return False


_CN_NETS = None


def china_nets():
    global _CN_NETS
    if _CN_NETS is None:
        text = fetch("https://raw.githubusercontent.com/gaoyifan/china-operator-ip/refs/heads/ip-lists/china46.txt")
        _CN_NETS = [ipaddress.ip_network(l.strip(), strict=False)
                    for l in text.splitlines() if l.strip() and not l.startswith("#")]
    return _CN_NETS


def ip_in_china(cidr):
    try:
        net = ipaddress.ip_network(cidr, strict=False)
    except ValueError:
        return False
    # interval check via bisect on sorted starts would be faster; sets here are small
    return any(net.version == c.version and net.subnet_of(c) for c in china_nets())


def split_region(name, merged, region):
    """Return list of (output_name, dict). Accuracy: domestic/foreign separate."""
    if region == "cn-vendor":
        cn, intl = empty(), empty()
        for kind in ("domain", "domain_suffix"):
            for v in merged[kind]:
                (intl if is_overseas_domain(v) else cn)[kind].add(v)
        # keyword/regex cannot be region-classified reliably: keep with cn,
        # they are vendor-specific strings; report counts so they can be audited
        cn["domain_keyword"] = set(merged["domain_keyword"])
        cn["domain_regex"] = set(merged["domain_regex"])
        for cidr in merged["ip_cidr"]:
            (cn if ip_in_china(cidr) else intl)["ip_cidr"].add(cidr)
        return [(name + "-cn", cn), (name + "-intl", intl)]
    if region == "split-cn-suffix":
        main, cn = empty(), empty()
        for kind in ("domain", "domain_suffix"):
            for v in merged[kind]:
                (cn if v.lower().rstrip(".").endswith(".cn") else main)[kind].add(v)
        main["domain_keyword"] = set(merged["domain_keyword"])
        main["domain_regex"] = set(merged["domain_regex"])
        main["ip_cidr"] = set(merged["ip_cidr"])
        return [(name, main), (name + "-cn", cn)]
    return [(name, merged)]


def main():
    cfg = json.load(open(os.path.join(HERE, "sources.json")))
    report = []
    all_json = []
    for cat in cfg["categories"]:
        name, mode = cat["name"], cat["mode"]
        bm, meta = empty(), empty()
        if mode in ("union", "frozen") and cat.get("blackmatrix"):
            parse_any(fetch(f"{cfg['blackmatrix_base']}/{cat['blackmatrix']}"), bm)
        if mode in ("union", "meta") and cat.get("meta"):
            parse_any(fetch(f"{cfg['meta_geosite_base']}/{cat['meta']}.json"), meta)
        if cat.get("meta_ip"):
            parse_any(fetch(f"{cfg['meta_geoip_base']}/{cat['meta_ip']}.json"), meta)
        merged = empty()
        for k in merged:
            merged[k] = bm[k] | meta[k]
        for extra in cat.get("extra_domain", []):
            add(merged, "domain", extra)
        if cat.get("exclude_meta"):
            excl = empty()
            parse_any(fetch(f"{cfg['meta_geosite_base']}/{cat['exclude_meta']}.json"), excl)
            for k in merged:
                merged[k] -= excl[k]
            # also drop anything covered by an excluded suffix
            merged["domain"] = {x for x in merged["domain"]
                                if not covered_by_suffix(x, excl["domain_suffix"])}
            merged["domain_suffix"] = {x for x in merged["domain_suffix"]
                                       if not covered_by_suffix(x, excl["domain_suffix"])}
        keep_exact = bool(cat.get("extra_domain"))
        parts = split_region(name, merged, cat.get("region", "foreign"))
        for out_name, part in parts:
            if any(part.values()):
                all_json += emit(out_name, part, keep_exact=keep_exact)
        bm_only = {k: len(bm[k] - meta[k]) for k in bm if bm[k] - meta[k]}
        report.append({"name": name, "mode": mode, "region": cat.get("region"),
                       "merged": counts(merged),
                       "parts": {n: counts(p) for n, p in parts},
                       "blackmatrix_only": bm_only,
                       "meta_only": {k: len(meta[k] - bm[k]) for k in meta if meta[k] - bm[k]}})
        print(name, mode, cat.get("region"),
              {n: counts(p) for n, p in parts}, "bm_only", bm_only)
    # collect vendor sets for domestic-cdn deduplication
    vendor_suffix, vendor_domain = set(), set()
    for cat in cfg["categories"]:
        if cat["name"] in ("Baidu", "Tencent", "BiliBili", "Alibaba",
                           "JingDong", "Huawei", "WangSuKeJi"):
            # re-read emitted json
            p = os.path.join(OUT, cat["name"] + ".json")
            if os.path.exists(p):
                r = json.load(open(p))["rules"][0]
                vendor_suffix |= set(r.get("domain_suffix", []))
                vendor_domain |= set(r.get("domain", []))
    for extra in cfg["extra_sets"]:
        d = empty()
        for url in extra["urls"]:
            parse_any(fetch(url), d)
        for suf in extra.get("explicit_suffixes", []):
            add(d, "domain_suffix", suf)
        if extra["name"] == "sukka-domestic-cdn":
            before = counts(d)
            d["domain_suffix"] = {x for x in d["domain_suffix"]
                                  if not covered_by_suffix(x, vendor_suffix)}
            d["domain"] = {x for x in d["domain"]
                           if x not in vendor_domain
                           and not covered_by_suffix(x, vendor_suffix)}
            print("domestic-cdn dedup", before, "->", counts(d))
        if extra.get("ip_only"):
            for k in ("domain", "domain_suffix", "domain_keyword", "domain_regex"):
                d[k] = set()
        if extra.get("domain_only"):
            d["ip_cidr"] = set()
        all_json += emit(extra["name"], d)
        report.append({"name": extra["name"], "mode": "extra", "merged": counts(d)})
        print(extra["name"], "extra", counts(d))
    # legacy aliases: old Classical names keep working for existing configs
    import shutil
    for alias, target in cfg.get("aliases", {}).items():
        for suffix in (".json", "-ip.json"):
            src = os.path.join(OUT, target + suffix)
            if os.path.exists(src):
                dst = os.path.join(OUT, alias + suffix)
                shutil.copyfile(src, dst)
                if dst not in all_json:
                    all_json.append(dst)
        print(alias, "alias of", target)
    # compile .srs if sing-box available
    sb = os.environ.get("SING_BOX", "sing-box")
    compiled = 0
    for path in all_json:
        srs = path[:-5] + ".srs"
        r = subprocess.run([sb, "rule-set", "compile", path, "-o", srs],
                           capture_output=True, text=True)
        if r.returncode != 0:
            print("COMPILE FAIL", path, r.stderr.strip(), file=sys.stderr)
            sys.exit(1)
        compiled += 1
    json.dump(report, open(os.path.join(HERE, "out", "report.json"), "w"),
              ensure_ascii=False, indent=2)
    print(f"OK {len(all_json)} json, {compiled} srs compiled")


if __name__ == "__main__":
    main()
