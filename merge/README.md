# Merged upstream rule-sets

One pipeline syncs every rule-set from upstream and compiles sing-box
`.json` + `.srs` into `rule/`. Domain and IP entries are always separate
sets (`<name>.json` / `<name>-ip.json`), never Classical-mixed.

## Schedule

`.github/workflows/sync-merge.yml` runs daily at **17:00 UTC**, about
6 hours after the MetaCubeX `sing` branch update (~10:37 UTC observed
2026-12-10). SukkaLab and Google `goog.json` update earlier in the day
and are included in the same run. Manual runs via workflow_dispatch.

## Sources (sources.json)

- MetaCubeX/meta-rules-dat `sing` branch: geosite/geoip/asn sets
- blackmatrix7/ios_rule_script (archived 2026-11-28, frozen): unioned
  with MetaCubeX for wide-coverage categories and gradually replaced;
  `out/report.json` counts blackmatrix-only entries for audit
- SukkaLab/ruleset.skk.moe: domestic-cdn (deduplicated against the
  Baidu/Tencent/BiliBili/Alibaba/JingDong/Huawei/WangSu sets), cdn, ai,
  apple-cn, microsoft-cdn, stream-us, apple_services
- Google official `https://www.gstatic.com/ipranges/goog.json`:
  full file including GCP ranges, re-fetched every run, emitted as
  `google-official-ip`
- gaoyifan china46, pmkol china_domain_list, Loyalsoldier reject-list,
  TG-Twilight AWAvenue, NobyDa WeChat

## Notable sets

- `Schwab`: split out of `category-finance`, includes app domains
- `games-cn` / `games-cn-ip`: category-games-cn + tencent-games +
  netease domains; IP side is Tencent AS45090/AS132203 + NetEase
  AS45062 (game update/server traffic is often IP-direct)
- Legacy aliases `Alibaba_Classical`, `Tencent_Classical`,
  `Global_Classical`, `Apple_Classical` mirror the new sets so
  existing config URLs keep working
- Google is all-proxy including .cn domains; Apple CDN direct
