# Rule converter

自定义代理规则生成仓库，由 GitHub Actions 每天自动更新。

## 分支

- `main`：生成自定义规则，发布到 `dist/`。
- [`egern`](https://github.com/frostmage1250/proxy-rules-converter/tree/egern)：把 Bett（appshubcc/bett-rules）的 classical 规则和本分支 `dist/classical/`、`dist/mihomo/claude.list` 中的自定义规则转换为 Egern 原生 YAML，发布在 `rules/`。

## 产物

```text
dist/mihomo/        # 给 Mihomo 使用
  apns.mrs          # Apple APNs 域名规则（domain）
  apns-ip.mrs       # Apple APNs IP 段（ipcidr）
  claude.list       # classical 文本（含 DOMAIN-KEYWORD / IP-ASN / PROCESS-NAME，无法编码为 .mrs）
  mcdn-block.mrs
  mcdn-block-no-bili.mrs  # 剔除 B 站相关 MCDN/PCDN 域名（给桌面端 Bettbox 使用）
  porn.mrs
  proxy-gfw.mrs
dist/classical/     # 给 egern 分支使用（DOMAIN-SUFFIX,x / DOMAIN,x / IP-CIDR*）
  apns.list
  mcdn-block.list
  mcdn-block-no-bili.list
  porn.list
  proxy-gfw.list
reports/            # summary.json、update-report.md
```

`.mrs` 由官方 Mihomo `convert-ruleset` 从 `build/`（已 gitignore）里的中间文本编译，不再发布 `+.` 格式的 `.list`。

## 自定义规则来源

- **apns**：维护在 `config/apns.list`（对齐 Apple 官方文档的 `identity.apple.com`、`push.apple.com` 与 APNs IPv4/IPv6 子网，并覆盖 `apple-cn` 中的 APNs 关联域名与生产/沙盒调度域 `init-p01md.apple.com`、`init-s01md.apple.com`、`push-apple.com.akadns.net`、`courier-push-apple.com.akadns.net`、`courier-sandbox-push-apple.com.akadns.net`），分别编译为 `dist/mihomo/apns.mrs`（domain）和 `dist/mihomo/apns-ip.mrs`（ipcidr），完整 classical 文本输出到 `dist/classical/apns.list` 供 `egern` 分支使用。
- **claude**：Bett `geosite/anthropic` 在前，追加 `config/claude-supplement.list`（可直接编辑，只允许 DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / IP-ASN），完全相同的行只保留第一次出现，最后固定追加 `PROCESS-NAME,claude.exe`。
- **mcdn-block / mcdn-block-no-bili**：`config/mcdn-block.list` 的四个后缀在前，合并 AdGuard-AntiPCDN-Rules（跳过 `sources.json` 中排除的通配规则），只去除完全相同的规则，输出完整版 `mcdn-block`（供 Egern 等使用）；同时按 `sources.json` 中的 `bilibili_excluded_domains` 剔除 B 站相关域名，额外输出 `mcdn-block-no-bili`（供桌面端 Bettbox 使用）。
- **porn**：按 `config/pron-sites.json` 从 Bett `category-porn` 中筛选站点域名，并追加 `config/porn-supplement.list` 中的自定义补充规则（只允许 `DOMAIN` / `DOMAIN-SUFFIX`）；排除所有正则规则和 E-Hentai / ExHentai。
- **proxy-gfw**：拉取 Repcz/Tool（`X` 分支 `mihomo/Rules/ProxyGFW.list`），仅保留规范的 `DOMAIN` / `DOMAIN-SUFFIX` 规则并剔除 `DOMAIN-KEYWORD` 与 `IP-CIDR` / `IP-CIDR6`，分别输出为 `dist/mihomo/proxy-gfw.mrs`（domain）和 `dist/classical/proxy-gfw.list` 供 `egern` 分支使用。

## 工作流

- `update-rules.yml`：每天 UTC 02:23（另可手动运行，或推送 `config/`、`src/`、`tests/` 等时触发）。推送触发时先跑单元测试，然后生成全部产物，有变化才提交 `dist/` 和 `reports/`。
- `update-egern.yml`：每天 UTC 02:50。GitHub 定时任务只从默认分支触发，所以入口放在 `main`；它检出 `egern` 分支，运行该分支的 `src/build_rules.py`，有变化才提交并推送 `rules/`。

## 本地运行

```sh
python -m pip install --requirement requirements.txt
python -m unittest discover -s tests -v
python src/convert_rules.py      # 生成 claude.list、dist/classical/*、reports/ 和 build/ 中间文本
python src/convert_mrs.py        # 需要 Mihomo（--mihomo、MIHOMO_BIN 或 PATH）
```
