# Generated rule report

- Conversion policy: syntax only; source order kept; only identical rules are deduplicated.
- Unsupported syntax and required normalization fail the build.

## pron

- category-porn domain rules: 6521; regex rules excluded: 140.
- Selected websites: 26; selected domain rules: 76; supplement rules (config/porn-supplement.list): 2.
- Source scope: category-porn selection + local supplement; E-Hentai and ExHentai excluded.
- Output rules: 78 (dist/mihomo/porn.mrs, dist/classical/porn.list).

## MCDN block

- Local rules: 4; accepted AdGuard rules: 40.
- Identical duplicates removed: 2.
- User-excluded rules omitted (2): ||*pcdn*.biliapi.net^$important, ||*pcdn*.youku.com^$important.
- Output rules: 42 (dist/mihomo/mcdn-block.mrs, dist/classical/mcdn-block.list).
- No-Bilibili variant excluded domains (6): mcdn.bilivideo.com, mcdn.bilivideo.cn, edge.mountaintoys.cn, h2.smtcdns.net, szbdyd.com, mountaintoys.cn; removed entries: 6.
- No-Bilibili output rules: 36 (dist/mihomo/mcdn-block-no-bili.mrs, dist/classical/mcdn-block-no-bili.list).

## Claude

- Bett Anthropic rules: 21; supplement rules (config/claude-supplement.list): 22.
- Identical duplicates removed: 8.
- Output rules: 36, ending with PROCESS-NAME,claude.exe (dist/mihomo/claude.list).

## APNs

- Domain rules: 3 (dist/mihomo/apns.mrs); IP-CIDR rules: 9 (dist/mihomo/apns-ip.mrs).
- Classical output rules: 12 (dist/classical/apns.list).

## ProxyGFW

- Repcz ProxyGFW domain rules: 7842; keywords excluded: 32; IP-CIDR rules excluded: 83.
- Identical duplicates removed: 0.
- Output rules: 7842 (dist/mihomo/proxy-gfw.mrs, dist/classical/proxy-gfw.list).
