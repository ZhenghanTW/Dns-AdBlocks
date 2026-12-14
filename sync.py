#!/usr/bin/env python3
"""把 blocklist（如 hagezi）同步到 Cloudflare Zero Trust Gateway。

環境變數（皆可在 GitHub Actions 的 Variables / Secrets 設定）：
  CF_API_TOKEN     必填（Secret）。權限：Account > Zero Trust > Edit
  CF_ACCOUNT_ID    必填（Secret）
  BLOCKLIST_URLS   選填。blocklist 網址，空白或換行分隔；未設定則用 hagezi light
  ALLOWLIST_URLS   選填。allowlist 網址；未設定就不使用白名單
  ALLOW_DOMAINS    選填。直接列出要放行的網域（空白或換行分隔）
  MAX_LISTS        選填。最多使用幾個 list，預設 300（免費帳號實際可用 30 萬筆；
                   若建立時被拒絕，代表你的帳號只有官方文件寫的 100，請改設 100）
  LISTS_PER_POLICY 選填。單一 policy 引用的 list 數，預設 300（即全部放進一條 policy）；
                   若 API 因 expression 過長拒絕，會自動退回 100、再退回 20
  ALLOW_TRUNCATE   選填。設為 1 時，超過額度就截斷而不是報錯（預設報錯）
  MIN_DOMAINS      選填。下載結果少於此數量就中止（防止空檔案清空防護），預設 1000
  DRY_RUN          選填。設為 1 只計算與顯示，不呼叫 Cloudflare API
  LIST_PREFIX / RULE_PREFIX  選填。自訂 list / policy 名稱前綴
"""
import hashlib
import os
import re
import sys

import cfgate

DEFAULT_BLOCKLIST = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt"

LIST_SIZE = 1000          # 標準帳號每個 list 上限 1000 筆

DOMAIN_RE = re.compile(
    r"^(?=.{4,253}$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)+[a-z][a-z0-9-]{1,62}$"
)


def parse_domains(text):
    out = set()
    for line in text.splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        d = line.split()[-1].lower().lstrip("|").rstrip("^.")  # 相容 hosts / adblock 格式
        if DOMAIN_RE.match(d):
            out.add(d)
    return out


def drop_subdomains(domains):
    """Gateway 的 Block 會連子網域一起擋，父網域已在清單時可省略子網域以節省額度。"""
    out = []
    for d in domains:
        parts = d.split(".")
        if any(".".join(parts[i:]) in domains for i in range(1, len(parts) - 1)):
            continue
        out.append(d)
    return sorted(out)


def collect():
    block_urls = cfgate.env_words("BLOCKLIST_URLS") or [DEFAULT_BLOCKLIST]
    blocked = set()
    for url in block_urls:
        got = parse_domains(cfgate.fetch_text(url))
        print(f"  block {url}: {len(got)} domains")
        blocked |= got

    allowed = {d.lower() for d in cfgate.env_words("ALLOW_DOMAINS")}
    for url in cfgate.env_words("ALLOWLIST_URLS"):
        got = parse_domains(cfgate.fetch_text(url))
        print(f"  allow {url}: {len(got)} domains")
        allowed |= got
    if allowed:
        print(f"  allowlist total: {len(allowed)} (removed from blocklist: {len(blocked & allowed)})")
        blocked -= allowed

    min_domains = cfgate.env_int("MIN_DOMAINS", 1000)
    if len(blocked) < min_domains:
        raise RuntimeError(
            f"只取得 {len(blocked)} 筆網域，低於 MIN_DOMAINS={min_domains}，為避免誤清空防護已中止"
        )
    return drop_subdomains(blocked)


def create_policies(list_ids, cfg):
    """建立 DNS block policy。預設每條引用 cfg 個 list；API 拒絕時自動縮小批次重試。"""
    per = cfg
    while True:
        try:
            count = 0
            for i in range(0, len(list_ids), per):
                ids = list_ids[i:i + per]
                expr = " or ".join(f"any(dns.domains[*] in ${x})" for x in ids)
                count += 1
                cfgate.api("POST", "/rules", {
                    "name": f"{cfgate.RULE_PREFIX}-{count:02d}",
                    "description": f"Managed by sync.py (cfg={cfg}) - do not edit",
                    "action": "block",
                    "enabled": True,
                    "filters": ["dns"],
                    "traffic": expr,
                })
            return count, per
        except RuntimeError as e:
            delete_rules()  # 清掉這次嘗試建立到一半的 policy
            smaller = 100 if per > 100 else 20 if per > 20 else None
            if smaller is None:
                raise
            print(f"WARNING: policy 建立失敗（{e}），改為每條 {smaller} 個 list 重試")
            per = smaller


def delete_rules():
    for r in cfgate.managed_rules():
        cfgate.api("DELETE", f"/rules/{r['id']}")


def main():
    print("Downloading lists...")
    domains = collect()

    max_lists = cfgate.env_int("MAX_LISTS", 300)
    cap = max_lists * LIST_SIZE
    if len(domains) > cap:
        msg = f"{len(domains)} 筆網域超過額度上限 {cap}（MAX_LISTS={max_lists} x {LIST_SIZE}）"
        if os.environ.get("ALLOW_TRUNCATE") != "1":
            raise RuntimeError(msg + "。請改用較小的清單，或設定 ALLOW_TRUNCATE=1 接受截斷（依字母序，覆蓋不均）。")
        print(f"WARNING: {msg}，多出的會被截掉。")
        domains = domains[:cap]

    chunks = [domains[i:i + LIST_SIZE] for i in range(0, len(domains), LIST_SIZE)]
    digest = hashlib.sha256("\n".join(domains).encode()).hexdigest()[:16]
    desc = f"hash:{digest}"
    cfg = max(1, cfgate.env_int("LISTS_PER_POLICY", 300))
    print(f"Total {len(domains)} domains -> {len(chunks)} lists (hash {digest})")

    if os.environ.get("DRY_RUN") == "1":
        print("DRY_RUN=1：不呼叫 Cloudflare API，結束。")
        return

    cfgate.require_credentials()
    lists = sorted(cfgate.managed_lists(), key=lambda l: l["name"])
    rules = cfgate.managed_rules()

    lists_ok = len(lists) == len(chunks) and all(l.get("description") == desc for l in lists)
    if lists_ok:
        traffic = " ".join(r.get("traffic") or "" for r in rules)
        policies_ok = (bool(rules)
                       and all(l["id"] in traffic for l in lists)
                       and all(f"cfg={cfg}" in (r.get("description") or "") for r in rules))
        if policies_ok:
            print("Already up to date, nothing to do.")
            return
        print("Lists 已是最新，只重建 policy（不動 lists）")
        delete_rules()
        n, per = create_policies([l["id"] for l in lists], cfg)
        print(f"Created {n} policies (每條 {per} 個 list). Done.")
        return

    n_rules, n_lists = cfgate.purge()
    print(f"Removed {n_rules} old policies and {n_lists} old lists")

    list_ids = []
    for n, chunk in enumerate(chunks, 1):
        res = cfgate.api("POST", "/lists", {
            "name": f"{cfgate.LIST_PREFIX}-{n:03d}",
            "description": desc,
            "type": "DOMAIN",
            "items": [{"value": d} for d in chunk],
        })
        list_ids.append(res["id"])
    print(f"Created {len(list_ids)} lists")

    n, per = create_policies(list_ids, cfg)
    print(f"Created {n} policies (每條 {per} 個 list). Done.")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:  # 不印出 token；錯誤訊息只含 API 回應
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
