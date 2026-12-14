"""共用函式：只使用 Python 標準函式庫（零第三方套件，沒有供應鏈風險）。"""
import json
import os
import time
import urllib.error
import urllib.request

ACCOUNT_ID = os.environ.get("CF_ACCOUNT_ID", "")
API_TOKEN = os.environ.get("CF_API_TOKEN", "")
BASE = f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_ID}/gateway"

LIST_PREFIX = os.environ.get("LIST_PREFIX") or "adblock-list"
RULE_PREFIX = os.environ.get("RULE_PREFIX") or "adblock-policy"

USER_AGENT = "cf-gateway-adblock/1.0"
MAX_DOWNLOAD_BYTES = 50 * 1024 * 1024


def env_words(name):
    """讀取以空白/換行分隔的環境變數；未設定或空字串都回傳空 list。"""
    return (os.environ.get(name) or "").split()


def env_int(name, default):
    value = (os.environ.get(name) or "").strip()
    return int(value) if value else default


def require_credentials():
    if not ACCOUNT_ID or not API_TOKEN:
        raise SystemExit("CF_ACCOUNT_ID 與 CF_API_TOKEN 為必填環境變數")


def request(method, path, body=None):
    data = json.dumps(body).encode() if body is not None else None
    headers = {
        "Authorization": f"Bearer {API_TOKEN}",
        "Content-Type": "application/json",
        "User-Agent": USER_AGENT,
    }
    for attempt in range(5):
        req = urllib.request.Request(BASE + path, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                payload = json.load(resp)
            break
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and attempt < 4:
                time.sleep(5 * 2 ** attempt)
                continue
            detail = e.read().decode(errors="replace")[:500]
            raise RuntimeError(f"{method} {path} -> HTTP {e.code}: {detail}") from None
        except urllib.error.URLError as e:
            if attempt < 4:
                time.sleep(5 * 2 ** attempt)
                continue
            raise RuntimeError(f"{method} {path} -> {e.reason}") from None
    if payload.get("success") is False:
        raise RuntimeError(f"{method} {path} -> {payload.get('errors')}")
    return payload


def api(method, path, body=None):
    return request(method, path, body).get("result")


def api_all(path):
    """GET 並依 result_info.total_pages 走完所有分頁（超過 100 個 list 時必要）。以 id 去重。"""
    items, page = {}, 1
    while True:
        sep = "&" if "?" in path else "?"
        payload = request("GET", f"{path}{sep}page={page}")
        batch = payload.get("result") or []
        for it in batch:
            items[it["id"]] = it
        total_pages = (payload.get("result_info") or {}).get("total_pages") or 1
        if page >= total_pages or not batch:
            return list(items.values())
        page += 1


def fetch_text(url):
    """只允許 https，限制大小，失敗自動重試。"""
    if not url.startswith("https://"):
        raise ValueError(f"只允許 https 網址：{url}")
    last = None
    for attempt in range(3):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read(MAX_DOWNLOAD_BYTES + 1)
            if len(raw) > MAX_DOWNLOAD_BYTES:
                raise RuntimeError(f"檔案過大：{url}")
            return raw.decode("utf-8", errors="replace")
        except (urllib.error.URLError, TimeoutError) as e:
            last = e
            time.sleep(3 * (attempt + 1))
    raise RuntimeError(f"下載失敗 {url}: {last}")


def managed_rules():
    return [r for r in api_all("/rules") if r["name"].startswith(RULE_PREFIX + "-")]


def managed_lists():
    return [l for l in api_all("/lists") if l["name"].startswith(LIST_PREFIX + "-")]


def purge():
    """只刪除名稱符合前綴的 policy 與 list，不會動到你手動建立的其他項目。
    順序：先 policy 再 list（被引用的 list 無法刪除）。"""
    rules, lists = managed_rules(), managed_lists()
    for r in rules:
        api("DELETE", f"/rules/{r['id']}")
    for l in lists:
        api("DELETE", f"/lists/{l['id']}")
    return len(rules), len(lists)
