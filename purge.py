#!/usr/bin/env python3
"""完整刪除本專案建立的 Gateway policies 與 lists（僅限名稱前綴相符者）。

為避免誤觸，必須明確確認：
  本機：  CONFIRM=DELETE python purge.py      或   python purge.py --yes
  Actions：手動觸發 purge 工作流程，並在 confirm 欄位輸入 DELETE
"""
import os
import sys

import cfgate


def main():
    if os.environ.get("CONFIRM") != "DELETE" and "--yes" not in sys.argv:
        raise SystemExit("已中止：請設定 CONFIRM=DELETE 或加上 --yes 才會執行刪除。")
    cfgate.require_credentials()
    rules, lists = cfgate.managed_rules(), cfgate.managed_lists()
    print(f"即將刪除 {len(rules)} 條 policy（前綴 {cfgate.RULE_PREFIX}-）"
          f"與 {len(lists)} 個 list（前綴 {cfgate.LIST_PREFIX}-）")
    n_rules, n_lists = cfgate.purge()
    print(f"已刪除 {n_rules} 條 policy、{n_lists} 個 list。")


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        print(f"ERROR: {e}", file=sys.stderr)
        sys.exit(1)
