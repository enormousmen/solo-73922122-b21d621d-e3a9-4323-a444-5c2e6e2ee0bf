#!/usr/bin/env python3
"""接收方离线核验工具：不需要挂载目录，也不需要访问服务端。

用法::

    python3 scripts/verify_receipt.py \\
        --receipt receipt.json --digest dsg1.xxx \\
        --public-key <base64> --key alpha --value a-v2 --snapshot 2

整个文件只依赖标准库和 ``app/merkle.py``/``app/receipts.py`` 中的纯函数，
不会读取 ``SSTABLE_DATA_DIR`` 或任何 JSONL。凭摘要 + 凭证 + 公钥即可核准：

* 键与值是否来自被摘要的表；
* 有效区间 ``[from_seq, to_seq)`` 是否完整（含下一版本/末版锚定）；
* 待回填快照是否落在区间内。

退出码：0 = 全部通过；1 = 核验未通过；2 = 输入/参数错误。
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app.merkle import b64d  # noqa: E402
from app.receipts import decode_digest, verify_receipt  # noqa: E402


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--receipt", required=True, help="凭证 JSON 文件路径")
    parser.add_argument("--digest", help="留存的摘要句柄 dsg1....")
    parser.add_argument("--public-key", required=True, help="Ed25519 公钥 base64")
    parser.add_argument("--key", required=True, help="待核验的键")
    parser.add_argument("--value", required=True, help="待核验的值（null 用字面量 null）")
    parser.add_argument("--snapshot", required=True, type=int, help="待回填快照序号")
    args = parser.parse_args(argv)

    if args.snapshot < 0:
        parser.error("--snapshot 必须是非负整数")

    value = None if args.value == "null" else args.value

    try:
        receipt = json.loads(Path(args.receipt).read_text(encoding="utf-8"))
    except Exception as exc:  # noqa: BLE001
        print(f"无法读取凭证: {exc}", file=sys.stderr)
        return 2

    expected_root = None
    if args.digest:
        try:
            expected_root = decode_digest(args.digest).root
        except Exception as exc:  # noqa: BLE001
            print(f"摘要句柄非法: {exc}", file=sys.stderr)
            return 2

    try:
        public_key = b64d(args.public_key)
    except Exception as exc:  # noqa: BLE001
        print(f"公钥不是合法 base64: {exc}", file=sys.stderr)
        return 2

    outcome = verify_receipt(
        receipt,
        expected_key=args.key,
        expected_value=value,
        snapshot=args.snapshot,
        expected_root=expected_root,
        public_key=public_key,
    )
    print(json.dumps({
        "valid": outcome.valid,
        "authentic": outcome.authentic,
        "checks": outcome.checks,
        "interval": outcome.interval,
        "error": outcome.error,
    }, ensure_ascii=False, indent=2))
    return 0 if outcome.valid else 1


if __name__ == "__main__":
    raise SystemExit(main())
