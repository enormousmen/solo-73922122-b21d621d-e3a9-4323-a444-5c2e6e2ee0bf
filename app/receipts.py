"""按所选 SSTable 生成摘要、版本区间与可离线核验的凭证。

摘要句柄（digest token）
------------------------
``dsg1.<base64url(JSON)>``，JSON 含：
``{"v":1,"files":[...],"root":...,"row_count":...,"key_count":...,"tree_height":...}``
句柄不含任何键名/值，可作为“摘要”交付；接收方留存后即可在换表后继续核验
旧凭证，无需服务端配合。

凭证（receipt）
---------------
服务端私钥（Ed25519）对凭证载荷签名，载荷包含：

* ``merkle_root`` / ``row_count`` / ``key_count`` / ``tree_height``：整表摘要；
* ``key`` / ``seq`` / ``value_hash``：命中版本；
* ``interval``：``[from_seq, to_seq)``，``to_seq = null`` 表示末版无上界；
* ``proof``：命中叶子在**该键子树**中的包含证明；
* ``next_proof``：同键下一版本叶子（若存在）的包含证明，用来证明上界确实是
  下一版本——无论它是删除、同值还是新值都会截断区间；
* ``key_proof``：该键在键索引树中的包含证明，把子树根锚定到整表根。

三类证明的旁证都只含同一键子树 / 键索引路径上的哈希，不含其他键的明文。
哈希总数 = ``2*ceil(log2(该键版本数)) + ceil(log2(键数))``（末版少一组），
上界 ``3*ceil(log2(总行数))``，随总行数按对数增长。
"""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any

from .core import Line, Store, StoreError
from .merkle import (
    EMPTY_ROOT,
    RECEIPT_SCHEME,
    RECEIPT_TYPE,
    RECEIPT_VERSION,
    SigningKey,
    b64d,
    b64e,
    b64url_decode,
    b64url_encode,
    canonical_json,
    ceil_log2,
    key_leaf_hash,
    merkle_path,
    merkle_root_of,
    receipt_message,
    row_leaf_hash,
    sha256_hex,
    value_hash,
    verify,
    verify_merkle_path,
)

DIGEST_PREFIX = "dsg1."
DIGEST_VERSION = 1
MAX_TOKEN_CHARS = 16384

# 演示用固定种子：保证容器重启后旧凭证仍可核验；生产必须显式注入种子。
_DEV_SEED = hashlib.sha256(b"sstable-demo-receipts-v1-not-for-production").digest()


class DigestError(ValueError):
    """摘要句柄非法。"""


class DigestMismatch(ValueError):
    """摘要与当前挂载表不符（换表/文件变化），拒绝签发。"""


# ---------------------------------------------------------------------------
# 签名密钥
# ---------------------------------------------------------------------------

def load_signing_key(seed_hex: str | None = None) -> SigningKey:
    if seed_hex:
        try:
            seed = bytes.fromhex(seed_hex)
        except ValueError as exc:
            raise ValueError("RECEIPT_SIGNING_SEED 必须是十六进制字符串") from exc
        if len(seed) != 32:
            raise ValueError("RECEIPT_SIGNING_SEED 必须是 32 字节（64 个十六进制字符）")
    else:
        seed = _DEV_SEED
    return SigningKey.from_seed(seed)


def key_id_for(public_key: bytes) -> str:
    return sha256_hex(b"\x00keyid" + public_key)


# ---------------------------------------------------------------------------
# 建树
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class KeyVersion:
    seq: int
    value: Any
    value_hash: str
    leaf_index: int  # 在该键子树中的位置


@dataclass(frozen=True)
class KeyNode:
    key: str
    versions: tuple[KeyVersion, ...]
    leaf_hashes: tuple[str, ...]
    subtree_root: str
    index: int  # 在键索引树中的位置


@dataclass(frozen=True)
class TableDigest:
    files: tuple[str, ...]
    rows: tuple[Line, ...]
    keys: tuple[KeyNode, ...]
    key_leaf_hashes: tuple[str, ...]
    root: str
    row_count: int
    tree_height: int

    @property
    def key_count(self) -> int:
        return len(self.keys)

    def key_node(self, key: str) -> KeyNode | None:
        for node in self.keys:
            if node.key == key:
                return node
        # keys 有序，可用二分，但键数很小，线性即可
        return None


def build_table(store: Store, files: list[str]) -> TableDigest:
    """加载所选表并构造两级 Merkle 摘要。值必须是字符串或 null。"""
    all_names = store.list_files()
    selected = sorted(files)
    if len(selected) != len(set(selected)):
        raise StoreError("提交的文件名存在重复")
    unknown = sorted(set(selected) - set(all_names))
    if unknown:
        raise StoreError(f"文件不存在: {', '.join(unknown)}")
    if not selected:
        raise StoreError("至少选择一个文件")

    per_file = store.load_files()  # 全量校验（跨文件序号/行数限制）
    rows: list[Line] = []
    for name in selected:
        for line in per_file[name]:
            if line.value is not None and not isinstance(line.value, str):
                raise StoreError(
                    f"{line.source} 中 key {line.key!r} seq {line.seq} 的 value "
                    "必须是字符串或 null（试用表限制）"
                )
            rows.append(line)
    rows.sort(key=lambda ln: (ln.key, ln.seq))

    grouped: dict[str, list[Line]] = {}
    for line in rows:
        grouped.setdefault(line.key, []).append(line)

    key_nodes: list[KeyNode] = []
    key_leaf_hashes: list[str] = []
    for index, key in enumerate(sorted(grouped)):
        versions: list[KeyVersion] = []
        leaf_hashes: list[str] = []
        for leaf_index, line in enumerate(grouped[key]):
            vh = value_hash(line.value)
            versions.append(
                KeyVersion(
                    seq=line.seq, value=line.value, value_hash=vh, leaf_index=leaf_index
                )
            )
            leaf_hashes.append(row_leaf_hash(key, line.seq, vh))
        subtree_root = merkle_root_of(leaf_hashes)
        key_nodes.append(
            KeyNode(
                key=key,
                versions=tuple(versions),
                leaf_hashes=tuple(leaf_hashes),
                subtree_root=subtree_root,
                index=index,
            )
        )
        key_leaf_hashes.append(key_leaf_hash(key, subtree_root, len(versions)))

    root = merkle_root_of(key_leaf_hashes) if key_leaf_hashes else EMPTY_ROOT
    return TableDigest(
        files=tuple(selected),
        rows=tuple(rows),
        keys=tuple(key_nodes),
        key_leaf_hashes=tuple(key_leaf_hashes),
        root=root,
        row_count=len(rows),
        tree_height=ceil_log2(len(rows)),
    )


# ---------------------------------------------------------------------------
# 摘要句柄
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class DigestRef:
    files: tuple[str, ...]
    root: str
    row_count: int
    key_count: int
    tree_height: int


def encode_digest(table: TableDigest) -> str:
    payload = {
        "v": DIGEST_VERSION,
        "files": list(table.files),
        "root": table.root,
        "row_count": table.row_count,
        "key_count": table.key_count,
        "tree_height": table.tree_height,
    }
    return DIGEST_PREFIX + b64url_encode(canonical_json(payload))


def decode_digest(token: str) -> DigestRef:
    if not isinstance(token, str) or not token:
        raise DigestError("摘要句柄不能为空")
    if len(token) > MAX_TOKEN_CHARS:
        raise DigestError("摘要句柄过长")
    if not token.startswith(DIGEST_PREFIX):
        raise DigestError("摘要句柄前缀应为 dsg1.")
    try:
        payload = json.loads(b64url_decode(token[len(DIGEST_PREFIX):]).decode("utf-8"))
    except Exception as exc:  # noqa: BLE001
        raise DigestError("摘要句柄不是合法的 base64url JSON") from exc
    if not isinstance(payload, dict) or payload.get("v") != DIGEST_VERSION:
        raise DigestError("摘要句柄版本非法")

    files = payload.get("files")
    root = payload.get("root")
    row_count = payload.get("row_count")
    key_count = payload.get("key_count")
    tree_height = payload.get("tree_height")

    def _is_count(x: Any) -> bool:
        return isinstance(x, int) and not isinstance(x, bool) and x >= 0

    if (
        not isinstance(files, list)
        or not files
        or len(files) > 8
        or any(not isinstance(f, str) or not f for f in files)
        or len(set(files)) != len(files)
    ):
        raise DigestError("摘要句柄中的文件列表非法")
    if (
        not isinstance(root, str)
        or len(root) != 64
        or any(c not in "0123456789abcdef" for c in root)
    ):
        raise DigestError("摘要句柄中的根哈希非法")
    if not _is_count(row_count) or not _is_count(key_count) or not _is_count(tree_height):
        raise DigestError("摘要句柄中的计数非法")
    if key_count > row_count or tree_height != ceil_log2(row_count):
        raise DigestError("摘要句柄中的计数自相矛盾")
    return DigestRef(
        files=tuple(sorted(files)),
        root=root,
        row_count=row_count,
        key_count=key_count,
        tree_height=tree_height,
    )


def resolve_digest(store: Store, token: str) -> tuple[DigestRef, TableDigest]:
    """按句柄重算当前所选表；与句柄记录不符则拒发（换表检测）。"""
    ref = decode_digest(token)
    try:
        table = build_table(store, list(ref.files))
    except StoreError as exc:
        raise DigestMismatch(f"所选表已不可用: {exc}") from exc
    if (
        table.root != ref.root
        or table.row_count != ref.row_count
        or table.key_count != ref.key_count
    ):
        raise DigestMismatch(
            "摘要与当前挂载表不符（表内容已更换），已拒绝签发凭证；"
            "此前发出的凭证仍可按原摘要离线核验"
        )
    return ref, table


# ---------------------------------------------------------------------------
# 区间与凭证
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VersionInterval:
    from_seq: int
    to_seq: int | None  # None = 无上界（末版）

    def contains(self, snapshot: int) -> bool:
        return snapshot >= self.from_seq and (
            self.to_seq is None or snapshot < self.to_seq
        )

    def as_dict(self) -> dict[str, Any]:
        return {
            "from_seq": self.from_seq,
            "to_seq": self.to_seq,
            "lower": "inclusive",
            "upper": "exclusive" if self.to_seq is not None else "unbounded",
        }


@dataclass(frozen=True)
class Hit:
    version: KeyVersion
    interval: VersionInterval
    next_version: KeyVersion | None
    proof: list[str]
    next_proof: list[str] | None


def lookup_version(table: TableDigest, key: str, snapshot: int) -> Hit | None:
    """选粉表内命中版本；无可见值（无行或命中删除）返回 None。

    区间上界取同键**下一版本序号**——删除、同值、新值一视同仁地截断。
    末版 ``to_seq = None``。
    """
    node = table.key_node(key)
    if node is None:
        return None
    winner: KeyVersion | None = None
    nxt: KeyVersion | None = None
    for version in node.versions:  # 已按 seq 升序
        if version.seq <= snapshot:
            winner = version
        elif winner is not None:
            nxt = version
            break
    if winner is None or winner.value is None:
        return None
    interval = VersionInterval(
        from_seq=winner.seq, to_seq=nxt.seq if nxt is not None else None
    )
    return Hit(
        version=winner,
        interval=interval,
        next_version=nxt,
        proof=merkle_path(node.leaf_hashes, winner.leaf_index),
        next_proof=(
            merkle_path(node.leaf_hashes, nxt.leaf_index) if nxt is not None else None
        ),
    )


def issue_receipt(
    signing_key: SigningKey,
    *,
    table: TableDigest,
    key: str,
    hit: Hit,
    issued_at: str | None = None,
) -> dict[str, Any]:
    node = table.key_node(key)
    assert node is not None
    receipt: dict[str, Any] = {
        "type": RECEIPT_TYPE,
        "version": RECEIPT_VERSION,
        "scheme": RECEIPT_SCHEME,
        "merkle_root": table.root,
        "subtree_root": node.subtree_root,
        "row_count": table.row_count,
        "key_count": table.key_count,
        "tree_height": table.tree_height,
        "key": key,
        "seq": hit.version.seq,
        "value_hash": hit.version.value_hash,
        "interval": {
            "from_seq": hit.interval.from_seq,
            "to_seq": hit.interval.to_seq,
        },
        "proof": {
            "leaf_index": hit.version.leaf_index,
            "leaf_count": len(node.versions),
            "sibling_hashes": list(hit.proof),
        },
        "next": (
            {
                "seq": hit.next_version.seq,
                "value_hash": hit.next_version.value_hash,
                "leaf_index": hit.next_version.leaf_index,
                "sibling_hashes": list(hit.next_proof),
            }
            if hit.next_version is not None
            else None
        ),
        "key_proof": {
            "leaf_index": node.index,
            "leaf_count": table.key_count,
            "sibling_hashes": merkle_path(table.key_leaf_hashes, node.index),
        },
        "key_id": key_id_for(signing_key.public_key),
        "issued_at": issued_at
        or datetime.now(timezone.utc)
        .replace(microsecond=0)
        .isoformat()
        .replace("+00:00", "Z"),
    }
    receipt["signature"] = b64e(signing_key.sign(receipt_message(receipt)))
    return receipt


# ---------------------------------------------------------------------------
# 离线核验
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class VerifyOutcome:
    valid: bool
    authentic: bool
    checks: dict[str, bool | None]
    interval: dict[str, Any] | None
    error: str | None = None


def verify_receipt(
    receipt: dict[str, Any],
    *,
    expected_key: str,
    expected_value: Any,
    snapshot: int,
    expected_root: str | None = None,
    expected_row_count: int | None = None,
    expected_key_count: int | None = None,
    expected_tree_height: int | None = None,
    public_key: bytes | None = None,
    signing_key: SigningKey | None = None,
) -> VerifyOutcome:
    """离线核验凭证：不读取任何 SSTable。

    检查项：
    ``signature``/``key_id`` — 签名与密钥标识；
    ``digest`` — 凭证根等于调用方留存的摘要（给出 ``expected_root`` 时）；
    ``key``/``value``/``value_type`` — 键与值一致（值仅允许字符串或 null）；
    ``proof`` — 命中叶子可重算出该键子树根；
    ``next_proof`` — 下一版本叶子可重算出同一子树根（证明上界）；
    ``interval_next`` — 存在下一版本时，``to_seq`` 恰为其序号；
    ``interval_last`` — 无下一版本时，``to_seq`` 为空；
    ``interval_anchor`` — 子树根 = 命中版本序号起，同键下一版本止；
    ``key_proof`` — 键子树根锚定到整表根；
    ``counts`` — 行数/键数/树高/哈希数与摘要一致；
    ``snapshot_in_interval`` — 待回填快照落在 ``[from_seq, to_seq)`` 内。
    """
    checks: dict[str, bool | None] = {}
    if not isinstance(receipt, dict):
        return VerifyOutcome(False, False, {"structure": False}, None, "凭证必须是 JSON 对象")

    pk = public_key if public_key is not None else (
        signing_key.public_key if signing_key is not None else None
    )
    if pk is None:
        return VerifyOutcome(False, False, {"public_key": False}, None, "缺少公钥")

    def _int(x: Any) -> bool:
        return isinstance(x, int) and not isinstance(x, bool)

    # --- 结构 ---
    structure_ok = (
        receipt.get("type") == RECEIPT_TYPE
        and receipt.get("version") == RECEIPT_VERSION
        and receipt.get("scheme") == RECEIPT_SCHEME
        and isinstance(receipt.get("merkle_root"), str)
        and isinstance(receipt.get("subtree_root"), str)
        and isinstance(receipt.get("key"), str)
        and _int(receipt.get("seq"))
        and isinstance(receipt.get("value_hash"), str)
        and isinstance(receipt.get("issued_at"), str)
        and isinstance(receipt.get("signature"), str)
        and _int(receipt.get("row_count"))
        and _int(receipt.get("key_count"))
        and _int(receipt.get("tree_height"))
        and isinstance(receipt.get("interval"), dict)
        and isinstance(receipt.get("proof"), dict)
        and isinstance(receipt.get("key_proof"), dict)
    )
    interval_raw = receipt.get("interval") if isinstance(receipt.get("interval"), dict) else {}
    proof_raw = receipt.get("proof") if isinstance(receipt.get("proof"), dict) else {}
    key_proof_raw = (
        receipt.get("key_proof") if isinstance(receipt.get("key_proof"), dict) else {}
    )
    next_raw = receipt.get("next")
    if next_raw is not None and not isinstance(next_raw, dict):
        structure_ok = False
    structure_ok = structure_ok and (
        _int(interval_raw.get("from_seq"))
        and (
            interval_raw.get("to_seq") is None
            or _int(interval_raw.get("to_seq"))
        )
        and _int(proof_raw.get("leaf_index"))
        and _int(proof_raw.get("leaf_count"))
        and isinstance(proof_raw.get("sibling_hashes"), list)
        and all(isinstance(s, str) for s in proof_raw.get("sibling_hashes", []))
        and _int(key_proof_raw.get("leaf_index"))
        and _int(key_proof_raw.get("leaf_count"))
        and isinstance(key_proof_raw.get("sibling_hashes"), list)
        and all(isinstance(s, str) for s in key_proof_raw.get("sibling_hashes", []))
    )
    if isinstance(next_raw, dict):
        structure_ok = structure_ok and (
            _int(next_raw.get("seq"))
            and isinstance(next_raw.get("value_hash"), str)
            and _int(next_raw.get("leaf_index"))
            and isinstance(next_raw.get("sibling_hashes"), list)
            and all(isinstance(s, str) for s in next_raw.get("sibling_hashes", []))
        )
    checks["structure"] = structure_ok
    if not structure_ok:
        return VerifyOutcome(False, False, checks, None, "凭证结构不合法")

    # --- 签名与密钥标识 ---
    try:
        signature = b64d(receipt["signature"])
    except Exception:  # noqa: BLE001
        signature = b""
    checks["signature"] = verify(pk, receipt_message(receipt), signature)
    checks["key_id"] = receipt.get("key_id") == key_id_for(pk)

    # --- 摘要 ---
    root = receipt["merkle_root"]
    checks["digest"] = None if expected_root is None else root == expected_root

    # --- 键/值 ---
    checks["key"] = receipt["key"] == expected_key
    checks["value_type"] = expected_value is None or isinstance(expected_value, str)
    checks["value"] = bool(checks["value_type"]) and (
        value_hash(expected_value) == receipt["value_hash"]
    )

    # --- 命中叶子的包含证明 ---
    key = receipt["key"]
    seq = receipt["seq"]
    leaf_count = proof_raw["leaf_count"]
    subtree_root = receipt.get("subtree_root")
    if not isinstance(subtree_root, str):
        for name in (
            "proof", "next_proof", "key_proof", "anchor_from", "interval_next",
            "interval_last", "interval_anchor", "counts", "snapshot_in_interval",
        ):
            checks[name] = False
        return VerifyOutcome(False, False, checks, None, "凭证缺少子树根（subtree_root）")

    checks["proof"] = verify_merkle_path(
        row_leaf_hash(key, seq, receipt["value_hash"]),
        proof_raw["leaf_index"],
        leaf_count,
        proof_raw["sibling_hashes"],
        subtree_root,
    )
    key_leaf = key_leaf_hash(key, subtree_root, leaf_count)
    checks["key_proof"] = verify_merkle_path(
        key_leaf,
        key_proof_raw["leaf_index"],
        key_proof_raw["leaf_count"],
        key_proof_raw["sibling_hashes"],
        root,
    )

    # --- 下一版本：证明区间上界 ---
    from_seq = interval_raw["from_seq"]
    to_seq = interval_raw.get("to_seq")
    checks["anchor_from"] = from_seq == seq
    if isinstance(next_raw, dict):
        next_seq = next_raw["seq"]
        next_leaf = row_leaf_hash(key, next_seq, next_raw["value_hash"])
        checks["next_proof"] = verify_merkle_path(
            next_leaf,
            next_raw["leaf_index"],
            leaf_count,
            next_raw["sibling_hashes"],
            subtree_root,
        )
        # 子树叶子按 seq 升序，因此“索引恰好紧随其后”即“同键下一版本”
        checks["next_adjacent"] = next_raw["leaf_index"] == proof_raw["leaf_index"] + 1
        checks["interval_next"] = to_seq == next_seq and next_seq > seq
        checks["interval_last"] = True
    else:
        # 末版：命中叶子必须是子树最后一个，且上界必须为空
        checks["next_proof"] = True
        checks["next_adjacent"] = True
        checks["interval_next"] = True
        checks["interval_last"] = (
            to_seq is None and proof_raw["leaf_index"] == leaf_count - 1
        )
    checks["interval_anchor"] = (
        checks["anchor_from"]
        and checks["next_adjacent"] is True
        and checks["interval_next"] is True
        and checks["interval_last"] is True
        and (checks["next_proof"] is True or isinstance(next_raw, dict))
    )

    # --- 计数与哈希规模 ---
    row_count = receipt["row_count"]
    key_count = receipt["key_count"]
    key_leaf_count = key_proof_raw["leaf_count"]
    expected_hashes = (
        2 * ceil_log2(leaf_count) + ceil_log2(key_count)
        if isinstance(next_raw, dict)
        else ceil_log2(leaf_count) + ceil_log2(key_count)
    )
    checks["counts"] = (
        leaf_count >= 1
        and key_count >= 1
        and key_leaf_count == key_count
        and row_count >= leaf_count
        and key_count <= row_count
        and receipt["tree_height"] == ceil_log2(row_count)
        and len(proof_raw["sibling_hashes"]) == ceil_log2(leaf_count)
        and len(key_proof_raw["sibling_hashes"]) == ceil_log2(key_count)
        and (
            not isinstance(next_raw, dict)
            or len(next_raw["sibling_hashes"]) == ceil_log2(leaf_count)
        )
        # 哈希总数随总行数按对数增长：≤ 3*ceil(log2(row_count))
        and expected_hashes <= 3 * ceil_log2(row_count)
    )
    # 若调用方另有留存的摘要句柄元信息，一并核对（属“摘要归属”而非凭证真伪）
    checks["digest_meta"] = (
        None
        if expected_row_count is None
        and expected_key_count is None
        and expected_tree_height is None
        else (
            (expected_row_count is None or row_count == expected_row_count)
            and (expected_key_count is None or key_count == expected_key_count)
            and (
                expected_tree_height is None
                or receipt["tree_height"] == expected_tree_height
            )
        )
    )

    # --- 区间包含待回填快照 ---
    contains = from_seq <= snapshot and (to_seq is None or snapshot < to_seq)
    checks["snapshot_in_interval"] = contains
    interval = {
        "from_seq": from_seq,
        "to_seq": to_seq,
        "lower": "inclusive",
        "upper": "exclusive" if to_seq is not None else "unbounded",
        "contains_snapshot": contains,
    }

    # --- 凭证本身是否真实 ---
    # 签名、密钥标识、包含证明、键索引证明、计数与区间锚定全对，只取决于
    # 凭证与公钥；摘要是否属于“我方留存的表”与快照是否落在区间内另行报告。
    authenticity_checks = (
        "structure", "signature", "key_id", "key", "value_type", "value",
        "proof", "key_proof", "anchor_from", "next_proof", "next_adjacent",
        "interval_next", "interval_last", "interval_anchor", "counts",
    )
    authentic = all(checks.get(name) is True for name in authenticity_checks)

    evaluated = [ok for ok in checks.values() if ok is not None]
    valid = bool(evaluated) and all(evaluated)
    error = None if valid else "核验未通过: " + ", ".join(
        name for name, ok in checks.items() if ok is False
    )
    return VerifyOutcome(
        valid=valid, authentic=authentic, checks=checks, interval=interval, error=error
    )
