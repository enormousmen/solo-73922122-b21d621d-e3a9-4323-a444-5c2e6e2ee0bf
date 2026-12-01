"""Merkle 摘要与 Ed25519 凭证原语（纯标准库）。

摘要结构（``sstable-key-nested-merkle-v1``）
------------------------------------------
1. **键子树**：每个 key 的全部行按 ``seq`` 升序作为叶子，叶子哈希绑定
   ``(key, seq, value_hash)``；注意叶子只含值的哈希，不含原值。
2. **键索引树**：所有 key 按字典序作为叶子，叶子哈希绑定
   ``(key, 键子树根, 版本数)``；其根即整表摘要 ``merkle_root``。

证明“某键下一版本”时只需同一键子树内的相邻叶子，因此旁证里永远不会出现
其他键的键名或值。每个证明的旁证数 = 树高 = ``ceil(log2(叶子数))``，
凭证中哈希总数随总行数按对数增长。

``Ed25519`` 为 RFC 8032 的最小实现，仅用于给凭证签名；已用标准测试向量校验。
它没有做常量时间/侧信道加固，正式环境应换成经过审计的库或 KMS。
"""

from __future__ import annotations

import base64
import hashlib
import json
from dataclasses import dataclass
from typing import Any, Sequence

# ---------------------------------------------------------------------------
# Ed25519（RFC 8032）
# ---------------------------------------------------------------------------

_P = 2**255 - 19
_L = 2**252 + 27742317777372353535851937790883648493
_D = -121665 * pow(121666, _P - 2, _P) % _P
_I = pow(2, (_P - 1) // 4, _P)


def _inv(x: int) -> int:
    return pow(x, _P - 2, _P)


def _xrecover(y: int) -> int:
    xx = (y * y - 1) * _inv(_D * y * y + 1) % _P
    x = pow(xx, (_P + 3) // 8, _P)
    if (x * x - xx) % _P != 0:
        x = (x * _I) % _P
    if x % 2 != 0:
        x = _P - x
    return x


_BY = 4 * _inv(5) % _P
_BX = _xrecover(_BY)
_B = (_BX % _P, _BY % _P, 1, (_BX * _BY) % _P)


def _edwards_add(p: tuple[int, int, int, int], q: tuple[int, int, int, int]):
    x1, y1, z1, t1 = p
    x2, y2, z2, t2 = q
    a = (y1 - x1) * (y2 - x2) % _P
    b = (y1 + x1) * (y2 + x2) % _P
    c = t1 * 2 * _D * t2 % _P
    d = z1 * 2 * z2 % _P
    e, f, g, h = b - a, d - c, d + c, b + a
    return (e * f % _P, g * h % _P, f * g % _P, e * h % _P)


def _edwards_mul(s: int, p: tuple[int, int, int, int]):
    q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            q = _edwards_add(q, p)
        p = _edwards_add(p, p)
        s >>= 1
    return q


def _encode_point(p: tuple[int, int, int, int]) -> bytes:
    x, y, z, _t = p
    zi = _inv(z)
    x, y = x * zi % _P, y * zi % _P
    bits = [(y >> i) & 1 for i in range(255)]
    bits.append(x & 1)
    return bytes(sum(bits[i * 8 + j] << j for j in range(8)) for i in range(32))


def _decode_point(s: bytes) -> tuple[int, int, int, int]:
    if len(s) != 32:
        raise ValueError("point must be 32 bytes")
    bits = [(s[i // 8] >> (i % 8)) & 1 for i in range(256)]
    y = sum(bits[i] << i for i in range(255))
    x = _xrecover(y)
    if x & 1 != bits[255]:
        x = _P - x
    if (y * y - x * x - 1 - _D * x * x * y * y) % _P != 0:
        raise ValueError("point not on curve")
    return (x, y, 1, x * y % _P)


def _hash_to_scalar(*chunks: bytes) -> int:
    h = hashlib.sha512(b"".join(chunks)).digest()
    return int.from_bytes(h, "little") % _L


@dataclass(frozen=True)
class SigningKey:
    seed: bytes  # 32 bytes
    public_key: bytes

    @classmethod
    def from_seed(cls, seed: bytes) -> "SigningKey":
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        h = hashlib.sha512(seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        pub = _encode_point(_edwards_mul(a, _B))
        return cls(seed=seed, public_key=pub)

    def sign(self, message: bytes) -> bytes:
        h = hashlib.sha512(self.seed).digest()
        a = int.from_bytes(h[:32], "little")
        a &= (1 << 254) - 8
        a |= 1 << 254
        prefix = h[32:]
        r = _hash_to_scalar(prefix, message)
        r_point = _encode_point(_edwards_mul(r, _B))
        k = _hash_to_scalar(r_point, self.public_key, message)
        s = (r + k * a) % _L
        return r_point + s.to_bytes(32, "little")


def verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Ed25519 验签；任何畸形输入都返回 False。"""
    try:
        if len(signature) != 64 or len(public_key) != 32:
            return False
        r_point = _decode_point(signature[:32])
        s = int.from_bytes(signature[32:], "little")
        if s >= _L:
            return False
        a_point = _decode_point(public_key)
        k = _hash_to_scalar(signature[:32], public_key, message)
        left = _encode_point(_edwards_mul(s, _B))
        right = _encode_point(_edwards_add(r_point, _edwards_mul(k, a_point)))
        return left == right
    except Exception:  # noqa: BLE001 - 验签失败的任意原因都等价于无效
        return False


# ---------------------------------------------------------------------------
# 规范编码 / 哈希
# ---------------------------------------------------------------------------

def canonical_json(obj: Any) -> bytes:
    return json.dumps(
        obj, ensure_ascii=False, separators=(",", ":"), sort_keys=True
    ).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def value_hash(value: Any) -> str:
    return sha256_hex(b"\x00value" + canonical_json(value))


def row_leaf_hash(key: str, seq: int, value_hash_hex: str) -> str:
    payload = canonical_json(
        {"key": key, "seq": seq, "value_hash": value_hash_hex}
    )
    return sha256_hex(b"\x00leaf" + payload)


def key_leaf_hash(key: str, subtree_root: str, version_count: int) -> str:
    payload = canonical_json(
        {"key": key, "subtree_root": subtree_root, "version_count": version_count}
    )
    return sha256_hex(b"\x00key" + payload)


def _node_hash(left: str, right: str) -> str:
    return sha256_hex(b"\x01node" + bytes.fromhex(left) + bytes.fromhex(right))


EMPTY_ROOT = sha256_hex(b"\x00empty")


def ceil_log2(n: int) -> int:
    return 0 if n <= 1 else (n - 1).bit_length()


# ---------------------------------------------------------------------------
# Merkle 树（奇数个节点时复制末节点补齐）
# ---------------------------------------------------------------------------

def merkle_levels(leaf_hashes: Sequence[str]) -> list[list[str]]:
    if not leaf_hashes:
        return [[EMPTY_ROOT]]
    level = list(leaf_hashes)
    levels = [level]
    while len(level) > 1:
        if len(level) % 2 == 1:
            level = level + [level[-1]]
            levels[-1] = level
        level = [_node_hash(level[i], level[i + 1]) for i in range(0, len(level), 2)]
        levels.append(level)
    return levels


def merkle_root_of(leaf_hashes: Sequence[str]) -> str:
    return merkle_levels(leaf_hashes)[-1][0]


def merkle_path(leaf_hashes: Sequence[str], index: int) -> list[str]:
    """返回指定叶子的旁证哈希（自底向上）；每层恰一个。"""
    if not (0 <= index < len(leaf_hashes)):
        raise IndexError(index)
    levels = merkle_levels(leaf_hashes)
    siblings: list[str] = []
    idx = index
    for level in levels[:-1]:
        siblings.append(level[idx ^ 1])
        idx //= 2
    return siblings


def verify_merkle_path(
    leaf_hash: str, index: int, count: int, siblings: Sequence[str], root: str
) -> bool:
    if count <= 0 or not (0 <= index < count):
        return False
    if len(siblings) != ceil_log2(count):
        return False
    current = leaf_hash
    idx = index
    try:
        for sibling in siblings:
            if idx & 1:
                current = _node_hash(sibling, current)
            else:
                current = _node_hash(current, sibling)
            idx //= 2
    except ValueError:
        return False
    return current == root


# ---------------------------------------------------------------------------
# 凭证编码
# ---------------------------------------------------------------------------

RECEIPT_SCHEME = "sstable-key-nested-merkle-v1"
RECEIPT_TYPE = "sstable-snapshot-receipt"
RECEIPT_VERSION = 1


def receipt_message(receipt: dict[str, Any]) -> bytes:
    payload = {k: v for k, v in receipt.items() if k != "signature"}
    return b"sstable-receipt-v1\x00" + canonical_json(payload)


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"), validate=True)


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
