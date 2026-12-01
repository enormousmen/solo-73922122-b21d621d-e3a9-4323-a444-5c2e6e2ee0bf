"""摘要 / 凭证 / 区间核验自测。

覆盖：版本交界、同值与删除截断、末版无上界、404、换表拒签但旧证可验、
旁证只含哈希且数量随行数对数增长、值类型限制、篡改检测。
"""

from __future__ import annotations

import copy
import hashlib
import json

import pytest
from fastapi.testclient import TestClient

from app.core import Store, StoreError
from app.merkle import (
    SigningKey,
    ceil_log2,
    receipt_message,
    verify,
    verify_merkle_path,
)
from app.receipts import (
    DigestMismatch,
    build_table,
    decode_digest,
    encode_digest,
    issue_receipt,
    load_signing_key,
    lookup_version,
    resolve_digest,
    verify_receipt,
)


def write_table(tmp_path, name: str, rows: list[tuple[str, int, object]]) -> None:
    lines = [
        json.dumps({"key": k, "seq": s, "value": v}, ensure_ascii=False)
        for k, s, v in rows
    ]
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture()
def store(tmp_path):
    # 版本交界：同值(alpha 2->3)、删除(beta 2)、末版(gamma 2 删除 -> gamma 1 的区间被截断)
    write_table(tmp_path, "f1.jsonl", [
        ("alpha", 1, "a-v1"), ("alpha", 2, "a-v2"), ("beta", 1, "b-v1"),
        ("delta", 1, None), ("gamma", 1, "g-v1"),
    ])
    write_table(tmp_path, "f2.jsonl", [
        ("alpha", 3, "a-v2"), ("beta", 2, None), ("delta", 3, "d-v3"),
        ("gamma", 2, None),
    ])
    return Store(tmp_path)


def make_table(store):
    return build_table(store, ["f1.jsonl", "f2.jsonl"])


# ---------- 区间语义 ----------

def test_interval_boundaries_and_truncation(store):
    table = make_table(store)
    sk = load_signing_key()

    def interval(key, snap):
        hit = lookup_version(table, key, snap)
        return None if hit is None else (
            hit.version.seq, hit.interval.from_seq, hit.interval.to_seq
        )

    # alpha: 1->[1,2), 2->[2,3), 3(同值 a-v2)->[3,+inf)
    assert interval("alpha", 0) is None
    assert interval("alpha", 1) == (1, 1, 2)
    assert interval("alpha", 2) == (2, 2, 3)
    # 下一版值相同也截断
    assert interval("alpha", 3) == (3, 3, None)
    assert interval("alpha", 99) == (3, 3, None)

    # beta: 1->[1,2)，下一版是删除，同样截断；快照 2 起无可见值
    assert interval("beta", 1) == (1, 1, 2)
    assert interval("beta", 2) is None
    assert interval("beta", 9) is None

    # gamma: 1->[1,2)，下一版删除
    assert interval("gamma", 1) == (1, 1, 2)
    assert interval("gamma", 2) is None

    # delta: 首版删除，快照 1/2 无可见值；快照 3 命中末版，无上界
    assert interval("delta", 1) is None
    assert interval("delta", 2) is None
    assert interval("delta", 3) == (3, 3, None)

    # 快照落在版本之间：仍取不晚于快照的版本，区间按下一版序号收敛
    assert interval("alpha", 2) == (2, 2, 3)

    hit = lookup_version(table, "alpha", 2)
    assert not hit.interval.contains(3)
    assert hit.interval.contains(2)
    assert hit.interval.contains(2) and not hit.interval.contains(1)


def test_lookup_404_for_no_visible_value(store):
    table = make_table(store)
    for key, snap in [("beta", 2), ("gamma", 2), ("delta", 1), ("nope", 5), ("alpha", 0)]:
        assert lookup_version(table, key, snap) is None


# ---------- 凭证正确性与篡改 ----------

def _receipt(table, key, snap):
    hit = lookup_version(table, key, snap)
    assert hit is not None
    return issue_receipt(load_signing_key(), table=table, key=key, hit=hit), hit


def test_receipt_verifies_and_detects_tampering(store):
    table = make_table(store)
    sk = load_signing_key()
    receipt, hit = _receipt(table, "alpha", 2)

    ok = verify_receipt(
        receipt, expected_key="alpha", expected_value="a-v2", snapshot=2,
        expected_root=table.root, signing_key=sk,
    )
    assert ok.valid and ok.error is None
    assert ok.interval == {
        "from_seq": 2, "to_seq": 3, "lower": "inclusive",
        "upper": "exclusive", "contains_snapshot": True,
    }

    # 快照 3 已进入下一版本区间 -> 核验失败
    bad = verify_receipt(
        receipt, expected_key="alpha", expected_value="a-v2", snapshot=3,
        expected_root=table.root, signing_key=sk,
    )
    assert not bad.valid and bad.checks["snapshot_in_interval"] is False

    # 值不符
    bad = verify_receipt(
        receipt, expected_key="alpha", expected_value="a-v1", snapshot=2,
        expected_root=table.root, signing_key=sk,
    )
    assert not bad.valid and bad.checks["value"] is False

    # 键不符
    bad = verify_receipt(
        receipt, expected_key="beta", expected_value="a-v2", snapshot=2,
        expected_root=table.root, signing_key=sk,
    )
    assert not bad.valid and bad.checks["key"] is False

    # 摘要不符
    bad = verify_receipt(
        receipt, expected_key="alpha", expected_value="a-v2", snapshot=2,
        expected_root="0" * 64, signing_key=sk,
    )
    assert not bad.valid and bad.checks["digest"] is False
    # 凭证本身仍然真实（签名/证明/区间锚定都通过），只是不属于该摘要
    assert bad.authentic is True

    # 公钥不符（攻击者自己的密钥）
    attacker = SigningKey.from_seed(hashlib.sha256(b"attacker").digest())
    bad = verify_receipt(
        receipt, expected_key="alpha", expected_value="a-v2", snapshot=2,
        expected_root=table.root, public_key=attacker.public_key,
    )
    assert not bad.valid and bad.checks["signature"] is False

    # 任何字段改动都破坏签名
    for path in [
        ("seq",), ("value_hash",), ("merkle_root",), ("subtree_root",),
        ("interval", "to_seq"), ("proof", "leaf_index"),
        ("key_proof", "leaf_index"), ("next", "seq"), ("issued_at",),
    ]:
        forged = copy.deepcopy(receipt)
        node = forged
        for p in path[:-1]:
            node = node[p]
        node[path[-1]] = 12345 if not isinstance(node[path[-1]], str) else "x"
        bad = verify_receipt(
            forged, expected_key="alpha", expected_value="a-v2", snapshot=2,
            expected_root=table.root, signing_key=sk,
        )
        assert not bad.valid, path
        assert bad.checks["signature"] is False, path


def test_resigned_forgery_is_rejected_by_interval_checks(store):
    """即使弃钥并重签，伪造的区间/证明也必须被独立检查拒绝。"""
    table = make_table(store)
    sk = load_signing_key()
    receipt, hit = _receipt(table, "alpha", 2)

    # 把上界改大（想把快照 5 也纳入），并重新签名
    forged = copy.deepcopy(receipt)
    forged["interval"]["to_seq"] = 5
    forged["signature"] = _b64(sk.sign(receipt_message(forged)))
    out = verify_receipt(
        forged, expected_key="alpha", expected_value="a-v2", snapshot=5,
        expected_root=table.root, signing_key=sk,
    )
    assert out.checks["signature"] is True
    assert out.checks["interval_next"] is False
    assert not out.valid

    # 删除 next，谎称末版（想把 [2,+inf) 都吃下）
    forged = copy.deepcopy(receipt)
    forged["next"] = None
    forged["interval"]["to_seq"] = None
    forged["signature"] = _b64(sk.sign(receipt_message(forged)))
    out = verify_receipt(
        forged, expected_key="alpha", expected_value="a-v2", snapshot=9,
        expected_root=table.root, signing_key=sk,
    )
    assert out.checks["signature"] is True
    assert out.checks["interval_last"] is False
    assert not out.valid

    # 把上界指向更远的同名键版本（伪造 next 序号）-> 证明无法落到同一子树根
    forged = copy.deepcopy(receipt)
    forged["next"]["seq"] = 4
    forged["interval"]["to_seq"] = 4
    forged["signature"] = _b64(sk.sign(receipt_message(forged)))
    out = verify_receipt(
        forged, expected_key="alpha", expected_value="a-v2", snapshot=3,
        expected_root=table.root, signing_key=sk,
    )
    assert out.checks["signature"] is True
    assert out.checks["next_proof"] is False
    assert not out.valid


def _b64(data: bytes) -> str:
    import base64

    return base64.b64encode(data).decode()


def test_receipt_for_last_version_unbounded(store):
    table = make_table(store)
    sk = load_signing_key()
    receipt, hit = _receipt(table, "alpha", 7)
    assert hit.interval.to_seq is None and receipt["next"] is None
    for snap in (3, 4, 1000):
        out = verify_receipt(
            receipt, expected_key="alpha", expected_value="a-v2", snapshot=snap,
            expected_root=table.root, signing_key=sk,
        )
        assert out.valid, (snap, out.checks)


def test_proof_contains_only_hashes_and_stays_logarithmic(tmp_path):
    """旁证只有 64 位十六进制哈希；数量 ≤ 3*ceil(log2(总行数))。"""
    # 构造多键多版本表
    rows = []
    for k in range(40):
        for s in range(1, 4):
            rows.append((f"k{k:03d}", s, f"v{s}"))
    keys = sorted({r[0] for r in rows})
    assert len(keys) == 40
    # 每份文件内按 (key, seq) 升序
    rows.sort(key=lambda r: (r[0], r[1]))
    write_table(tmp_path, "many.jsonl", rows)
    table = build_table(Store(tmp_path), ["many.jsonl"])
    receipt = issue_receipt(
        load_signing_key(), table=table, key="k020",
        hit=lookup_version(table, "k020", 2),
    )
    hashes = []
    for section in ("proof", "key_proof"):
        hashes.extend(receipt[section]["sibling_hashes"])
    hashes.extend(receipt["next"]["sibling_hashes"])
    assert all(len(h) == 64 and int(h, 16) >= 0 for h in hashes)
    assert len(hashes) <= 3 * ceil_log2(table.row_count)
    # 逻辑值不出现
    blob = json.dumps(receipt, ensure_ascii=False)
    for raw_value in {"v1", "v2", "v3"}:
        assert f'"{raw_value}"' not in blob
    # 其他键名也不出现
    assert "k019" not in blob and "k021" not in blob


# ---------- 摘要句柄与换表 ----------

def test_digest_token_roundtrip_and_validation(store):
    table = make_table(store)
    token = encode_digest(table)
    ref = decode_digest(token)
    assert ref.root == table.root
    assert ref.files == ("f1.jsonl", "f2.jsonl")
    assert ref.row_count == 9 and ref.key_count == 4
    assert ref.tree_height == ceil_log2(9)

    for bad in ["", "dsg2.abc", "dsg1.!!!", "dsg1." + "A" * 20000]:
        with pytest.raises(Exception):
            decode_digest(bad)


def test_table_change_refuses_new_receipts_but_old_receipts_still_verify(tmp_path):
    write_table(tmp_path, "f1.jsonl", [("k", 1, "v1"), ("k", 2, "v2")])
    store = Store(tmp_path)
    table = build_table(store, ["f1.jsonl"])
    token = encode_digest(table)
    sk = load_signing_key()
    old_receipt = issue_receipt(
        sk, table=table, key="k", hit=lookup_version(table, "k", 1)
    )

    # 换表：同文件名、内容变化
    write_table(tmp_path, "f1.jsonl", [("k", 1, "CHANGED"), ("k", 2, "v2")])
    with pytest.raises(DigestMismatch):
        resolve_digest(Store(tmp_path), token)

    # 旧凭证凭原摘要仍可离线核验
    out = verify_receipt(
        old_receipt, expected_key="k", expected_value="v1", snapshot=1,
        expected_root=decode_digest(token).root, signing_key=sk,
    )
    assert out.valid, out.checks

    # 但若拿新表现算的摘要去核验，摘要不符
    new_table = build_table(Store(tmp_path), ["f1.jsonl"])
    out = verify_receipt(
        old_receipt, expected_key="k", expected_value="v1", snapshot=1,
        expected_root=new_table.root, signing_key=sk,
    )
    assert not out.valid and out.checks["digest"] is False


def test_only_selected_files_define_interval_and_root(tmp_path):
    write_table(tmp_path, "a.jsonl", [("k", 1, "v1")])
    write_table(tmp_path, "b.jsonl", [("k", 2, "v2")])
    store = Store(tmp_path)
    only_a = build_table(store, ["a.jsonl"])
    hit = lookup_version(only_a, "k", 1)
    assert hit.interval.to_seq is None  # 所选表内没有下一版
    both = build_table(store, ["a.jsonl", "b.jsonl"])
    hit = lookup_version(both, "k", 1)
    assert hit.interval.to_seq == 2  # 未选文件不影响“以所选表为准”
    assert only_a.root != both.root


# ---------- 值类型 ----------

def test_values_must_be_string_or_null(tmp_path):
    def sub(name):
        d = tmp_path / name
        d.mkdir()
        return d

    d = sub("num")
    write_table(d, "bad.jsonl", [("k", 1, 42)])
    with pytest.raises(StoreError, match="字符串或 null"):
        build_table(Store(d), ["bad.jsonl"])

    d = sub("obj")
    write_table(d, "bad.jsonl", [("k", 1, {"nested": 1})])
    with pytest.raises(StoreError, match="字符串或 null"):
        build_table(Store(d), ["bad.jsonl"])

    d = sub("ok")
    write_table(d, "ok.jsonl", [("k", 1, None), ("k", 2, "s")])
    build_table(Store(d), ["ok.jsonl"])  # 不抛错


# ---------- API ----------

@pytest.fixture()
def client(tmp_path, monkeypatch):
    write_table(tmp_path, "f1.jsonl", [
        ("alpha", 1, "a-v1"), ("alpha", 2, "a-v2"), ("beta", 1, "b-v1"),
        ("gamma", 1, "g-v1"),
    ])
    write_table(tmp_path, "f2.jsonl", [
        ("alpha", 3, "a-v2"), ("beta", 2, None), ("gamma", 2, None),
    ])
    monkeypatch.setenv("SSTABLE_DATA_DIR", str(tmp_path))
    from app import main
    monkeypatch.setattr(main, "DATA_DIR", str(tmp_path))
    with TestClient(main.app) as c:
        c.tmp_path = tmp_path  # type: ignore[attr-defined]
        yield c


def _digest(client, files=("f1.jsonl", "f2.jsonl")):
    r = client.post("/digests", json={"files": list(files)})
    assert r.status_code == 200, r.text
    return r.json()


def test_api_digest_evidence_verify_flow(client):
    d = _digest(client)
    assert d["digest"].startswith("dsg1.")
    assert d["row_count"] == 7 and d["key_count"] == 3
    assert d["tree_height"] == ceil_log2(7)
    assert d["public_key"]

    r = client.get("/evidence/alpha", params={"digest": d["digest"], "snapshot": 2})
    assert r.status_code == 200
    ev = r.json()
    assert ev["seq"] == 2 and ev["value"] == "a-v2"
    assert ev["interval"] == {
        "from_seq": 2, "to_seq": 3, "lower": "inclusive", "upper": "exclusive",
    }
    assert ev["receipt"]["merkle_root"] == d["merkle_root"]

    # 快照在区间内 -> 核验通过
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": "a-v2",
        "snapshot": 2, "digest": d["digest"], "public_key": d["public_key"],
    })
    assert r.status_code == 200
    assert r.json()["valid"] is True and r.json()["interval"]["contains_snapshot"] is True

    # 快照在下一版本 -> 区间不含，但凭证仍真实（valid=False）
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": "a-v2",
        "snapshot": 3, "digest": d["digest"],
    })
    assert r.json()["valid"] is False
    assert r.json()["checks"]["snapshot_in_interval"] is False
    assert r.json()["checks"]["signature"] is True

    # 值不符
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": "nope",
        "snapshot": 2, "digest": d["digest"],
    })
    assert r.json()["valid"] is False and r.json()["checks"]["value"] is False

    # 非字符串/non-null 的值
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": 123,
        "snapshot": 2, "digest": d["digest"],
    })
    assert r.json()["valid"] is False and r.json()["checks"]["value_type"] is False


def test_api_evidence_404_cases(client):
    d = _digest(client)
    tok = d["digest"]
    assert client.get("/evidence/beta", params={"digest": tok, "snapshot": 2}).status_code == 404
    assert client.get("/evidence/gamma", params={"digest": tok, "snapshot": 2}).status_code == 404
    assert client.get("/evidence/ghost", params={"digest": tok, "snapshot": 1}).status_code == 404
    assert client.get("/evidence/alpha", params={"digest": tok, "snapshot": 0}).status_code == 404


def test_api_evidence_requires_valid_digest(client):
    assert client.get("/evidence/alpha", params={"digest": "bogus", "snapshot": 1}).status_code == 400
    assert client.get("/evidence/alpha", params={"snapshot": 1}).status_code == 422
    r = client.post("/digests", json={"files": ["missing.jsonl"]})
    assert r.status_code == 400
    r = client.post("/digests", json={"files": []})
    assert r.status_code == 422


def test_api_table_change_refuses_but_old_receipt_verifies(client):
    d = _digest(client)
    tok = d["digest"]
    ev = client.get("/evidence/alpha", params={"digest": tok, "snapshot": 1}).json()

    # 换表（同文件名，内容改变）
    write_table(client.tmp_path, "f1.jsonl", [
        ("alpha", 1, "a-v1-CHANGED"), ("alpha", 2, "a-v2"), ("beta", 1, "b-v1"),
        ("gamma", 1, "g-v1"),
    ])
    r = client.get("/evidence/alpha", params={"digest": tok, "snapshot": 1})
    assert r.status_code == 409
    assert "拒绝签发" in r.json()["detail"]

    # 拿旧凭证 + 留存的旧摘要离线核验仍然通过
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": "a-v1",
        "snapshot": 1, "digest": tok, "public_key": d["public_key"],
    })
    assert r.status_code == 200
    assert r.json()["valid"] is True

    # 服务端按新表生成的新摘要与旧凭证不匹配
    d2 = _digest(client)
    r = client.post("/receipts/verify", json={
        "receipt": ev["receipt"], "key": "alpha", "value": "a-v1",
        "snapshot": 1, "digest": d2["digest"],
    })
    body = r.json()
    assert body["valid"] is False and body["checks"]["digest"] is False
    # 凭证真伪与“是否属于该摘要”分开报告：换表只改了值，计数元信息不变
    assert body["authentic"] is True
    assert body["checks"]["digest_meta"] is True


def test_api_receipt_key_and_docs(client):
    r = client.get("/receipts/key")
    assert r.status_code == 200
    info = r.json()
    assert info["algorithm"] == "Ed25519"
    assert len(info["public_key"]) > 0

    assert client.get("/docs").status_code == 200
    spec = client.get("/openapi.json").json()
    for path in ["/digests", "/evidence/{key}", "/receipts/verify", "/receipts/key"]:
        assert path in spec["paths"], path
