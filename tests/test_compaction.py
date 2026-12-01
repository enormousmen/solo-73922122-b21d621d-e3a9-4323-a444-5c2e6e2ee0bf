"""关键场景自测：使用临时目录隔离数据，不依赖仓库内 data/。

运行：python3 -I -m pytest -q
（-I 隔离模式，避免从数据目录加载到恶意同名模块）
"""

from __future__ import annotations

import json
import math

import pytest
from fastapi.testclient import TestClient

from app.core import MISSING, Line, Store, StoreError, winner_state


# ---------- 工具函数 ----------

def write_table(tmp_path, name: str, rows: list[tuple[str, int, object]]) -> None:
    lines = [
        json.dumps({"key": k, "seq": s, "value": v}, ensure_ascii=False)
        for k, s, v in rows
    ]
    (tmp_path / name).write_text("\n".join(lines) + "\n", encoding="utf-8")


def make_store(tmp_path) -> Store:
    return Store(tmp_path)


def all_states(store: Store, key: str, points: list[int]) -> list[object]:
    per_file = store.load_files()
    lines = [ln for ln_per in per_file.values() for ln in ln_per if ln.key == key]
    return [winner_state(lines, s) for s in points]


def compacted_states(content: str, key: str, points: list[int]) -> list[object]:
    lines: list[Line] = []
    for raw in content.splitlines():
        obj = json.loads(raw)
        if obj["key"] == key:
            lines.append(Line(obj["key"], obj["seq"], obj["value"], raw, "merged"))
    return [winner_state(lines, s) for s in points]


def brute_force_min_bytes(store: Store, selected: list[str], snaps: list[int]) -> int:
    """独立于实现的全局穷举：逐 key 枚举子集求最小字节（12 行上限内可行）。"""
    per_file = store.load_files()
    selected_set = set(selected)
    points = snaps + [math.inf]
    total = 0
    for view in store.key_views(per_file):
        chosen = [ln for ln in view.lines if ln.source in selected_set]
        untouched = [ln for ln in view.lines if ln.source not in selected_set]
        targets = [(s, winner_state(view.lines, s)) for s in points]
        best = math.inf
        for mask in range(1 << len(chosen)):
            subset = [chosen[i] for i in range(len(chosen)) if mask & (1 << i)]
            retained = untouched + subset
            if all(winner_state(retained, s) == st for s, st in targets):
                best = min(best, sum(ln.byte_cost for ln in subset))
        total += best
    return total


# ---------- 核心最优化 ----------

def test_drop_shadowed_and_dedup_same_value(tmp_path):
    """同值高序号可取代低序号；快照点之前的行必须保留。"""
    write_table(tmp_path, "f1.jsonl", [
        ("alpha", 1, "a-v1"), ("alpha", 2, "a-v2"),
        ("beta", 1, "b-v1"), ("delta", 1, "d-long"),
    ])
    write_table(tmp_path, "f2.jsonl", [
        ("alpha", 3, "a-v2"), ("beta", 2, None), ("gamma", 1, "g-v1"),
    ])
    write_table(tmp_path, "f3.jsonl", [
        ("beta", 4, "b-v4"), ("gamma", 2, None),
    ])
    store = make_store(tmp_path)
    snaps = [2]
    content, nbytes, kept, dropped = store.compact(
        ["f1.jsonl", "f2.jsonl", "f3.jsonl"], snaps
    )
    kept_keys = {(ln.key, ln.seq) for ln in kept}
    # 同值行互相替代时只保留其一；gamma 全程 MISSING 可全删
    assert kept_keys <= {
        ("alpha", 1), ("alpha", 2), ("alpha", 3),
        ("beta", 1), ("beta", 2), ("beta", 4), ("delta", 1),
    }
    # delta 只有一行且始终获胜，必须保留；gamma 无任何可见值，全删
    assert ("delta", 1) in kept_keys
    assert not any(ln.key == "gamma" for ln in kept)
    assert {("gamma", 1), ("gamma", 2)} <= {(ln.key, ln.seq) for ln in dropped}

    # 与独立穷举器的全局最小字节一致（不依赖具体平局选择）
    assert nbytes == brute_force_min_bytes(
        store, ["f1.jsonl", "f2.jsonl", "f3.jsonl"], snaps
    )

    # 输出按 (key, seq) 有序，且只含原行
    raws = [ln.raw for ln in kept]
    assert content == "".join(r + "\n" for r in raws)
    assert [(ln.key, ln.seq) for ln in kept] == sorted(kept_keys)

    # 快照 2 与最新（inf）读取与压实前完全一致
    points = snaps + [10, 100]
    for key in ["alpha", "beta", "gamma", "delta"]:
        before = all_states(store, key, points)
        after = compacted_states(content, key, points)
        assert before == after, key

    # 字节数含换行
    assert nbytes == len(content.encode("utf-8"))


def test_unselected_files_participate_in_reads(tmp_path):
    """未选文件保留：其高序号行影子化所选行；其低序号行挡住替代。"""
    # 场景 A：未选 f2 的 seq5 tombstone 在所有观测点（快照 3 与最新）
    # 都决定状态，f1 唯一的 seq4 在快照 3 下虽可见但值不影响获胜状态
    # （快照 3 时无 <=3 的行 -> MISSING，与全删一致），故可整体丢弃
    write_table(tmp_path, "f1.jsonl", [("k", 4, "v4")])
    write_table(tmp_path, "f2.jsonl", [("k", 5, None)])
    store = make_store(tmp_path)
    content, nbytes, kept, dropped = store.compact(["f1.jsonl"], [3])
    assert kept == [] and nbytes == 0 and len(dropped) == 1
    assert all_states(store, "k", [3, 5, 99]) == compacted_states(content, "k", [3, 5, 99])

    # 场景 A2：快照 4 时 seq4 获胜（非缺失），则必须保留
    store = make_store(tmp_path)
    _, _, kept, _ = store.compact(["f1.jsonl"], [4])
    assert {(ln.key, ln.seq) for ln in kept} == {("k", 4)}

    # 场景 B：未选 f2 有低序号 seq2，快照 1 下 f1 seq3 不可替代 seq1
    write_table(tmp_path, "g1.jsonl", [("g", 1, "v1"), ("g", 3, "v3")])
    write_table(tmp_path, "g2.jsonl", [("g", 2, "v2-unselected")])
    store = make_store(tmp_path)
    content, _, kept, _ = store.compact(["g1.jsonl"], [1])
    assert {(ln.key, ln.seq) for ln in kept} == {("g", 1), ("g", 3)}


def test_tombstone_different_value_not_substitutable(tmp_path):
    """tombstone 只有在压制更早 value 行、且快照落在该区间时才不可替代。"""
    # seq1 value "a" -> seq2 tombstone -> seq3 value "x"，三个区间都放快照
    write_table(tmp_path, "f1.jsonl", [
        ("k", 1, "a"), ("k", 2, None), ("k", 3, "x"),
    ])
    store = make_store(tmp_path)
    content, nbytes, kept, _ = store.compact(["f1.jsonl"], [1, 2, 3])
    # 快照 1 -> "a"、快照 2 -> MISSING、快照 3/最新 -> "x"，三行各司其职
    assert {(ln.key, ln.seq) for ln in kept} == {("k", 1), ("k", 2), ("k", 3)}
    assert compacted_states(content, "k", [1, 2, 3]) == ["a", MISSING, "x"]
    assert nbytes == brute_force_min_bytes(store, ["f1.jsonl"], [1, 2, 3])

    # 反例 1：没有快照落在 tombstone 区间时，tombstone 从未获胜，可丢弃
    write_table(tmp_path, "d1.jsonl", [
        ("d", 1, None), ("d", 3, "y"),
    ])
    store = make_store(tmp_path)
    _, nbytes, kept, _ = store.compact(["d1.jsonl"], [3])
    assert {(ln.key, ln.seq) for ln in kept} == {("d", 3)}
    assert nbytes == brute_force_min_bytes(store, ["d1.jsonl"], [3])

    # 反例 2：null 与具体值状态不同，不能互相替代
    write_table(tmp_path, "n1.jsonl", [("n", 1, None), ("n", 2, "z")])
    store = make_store(tmp_path)
    _, _, kept, _ = store.compact(["n1.jsonl"], [1, 2])
    # 快照 1 时无更早行 -> MISSING 由“空”天然提供，tombstone 仍可丢弃
    assert {(ln.key, ln.seq) for ln in kept} == {("n", 2)}


def test_empty_selection_result_when_fully_obsolete(tmp_path):
    """所选行在所有快照与最新都不获胜时，产物可以为空文件。"""
    write_table(tmp_path, "f1.jsonl", [("k", 1, "old")])
    write_table(tmp_path, "f2.jsonl", [("k", 2, "new")])
    store = make_store(tmp_path)
    # 最早快照为 5：seq1 从未获胜
    content, nbytes, kept, dropped = store.compact(["f1.jsonl"], [5])
    assert content == "" and nbytes == 0 and kept == []
    assert len(dropped) == 1


def test_minimum_bytes_is_global_minimum(tmp_path):
    """枚举得到的方案字节不劣于任何可行子集（穷举交叉验证，12 行上限内）。"""
    rows = [("k", i, f"value-{i}-" + "x" * (i % 4)) for i in range(1, 13)]
    write_table(tmp_path, "f1.jsonl", rows)
    store = make_store(tmp_path)
    snaps = [3, 7, 11]
    content, nbytes, kept, _ = store.compact(["f1.jsonl"], snaps)
    per_file = store.load_files()
    lines = per_file["f1.jsonl"]
    points = snaps + [math.inf]
    targets = [(s, winner_state(lines, s)) for s in points]

    best_brute = math.inf
    for mask in range(1 << len(lines)):
        subset = [lines[i] for i in range(len(lines)) if mask & (1 << i)]
        if all(winner_state(subset, s) == st for s, st in targets):
            best_brute = min(best_brute, sum(ln.byte_cost for ln in subset))
    assert nbytes == best_brute
    # 同时验证快照语义
    assert compacted_states(content, "k", points) == [st for _, st in targets]


# ---------- 读取语义 ----------

def test_read_snapshot_latest_and_missing(tmp_path):
    write_table(tmp_path, "f1.jsonl", [("k", 1, "v1"), ("k", 3, None)])
    write_table(tmp_path, "f2.jsonl", [("k", 2, "v2")])
    store = make_store(tmp_path)
    assert store.read("k", snapshot=1).seq == 1
    assert store.read("k", snapshot=2).seq == 2
    assert store.read("k", snapshot=3) is None       # tombstone -> 缺失
    assert store.read("k") is None                    # 最新也是 tombstone
    assert store.read("nope") is None
    only = store.read("k", snapshot=2, file="f1.jsonl")
    assert only.seq == 1                              # 限定文件
    assert store.read("k", file="f2.jsonl").seq == 2


# ---------- 校验 ----------

def test_validation_errors(tmp_path):
    def subdir(name: str):
        d = tmp_path / name
        d.mkdir()
        return d

    # 文件未按 (key, seq) 升序
    d = subdir("order")
    write_table(d, "bad.jsonl", [("k", 2, "v"), ("k", 1, "v")])
    with pytest.raises(StoreError, match="升序"):
        Store(d).load_files()

    # 非法 JSON
    d = subdir("json")
    (d / "bad.jsonl").write_text("{not json\n", encoding="utf-8")
    with pytest.raises(StoreError, match="合法 JSON"):
        Store(d).load_files()

    # 同 key 重复序号
    d = subdir("dup")
    write_table(d, "f.jsonl", [("k", 1, "a"), ("k", 1, "b")])
    with pytest.raises(StoreError, match="重复序号"):
        Store(d).load_files()

    # 同 key 超过 12 行（跨文件累计）
    d = subdir("big")
    write_table(d, "f.jsonl", [("k", i, "v") for i in range(13)])
    with pytest.raises(StoreError, match="上限 12"):
        Store(d).load_files()

    # 字段缺失 / 类型错误
    d = subdir("field")
    (d / "f.jsonl").write_text(json.dumps({"key": "k", "seq": 1}) + "\n", encoding="utf-8")
    with pytest.raises(StoreError, match="字段"):
        Store(d).load_files()

    # 路径穿越与不存在文件
    d = subdir("path")
    write_table(d, "ok.jsonl", [("k", 1, "v")])
    with pytest.raises(StoreError):
        Store(d).load_files(["../ok.jsonl"])
    with pytest.raises(StoreError):
        Store(d).load_files(["missing.jsonl"])


# ---------- API 层 ----------

@pytest.fixture()
def client(tmp_path, monkeypatch):
    write_table(tmp_path, "f1.jsonl", [
        ("alpha", 1, "a-v1"), ("alpha", 2, "a-v2"), ("beta", 1, "b-v1"),
    ])
    write_table(tmp_path, "f2.jsonl", [
        ("alpha", 3, "a-v2"), ("beta", 2, None),
    ])
    monkeypatch.setenv("SSTABLE_DATA_DIR", str(tmp_path))
    from app import main
    monkeypatch.setattr(main, "DATA_DIR", str(tmp_path))
    with TestClient(main.app) as c:
        yield c


def test_api_read_endpoints(client):
    r = client.get("/files")
    assert r.json()["files"] == ["f1.jsonl", "f2.jsonl"]

    r = client.get("/keys/alpha")
    assert r.status_code == 200 and r.json()["seq"] == 3

    r = client.get("/keys/alpha", params={"snapshot": 2})
    assert r.json()["seq"] == 2 and r.json()["value"] == "a-v2"

    r = client.get("/keys/beta")  # 最新为 tombstone
    assert r.status_code == 404

    r = client.get("/keys/ghost", params={"snapshot": 9})
    assert r.status_code == 404

    r = client.get("/keys/alpha", params={"file": "f1.jsonl"})
    assert r.json()["seq"] == 2 and r.json()["source"] == "f1.jsonl"


def test_api_compact_success_and_limit(client, tmp_path):
    body = {"files": ["f1.jsonl", "f2.jsonl"], "snapshots": [1], "max_bytes": 100000}
    r = client.post("/compact", json=body)
    assert r.status_code == 200
    data = r.json()
    assert data["byte_count"] == len(data["content"].encode("utf-8"))
    kept = {(x["key"], x["seq"]) for x in data["kept_lines"]}
    # 快照 1 需要 alpha/beta 的 seq1；同值高序号行负责最新状态
    assert ("alpha", 1) in kept and ("beta", 1) in kept
    # 只允许出现原文件中存在的行
    assert kept <= {
        ("alpha", 1), ("alpha", 2), ("alpha", 3), ("beta", 1), ("beta", 2),
    }
    # 与独立穷举器一致
    assert data["byte_count"] == brute_force_min_bytes(
        Store(tmp_path), ["f1.jsonl", "f2.jsonl"], [1]
    )

    # 超限：只报最少所需字节
    body["max_bytes"] = 1
    r = client.post("/compact", json=body)
    assert r.status_code == 413
    assert set(r.json().keys()) == {"min_required_bytes"}
    assert r.json()["min_required_bytes"] == data["byte_count"]


def test_api_request_validation(client):
    r = client.post("/compact", json={"files": [], "snapshots": [1], "max_bytes": 10})
    assert r.status_code == 422
    r = client.post(
        "/compact",
        json={"files": [f"f{i}.jsonl" for i in range(9)], "snapshots": [1], "max_bytes": 10},
    )
    assert r.status_code == 422
    r = client.post(
        "/compact",
        json={"files": ["missing.jsonl"], "snapshots": [1], "max_bytes": 10},
    )
    assert r.status_code == 400
    r = client.get("/keys/alpha", params={"snapshot": -1})
    assert r.status_code == 422
