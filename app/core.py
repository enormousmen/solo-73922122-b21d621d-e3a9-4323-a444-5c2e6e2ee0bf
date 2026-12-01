"""核心逻辑：SSTable 加载、快照读取与最小字节压实。

约定
----
* 挂载目录下的 ``*.jsonl`` 为模拟 SSTable，每行一个 JSON 对象：
  ``{"key": str, "seq": int >= 0, "value": <任意 JSON，null 表示删除>}``。
* 单文件内按 ``(key, seq)`` 严格升序；同一 key 跨文件最多 12 行且序号互异。
* 输出只拼接所选文件中的**原行文本**，每行统一补 ``\\n``，
  故一行的字节代价 = ``len(原始行 UTF-8 字节) + 1``。
* 某 key 在快照 ``s`` 下的状态：所有序号 ``<= s`` 的行中取序号最大者；
  无行或其 value 为 null 都视为“缺失”，否则状态为该 value。
* 省略快照时以 ``+inf`` 作为快照，即取最新状态。
"""

from __future__ import annotations

import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

MAX_FILES = 8
MAX_LINES_PER_KEY = 12
REQUIRED_FIELDS = ("key", "seq", "value")


class StoreError(ValueError):
    """数据/请求校验错误，HTTP 层映射为 400。"""


@dataclass(frozen=True)
class Line:
    key: str
    seq: int
    value: Any  # None 既是 tombstone；缺失状态用 MISSING 哨兵区分
    raw: str
    source: str

    @property
    def byte_cost(self) -> int:
        # 输出时每行固定带换行符
        return len(self.raw.encode("utf-8")) + 1


class _Missing:
    """key 不可见（无行或被 tombstone 覆盖）的哨兵状态。"""

    def __eq__(self, other: object) -> bool:
        return isinstance(other, _Missing)

    def __hash__(self) -> int:
        return hash("_Missing")

    def __repr__(self) -> str:
        return "MISSING"


# 模块级唯一实例；相等性靠 isinstance 判定，不依赖对象身份
MISSING = _Missing()


def line_state(line: Line) -> Any:
    """tombstone 归一化为 MISSING，否则为其 value。"""
    return MISSING if line.value is None else line.value


def winner_state(lines: Iterable[Line], snapshot: float) -> Any:
    """快照 ``snapshot`` 下 key 的可见状态（MISSING 或 value）。"""
    winner: Line | None = None
    for line in lines:
        if line.seq <= snapshot and (winner is None or line.seq > winner.seq):
            winner = line
    return MISSING if winner is None else line_state(winner)


@dataclass(frozen=True)
class KeyView:
    key: str
    lines: tuple[Line, ...]  # 按 seq 升序


class Store:
    """挂载目录的只读视图。"""

    def __init__(self, data_dir: str | Path):
        self.data_dir = Path(data_dir).resolve()
        if not self.data_dir.is_dir():
            raise StoreError(f"数据目录不存在或不是目录: {self.data_dir}")

    # ---------- 加载与校验 ----------

    def list_files(self) -> list[str]:
        names = sorted(p.name for p in self.data_dir.glob("*.jsonl") if p.is_file())
        if len(names) > MAX_FILES:
            raise StoreError(
                f"挂载目录下 SSTable 数量 {len(names)} 超过上限 {MAX_FILES}"
            )
        return names

    def _resolve(self, name: str) -> Path:
        if not name or Path(name).is_absolute() or ".." in Path(name).parts:
            raise StoreError(f"非法文件名: {name!r}")
        path = (self.data_dir / name).resolve()
        if self.data_dir not in path.parents or path.suffix != ".jsonl":
            raise StoreError(f"非法文件名: {name!r}")
        if not path.is_file():
            raise StoreError(f"文件不存在: {name}")
        return path

    def load_files(self, names: list[str] | None = None) -> dict[str, list[Line]]:
        """加载（默认全部）文件并做全局校验，返回 filename -> 行列表。"""
        all_names = self.list_files()
        if names is None:
            names = all_names
        if len(names) != len(set(names)):
            raise StoreError("提交的文件名存在重复")
        unknown = sorted(set(names) - set(all_names))
        if unknown:
            raise StoreError(f"文件不存在: {', '.join(unknown)}")

        per_file: dict[str, list[Line]] = {}
        per_key: dict[str, list[Line]] = {}
        for name in names:
            path = self._resolve(name)
            file_lines: list[Line] = []
            try:
                text = path.read_text(encoding="utf-8")
            except UnicodeDecodeError as exc:
                raise StoreError(f"{name} 不是合法 UTF-8: {exc}") from exc

            for lineno, raw in enumerate(text.splitlines(), start=1):
                if not raw.strip():
                    raise StoreError(f"{name}:{lineno} 存在空行")
                try:
                    obj = json.loads(raw)
                except json.JSONDecodeError as exc:
                    raise StoreError(f"{name}:{lineno} 不是合法 JSON: {exc.msg}") from exc
                if not isinstance(obj, dict) or set(obj) != set(REQUIRED_FIELDS):
                    raise StoreError(
                        f"{name}:{lineno} 必须且只能包含字段 {REQUIRED_FIELDS}"
                    )
                key, seq, value = obj["key"], obj["seq"], obj["value"]
                if not isinstance(key, str) or not key:
                    raise StoreError(f"{name}:{lineno} key 必须是非空字符串")
                if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
                    raise StoreError(f"{name}:{lineno} seq 必须是非负整数")

                line = Line(key=key, seq=seq, value=value, raw=raw, source=name)
                file_lines.append(line)
                per_key.setdefault(key, []).append(line)

            # 文件内 (key, seq) 严格升序
            ordered = sorted(file_lines, key=lambda ln: (ln.key, ln.seq))
            if ordered != file_lines:
                raise StoreError(f"{name} 未严格按 (key, seq) 升序排列")
            per_file[name] = file_lines

        for key, klines in per_key.items():
            if len(klines) > MAX_LINES_PER_KEY:
                raise StoreError(
                    f"key {key!r} 共 {len(klines)} 行，超过上限 {MAX_LINES_PER_KEY}"
                )
            seqs = [ln.seq for ln in klines]
            if len(set(seqs)) != len(seqs):
                raise StoreError(f"key {key!r} 存在重复序号")
        return per_file

    def key_views(self, per_file: dict[str, list[Line]]) -> list[KeyView]:
        per_key: dict[str, list[Line]] = {}
        for lines in per_file.values():
            for line in lines:
                per_key.setdefault(line.key, []).append(line)
        return [
            KeyView(key=key, lines=tuple(sorted(klines, key=lambda ln: ln.seq)))
            for key, klines in sorted(per_key.items())
        ]

    # ---------- 读取 ----------

    def read(
        self,
        key: str,
        snapshot: int | None = None,
        file: str | None = None,
    ) -> Line | None:
        """返回快照下可见的获胜行；缺失（无行/tombstone）返回 None。"""
        names = [file] if file is not None else self.list_files()
        per_file = self.load_files(names)
        snap = math.inf if snapshot is None else snapshot
        winner: Line | None = None
        for lines in per_file.values():
            for line in lines:
                if line.key != key:
                    continue
                if line.seq <= snap and (winner is None or line.seq > winner.seq):
                    winner = line
        if winner is None or winner.value is None:
            return None
        return winner

    # ---------- 压实 ----------

    def compact(
        self,
        selected: list[str],
        snapshots: list[int],
    ) -> tuple[str, int, list[Line], list[Line]]:
        """计算最小字节的替换内容。

        返回 ``(content, byte_count, kept_lines, dropped_lines)``。
        未选文件始终原样保留，因此只对“所选行”做子集枚举。
        """
        all_names = set(self.list_files())
        selected_set = set(selected)
        unknown = sorted(selected_set - all_names)
        if unknown:
            raise StoreError(f"文件不存在: {', '.join(unknown)}")
        per_file = self.load_files(sorted(all_names))  # 全量校验（含未选文件）
        points = sorted(set(snapshots)) + [math.inf]

        kept: list[Line] = []
        dropped: list[Line] = []
        for view in self.key_views(per_file):
            selected_lines = [ln for ln in view.lines if ln.source in selected_set]
            unselected_lines = [ln for ln in view.lines if ln.source not in selected_set]
            targets = [(s, winner_state(view.lines, s)) for s in points]

            # 每个 key 最多 12 行 -> 最多 4096 个子集，暴力枚举保证全局最优
            # 平局规则（均在字节最优前提下）：保留行数少 -> 最高保留序号大
            # （优先留下更新的行）-> bitmask 小（结果确定可复现）
            best: tuple[tuple[int, int, int, int], list[Line]] | None = None
            n = len(selected_lines)
            for mask in range(1 << n):
                subset = [selected_lines[i] for i in range(n) if mask & (1 << i)]
                retained = unselected_lines + subset
                if all(winner_state(retained, s) == state for s, state in targets):
                    cost = sum(ln.byte_cost for ln in subset)
                    max_seq = subset[-1].seq if subset else -1
                    key_tuple = (cost, len(subset), -max_seq, mask)
                    if best is None or key_tuple < best[0]:
                        best = (key_tuple, subset)
            assert best is not None  # 全选一定可行
            subset = best[1]
            subset_ids = {id(ln) for ln in subset}
            kept.extend(subset)
            dropped.extend(ln for ln in selected_lines if id(ln) not in subset_ids)

        kept.sort(key=lambda ln: (ln.key, ln.seq))
        content = "".join(f"{ln.raw}\n" for ln in kept)
        byte_count = sum(ln.byte_cost for ln in kept)
        # 防御性自检：字节统计与实际编码一致
        assert len(content.encode("utf-8")) == byte_count
        return content, byte_count, kept, dropped
