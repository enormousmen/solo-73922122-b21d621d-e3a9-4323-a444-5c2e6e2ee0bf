"""Pydantic 请求/响应模型。"""

from __future__ import annotations

from pydantic import BaseModel, Field, field_validator


class CompactRequest(BaseModel):
    files: list[str] = Field(..., description="待合并的 JSONL 文件名（挂载目录内）")
    snapshots: list[int] = Field(..., description="在用读快照序号列表")
    max_bytes: int = Field(..., ge=0, description="产物字节上限（含换行）")

    @field_validator("files")
    @classmethod
    def _check_files(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("files 不能为空")
        if len(v) > 8:
            raise ValueError("单次最多提交 8 份文件")
        return v

    @field_validator("snapshots")
    @classmethod
    def _check_snapshots(cls, v: list[int]) -> list[int]:
        if not v:
            raise ValueError("snapshots 不能为空")
        if any(isinstance(x, bool) or x < 0 for x in v):
            raise ValueError("快照序号必须是非负整数")
        return v


class LineOut(BaseModel):
    key: str
    seq: int
    value: object
    source: str
    bytes: int = Field(..., description="该行计入换行后的字节数")


class CompactResponse(BaseModel):
    content: str = Field(..., description="替换文件完整内容（仅原行拼接，含换行）")
    byte_count: int
    max_bytes: int
    kept_lines: list[LineOut]
    dropped_count: int
    snapshots: list[int]


class MinBytesError(BaseModel):
    min_required_bytes: int


class ReadResponse(BaseModel):
    key: str
    seq: int
    value: object
    source: str
    snapshot: int | None
