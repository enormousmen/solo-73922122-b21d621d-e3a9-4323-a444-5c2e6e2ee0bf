"""Pydantic 请求/响应模型。"""

from __future__ import annotations

from typing import Any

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


# ---------------------------------------------------------------------------
# 摘要 / 凭证
# ---------------------------------------------------------------------------

class DigestRequest(BaseModel):
    files: list[str] = Field(..., description="生成摘要的 JSONL 文件名（挂载目录内）")

    @field_validator("files")
    @classmethod
    def _check_files(cls, v: list[str]) -> list[str]:
        if not v:
            raise ValueError("files 不能为空")
        if len(v) > 8:
            raise ValueError("单次最多提交 8 份文件")
        return v


class DigestResponse(BaseModel):
    digest: str = Field(..., description="摘要句柄 dsg1.<base64url>，供接收方留存")
    merkle_root: str = Field(..., description="整表 Merkle 根")
    files: list[str]
    row_count: int
    key_count: int
    tree_height: int = Field(..., description="整表树高 ceil(log2(row_count))")
    key_id: str = Field(..., description="签发密钥标识（指纹）")
    public_key: str = Field(..., description="Ed25519 公钥，base64")
    algorithm: str = "Ed25519"


class IntervalOut(BaseModel):
    from_seq: int
    to_seq: int | None = Field(None, description="null 表示末版无上界")
    lower: str = "inclusive"
    upper: str = "exclusive"


class EvidenceResponse(BaseModel):
    key: str
    snapshot: int
    seq: int
    value: Any
    digest: str
    merkle_root: str
    interval: IntervalOut
    receipt: dict[str, Any] = Field(..., description="自包含凭证（含签名与证明）")


class VerifyRequest(BaseModel):
    receipt: dict[str, Any] = Field(..., description="服务端签发的凭证")
    key: str = Field(..., description="待核验的键")
    value: Any = Field(..., description="待核验的值（字符串或 null）")
    snapshot: int = Field(..., ge=0, description="待回填的快照序号")
    digest: str | None = Field(None, description="接收方留存的摘要句柄")
    public_key: str | None = Field(None, description="Ed25519 公钥 base64；省略用服务端密钥")

    @field_validator("key")
    @classmethod
    def _check_key(cls, v: str) -> str:
        if not v:
            raise ValueError("key 不能为空")
        return v


class VerifyResponse(BaseModel):
    valid: bool = Field(..., description="全部检查通过（凭证真实、属于该摘要且快照落在区间内）")
    authentic: bool = Field(
        ..., description="凭证真实性与区间自洽（签名/证明/区间锚定）；不含摘要归属与快照命中"
    )
    checks: dict[str, bool | None]
    interval: dict[str, Any] | None
    error: str | None = None


class KeyInfoResponse(BaseModel):
    key_id: str
    public_key: str
    algorithm: str = "Ed25519"
    note: str
