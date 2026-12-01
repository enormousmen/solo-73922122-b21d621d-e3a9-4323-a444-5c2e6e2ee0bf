"""FastAPI 离线服务入口。

启动：``uvicorn app.main:app --host 0.0.0.0 --port 8000``
数据目录由环境变量 ``SSTABLE_DATA_DIR`` 指定（默认 ``/data``）。
凭证签名种子由 ``RECEIPT_SIGNING_SEED``（64 位十六进制）指定；省略则用
固定的演示种子，保证容器重启后旧凭证仍可核验。
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

from .core import Store, StoreError
from .merkle import b64d, b64e
from .receipts import (
    DigestError,
    DigestMismatch,
    build_table,
    decode_digest,
    encode_digest,
    issue_receipt,
    key_id_for,
    load_signing_key,
    lookup_version,
    resolve_digest,
    verify_receipt,
)
from .schemas import (
    CompactRequest,
    CompactResponse,
    DigestRequest,
    DigestResponse,
    EvidenceResponse,
    IntervalOut,
    KeyInfoResponse,
    LineOut,
    MinBytesError,
    ReadResponse,
    VerifyRequest,
    VerifyResponse,
)

DATA_DIR = os.environ.get("SSTABLE_DATA_DIR", "/data")

app = FastAPI(
    title="离线 SSTable 压实服务",
    version="1.1.0",
    description=(
        "只读挂载目录上的最小字节 SSTable compaction 与快照一致性读取；"
        "可为所选表签发快照有效区间凭证，接收方无原表也能离线核验。"
    ),
    openapi_tags=[
        {"name": "压实", "description": "原有：读取、最小字节压实"},
        {"name": "凭证", "description": "摘要、取证、离线核验与公钥"},
    ],
)


def get_store() -> Store:
    return Store(DATA_DIR)


def get_signing_key():
    return load_signing_key(os.environ.get("RECEIPT_SIGNING_SEED") or None)


@app.exception_handler(StoreError)
def _store_error_handler(_request: Any, exc: StoreError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(DigestError)
def _digest_error_handler(_request: Any, exc: DigestError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.exception_handler(DigestMismatch)
def _digest_mismatch_handler(_request: Any, exc: DigestMismatch) -> JSONResponse:
    # 摘要与当前表不符：拒绝签发；旧凭证仍可按原摘要独立核验
    return JSONResponse(status_code=409, content={"detail": str(exc)})


@app.get("/files", summary="列出挂载目录中的 SSTable 文件", tags=["压实"])
def list_files() -> dict[str, list[str]]:
    return {"files": get_store().list_files()}


@app.get(
    "/keys/{key}",
    response_model=ReadResponse,
    tags=["压实"],
    summary="单键读取：取不晚于快照的最高序号；省略快照取最新",
)
def read_key(
    key: str,
    file: str | None = Query(None, description="只查指定文件；省略则查全部文件"),
    snapshot: int | None = Query(None, ge=0, description="快照序号；省略取最新"),
) -> ReadResponse:
    store = get_store()
    try:
        winner = store.read(key=key, snapshot=snapshot, file=file)
    except StoreError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    if winner is None:
        # tombstone 或无任何不晚于快照的行：值缺失
        raise HTTPException(status_code=404, detail="key 在该快照下不存在（删除或从未写入）")
    return ReadResponse(
        key=winner.key,
        seq=winner.seq,
        value=winner.value,
        source=winner.source,
        snapshot=snapshot,
    )


@app.post(
    "/compact",
    response_model=CompactResponse,
    tags=["压实"],
    responses={413: {"model": MinBytesError, "description": "超出字节上限"}},
    summary="提交待合并文件/快照/字节上限，返回最小字节有序替换内容",
)
def compact(req: CompactRequest) -> CompactResponse | JSONResponse:
    store = get_store()
    try:
        content, byte_count, kept, dropped = store.compact(
            selected=req.files, snapshots=req.snapshots
        )
    except StoreError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if byte_count > req.max_bytes:
        # 超限时只报最少所需字节，不返回替换内容
        return JSONResponse(status_code=413, content={"min_required_bytes": byte_count})

    return CompactResponse(
        content=content,
        byte_count=byte_count,
        max_bytes=req.max_bytes,
        kept_lines=[
            LineOut(
                key=ln.key, seq=ln.seq, value=ln.value, source=ln.source,
                bytes=ln.byte_cost,
            )
            for ln in kept
        ],
        dropped_count=len(dropped),
        snapshots=sorted(set(req.snapshots)),
    )


# ---------------------------------------------------------------------------
# 摘要 / 证据 / 离线核验
# ---------------------------------------------------------------------------

@app.get(
    "/receipts/key",
    response_model=KeyInfoResponse,
    tags=["凭证"],
    summary="获取凭证核验公钥（接收方留存一次即可离线验签）",
)
def receipt_key() -> KeyInfoResponse:
    sk = get_signing_key()
    return KeyInfoResponse(
        key_id=key_id_for(sk.public_key),
        public_key=b64e(sk.public_key),
        note="凭证只依赖该公钥与摘要，核验时无需访问服务端或原表",
    )


@app.post(
    "/digests",
    response_model=DigestResponse,
    tags=["凭证"],
    summary="为所选挂载 SSTable 生成摘要（供接收方事先留存）",
)
def create_digest(req: DigestRequest) -> DigestResponse:
    store = get_store()
    table = build_table(store, req.files)
    sk = get_signing_key()
    return DigestResponse(
        digest=encode_digest(table),
        merkle_root=table.root,
        files=list(table.files),
        row_count=table.row_count,
        key_count=table.key_count,
        tree_height=table.tree_height,
        key_id=key_id_for(sk.public_key),
        public_key=b64e(sk.public_key),
    )


@app.get(
    "/evidence/{key}",
    response_model=EvidenceResponse,
    tags=["凭证"],
    responses={
        404: {"description": "该快照下无可见值（无行或命中删除）"},
        409: {"description": "摘要与当前表不符，拒绝签发"},
    },
    summary="按摘要/键/快照取证：返回值、有效区间与签名凭证",
)
def get_evidence(
    key: str,
    digest: str = Query(..., description="摘要句柄（POST /digests 获取）"),
    snapshot: int = Query(..., ge=0, description="快照序号"),
) -> EvidenceResponse:
    store = get_store()
    ref, table = resolve_digest(store, digest)  # 换表 -> 409
    hit = lookup_version(table, key, snapshot)
    if hit is None:
        raise HTTPException(
            status_code=404,
            detail="key 在该快照下无可见值（无行或命中删除），不签发凭证",
        )
    receipt = issue_receipt(get_signing_key(), table=table, key=key, hit=hit)
    return EvidenceResponse(
        key=key,
        snapshot=snapshot,
        seq=hit.version.seq,
        value=hit.version.value,
        digest=encode_digest(table),
        merkle_root=table.root,
        interval=IntervalOut(**hit.interval.as_dict()),
        receipt=receipt,
    )


@app.post(
    "/receipts/verify",
    response_model=VerifyResponse,
    tags=["凭证"],
    summary="离线核验：凭留存的摘要+凭证核准键、值与完整区间，并判断快照是否落在区间内",
)
def verify(req: VerifyRequest) -> VerifyResponse:
    public_key = None
    if req.public_key:
        try:
            public_key = b64d(req.public_key)
        except Exception as exc:  # noqa: BLE001
            raise HTTPException(status_code=400, detail="public_key 不是合法 base64") from exc
    else:
        public_key = get_signing_key().public_key

    expected_root = None
    expected_row_count = expected_key_count = expected_tree_height = None
    if req.digest is not None:
        # 核验只依赖留存的摘要句柄本身，不重算当前挂载表：
        # 换表后旧凭证仍可按原摘要核验
        try:
            ref = decode_digest(req.digest)
        except DigestError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        expected_root = ref.root
        expected_row_count = ref.row_count
        expected_key_count = ref.key_count
        expected_tree_height = ref.tree_height

    outcome = verify_receipt(
        req.receipt,
        expected_key=req.key,
        expected_value=req.value,
        snapshot=req.snapshot,
        expected_root=expected_root,
        expected_row_count=expected_row_count,
        expected_key_count=expected_key_count,
        expected_tree_height=expected_tree_height,
        public_key=public_key,
    )
    return VerifyResponse(
        valid=outcome.valid,
        authentic=outcome.authentic,
        checks=outcome.checks,
        interval=outcome.interval,
        error=outcome.error,
    )
