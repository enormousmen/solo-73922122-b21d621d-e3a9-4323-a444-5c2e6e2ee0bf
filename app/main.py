"""FastAPI 离线服务入口。

启动：``uvicorn app.main:app --host 0.0.0.0 --port 8000``
数据目录由环境变量 ``SSTABLE_DATA_DIR`` 指定（默认 ``/data``）。
"""

from __future__ import annotations

import os
from typing import Any

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import JSONResponse

from .core import Store, StoreError
from .schemas import (
    CompactRequest,
    CompactResponse,
    LineOut,
    MinBytesError,
    ReadResponse,
)

DATA_DIR = os.environ.get("SSTABLE_DATA_DIR", "/data")

app = FastAPI(
    title="离线 SSTable 压实服务",
    version="1.0.0",
    description="只读挂载目录上的最小字节 SSTable compaction 与快照一致性读取",
)


def get_store() -> Store:
    return Store(DATA_DIR)


@app.exception_handler(StoreError)
def _store_error_handler(_request: Any, exc: StoreError) -> JSONResponse:
    return JSONResponse(status_code=400, content={"detail": str(exc)})


@app.get("/files", summary="列出挂载目录中的 SSTable 文件")
def list_files() -> dict[str, list[str]]:
    return {"files": get_store().list_files()}


@app.get(
    "/keys/{key}",
    response_model=ReadResponse,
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
