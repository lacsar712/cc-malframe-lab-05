# -*- coding: utf-8 -*-
"""畸形字节流对抗编解码台 · 校验和核验（ARC-OOB 越界锁写口）。"""
from __future__ import annotations

import sqlite3
from typing import Any

from db import audit, connect, now_iso, write_tx
from services import arc_lock, codec_core
from services.policy import validate_status

CHK_COLS = ['chk_no', 'arc_no', 'algo', 'expect_hex', 'got_hex',
            'status', 'note', 'actor', 'created_at', 'updated_at']


def list_items(limit: int = 200, *, annotate: bool = True) -> list[dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM checksum_verify ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    items = [dict(r) for r in rows]
    if annotate:
        from services.ledger_svc import enrich_checksums
        enrich_checksums(items)
    return items


def get_item(item_id: int) -> dict[str, Any] | None:
    with connect() as conn:
        r = conn.execute("SELECT * FROM checksum_verify WHERE id=?", (item_id,)).fetchone()
    return dict(r) if r else None


def _normalize_payload(payload: dict[str, Any]) -> dict[str, Any]:
    data = dict(payload or {})
    data.setdefault("status", "草稿")
    data.setdefault("note", "")
    data.setdefault("algo", "sha256")
    data.setdefault("expect_hex", "")
    for key in ['chk_no', 'arc_no', 'got_hex']:
        if data.get(key) in (None, ""):
            raise ValueError(f"{key}不能为空")
    data["chk_no"] = str(data["chk_no"]).strip()
    data["arc_no"] = str(data["arc_no"]).strip()
    data["algo"] = str(data.get("algo") or "sha256").strip() or "sha256"
    data["expect_hex"] = str(data.get("expect_hex") or "").strip()
    data["got_hex"] = str(data["got_hex"]).strip()
    if data.get("status") in (None, ""):
        data["status"] = "草稿"
    return data


def _insert_or_replay(data: dict[str, Any], actor: str) -> dict[str, Any]:
    """BEGIN IMMEDIATE 串行化双席抢写；同 chk_no 幂等回放，保证摘要主行只有一条。"""
    ts = now_iso()
    data["created_at"] = data.get("created_at") or ts
    data["updated_at"] = ts
    data["actor"] = actor or data.get("actor") or "system"
    replayed = False
    item_id = None
    try:
        with write_tx() as conn:
            old = conn.execute(
                "SELECT id FROM checksum_verify WHERE chk_no=? ORDER BY id LIMIT 1", (data["chk_no"],)
            ).fetchone()
            if old is not None:
                item_id = int(old["id"])
                replayed = True
            else:
                values = [data.get(c) for c in CHK_COLS]
                ph = ", ".join("?" for _ in CHK_COLS)
                cur = conn.execute(
                    "INSERT INTO checksum_verify (" + ", ".join(CHK_COLS) + ") VALUES (" + ph + ")",
                    values,
                )
                item_id = int(cur.lastrowid)
    except sqlite3.IntegrityError:
        # 唯一索引兜底：并发同单号抢写时，赢家已提交，本席回放既有摘要行。
        existing = get_item_by_chk(data["chk_no"])
        if existing is None:
            raise
        item_id = int(existing["id"])
        replayed = True
    audit(
        "checksum_verify", item_id,
        "verify_idempotent_replay" if replayed else "create",
        "双席抢核验幂等收敛：重复核验单号回放既有摘要行" if replayed else "校验和核验写入",
        data["actor"],
    )
    item = get_item(item_id)
    if not item:
        raise ValueError("写入后读取失败")
    item["idempotent_replay"] = replayed
    return item


def get_item_by_chk(chk_no: str) -> dict[str, Any] | None:
    with connect() as conn:
        r = conn.execute(
            "SELECT * FROM checksum_verify WHERE chk_no=? ORDER BY id LIMIT 1", (chk_no,)
        ).fetchone()
    return dict(r) if r else None


def create_item(payload: dict[str, Any], actor: str) -> dict[str, Any]:
    data = _normalize_payload(payload)
    # 同锁第一闸：ARC-OOB 越界档禁止校验摘要落库（主行与挂靠边都不写）。
    arc_lock.assert_verifiable(data["arc_no"])
    return _insert_or_replay(data, actor)


def verify_persist(payload: dict[str, Any], actor: str, data: bytes | None = None) -> dict[str, Any]:
    """校验详情页「核验落库」：越界守门 → 可选实算 sha256 → 幂等落库。

    越界包在守门处即被拒（ARC_OOB_LOCK，含核验拒因），不会走到摘要写入；
    有效包但摘要不匹配属于一次失败核验，仍留失败态主行。
    """
    body = dict(payload or {})
    verify_res: dict[str, Any] | None = None
    if data is not None:
        expect = body.get("expect_hex") or body.get("expect") or None
        verify_res = codec_core.checksum_ok(data, str(expect) if expect else None)
        if verify_res.get("status") == "成功" and verify_res.get("digest"):
            body["algo"] = verify_res.get("algo", "sha256")
            body["got_hex"] = verify_res["digest"]
            if not str(body.get("expect_hex") or "").strip():
                body["expect_hex"] = str(expect or "")
            if not str(body.get("status") or "").strip():
                body["status"] = "正式"
        else:
            body["got_hex"] = verify_res.get("digest") or str(body.get("got_hex") or "")
            if not str(body.get("status") or "").strip():
                body["status"] = "失败"
            reason = str(verify_res.get("reason") or "校验失败")
            body["note"] = ((str(body.get("note") or "") + " || " + reason).strip(" |"))[:500]
    item = create_item(body, actor)
    return {"item": item, "verify": verify_res,
            "lock": {"code": arc_lock.LOCK_CODE, "oob": False}}


def candidates(limit: int = 200) -> dict[str, Any]:
    """报告候补策略读模型（与归档/校验同锁同源）。"""
    from services.ledger_svc import report_candidate_board
    return report_candidate_board(limit)


def update_status(item_id: int, status: str, actor: str) -> dict[str, Any]:
    if not status:
        raise ValueError("状态不能为空")
    validate_status("checksum_verify", status)
    old = get_item(item_id)
    if not old:
        raise ValueError("记录不存在")
    with connect() as conn:
        conn.execute(
            "UPDATE checksum_verify SET status=?, updated_at=? WHERE id=?",
            (status, now_iso(), item_id),
        )
        conn.commit()
    audit("checksum_verify", item_id, "status", str(old.get("status")) + " -> " + status, actor)
    item = get_item(item_id)
    if not item:
        raise ValueError("记录不存在")
    return item


def summarize() -> dict[str, Any]:
    rows = list_items(500, annotate=False)
    by: dict[str, int] = {}
    for r in rows:
        st = str(r.get("status") or "未知")
        by[st] = by.get(st, 0) + 1
    return {"title": "校验和核验", "total": len(rows), "by_status": by}


def page_bundle() -> dict[str, Any]:
    return {
        "service": "checksums_svc",
        "title": "校验和核验",
        "table": "checksum_verify",
        "summary": summarize(),
        "note": "校验和核验写口服务本工序；下游联读走 mal_gate。",
        "key_field": "chk_no",
    }

def chks_check_01() -> str:
    """值班核对 1：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对1|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_02() -> str:
    """值班核对 2：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对2|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_03() -> str:
    """值班核对 3：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对3|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_04() -> str:
    """值班核对 4：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对4|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_05() -> str:
    """值班核对 5：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对5|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_06() -> str:
    """值班核对 6：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对6|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_07() -> str:
    """值班核对 7：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对7|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_08() -> str:
    """值班核对 8：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对8|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_09() -> str:
    """值班核对 9：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对9|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_10() -> str:
    """值班核对 10：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对10|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_11() -> str:
    """值班核对 11：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对11|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_12() -> str:
    """值班核对 12：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对12|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_13() -> str:
    """值班核对 13：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对13|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_14() -> str:
    """值班核对 14：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对14|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_15() -> str:
    """值班核对 15：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对15|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_16() -> str:
    """值班核对 16：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对16|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_17() -> str:
    """值班核对 17：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对17|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_18() -> str:
    """值班核对 18：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对18|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_19() -> str:
    """值班核对 19：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对19|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_20() -> str:
    """值班核对 20：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对20|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_21() -> str:
    """值班核对 21：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对21|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_22() -> str:
    """值班核对 22：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对22|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_23() -> str:
    """值班核对 23：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对23|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_24() -> str:
    """值班核对 24：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对24|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))

def chks_check_25() -> str:
    """值班核对 25：校验和核验与编解码链对照。"""
    s = summarize()
    return "校验和核验|核对25|total=" + str(s.get("total")) + "|by=" + str(s.get("by_status"))


def chks_bundle() -> list[str]:
    return [fn() for fn in [chks_check_01, chks_check_02, chks_check_03, chks_check_04, chks_check_05, chks_check_06, chks_check_07, chks_check_08, chks_check_09, chks_check_10, chks_check_11, chks_check_12, chks_check_13, chks_check_14, chks_check_15, chks_check_16, chks_check_17, chks_check_18, chks_check_19, chks_check_20, chks_check_21, chks_check_22, chks_check_23, chks_check_24, chks_check_25]]

