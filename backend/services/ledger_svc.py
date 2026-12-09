# -*- coding: utf-8 -*-
"""账实对账门 · 归档主行 ↔ 校验边 ↔ 报告候补边 三账一致 + 内存红线探针。

所有大批量对账走 SQLite 集合聚合与临时表 JOIN，Python 侧只保留计数与
限量明细（``detail_limit``），不把全量行/载荷读进内存，保证压测内存不越红线。
"""
from __future__ import annotations

import os
import resource
from pathlib import Path
from typing import Any

from db import connect, now_iso
from services import arc_lock

RED_LINE_MB = int(os.environ.get("MALFRAME_MEM_RED_LINE_MB", "256"))
DETAIL_LIMIT = int(os.environ.get("MALFRAME_LEDGER_DETAIL_LIMIT", "300"))

POLICY = {
    "code": "ARC-OOB-HARD-LOCK-A",
    "label": "ARC-OOB 硬锁口径 A（已钉死）",
    "rule": "越界键在归档列表亮「越界锁」+核验拒因；校验详情/写口读不到也落不了该键的正式摘要；"
            "报告候补策略把该键挂靠校验列为拦截/影子，永不渲染可出报假绿；越界徽与可核徽同键互斥。",
    "badge_exclusive": True,
    "reverify_same_key_after_clear": False,
    "remediation": "纠正须更换 arc_no 重走链；既有污染影子行保留可见并由对账门判红，可隔离标记。",
}


# ---------------------------------------------------------------- memory probe

def _rss_mb() -> float:
    try:
        for line in Path("/proc/self/status").read_text(encoding="utf-8").splitlines():
            if line.startswith("VmRSS:"):
                return round(int(line.split()[1]) / 1024.0, 2)
    except Exception:
        pass
    try:
        return round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    except Exception:
        return 0.0


def memory_snapshot() -> dict[str, Any]:
    rss = _rss_mb()
    try:
        peak = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0, 2)
    except Exception:
        peak = rss
    return {
        "rss_mb": rss,
        "peak_rss_mb": peak,
        "red_line_mb": RED_LINE_MB,
        "rss_within_red_line": rss <= RED_LINE_MB,
        "peak_within_red_line": peak <= RED_LINE_MB,
        # 压测以峰值为准：峰值越线即判内存红线失败。
        "within_red_line": peak <= RED_LINE_MB,
        "probe": "procfs VmRSS + getrusage(RUSAGE_SELF).ru_maxrss (MiB)",
    }


# ---------------------------------------------------------------- reconciliation

def _one(conn, sql: str, args: tuple = ()) -> int:
    return int(conn.execute(sql, args).fetchone()[0])


def reconcile(detail_limit: int | None = None) -> dict[str, Any]:
    """三账对账主入口。返回计数、红账 mismatch、越界锁键、影子摘要、假绿报告与可出报候补。"""
    limit = DETAIL_LIMIT if detail_limit is None else max(0, int(detail_limit))
    mem = memory_snapshot()
    conn = connect()
    try:
        conn.execute("PRAGMA busy_timeout=8000")
        # 越界锁键集合：SQL 粗筛与 arc_lock 的分类信号保持一致，避免全量搬运到 Python。
        conn.execute(
            """
            CREATE TEMP TABLE _oob_arc AS
            SELECT DISTINCT arc_no AS arc_no FROM archive_expand
             WHERE status = ?
                OR note LIKE '%越界%' OR note LIKE '%越过包界%' OR note LIKE '%内层偏移%'
                OR note LIKE '%OOB%' OR note LIKE '%oob%'
            UNION
            SELECT arc_no FROM arc_oob_evidence WHERE verdict = 'OOB'
            """,
            (arc_lock.OOB_STATUS,),
        )
        conn.execute(
            """
            CREATE TEMP TABLE _oob_chk AS
            SELECT DISTINCT c.chk_no AS chk_no
              FROM checksum_verify c JOIN _oob_arc o ON o.arc_no = c.arc_no
            """
        )

        arc_total = _one(conn, "SELECT COUNT(*) FROM archive_expand")
        chk_total = _one(conn, "SELECT COUNT(*) FROM checksum_verify")
        rpt_total = _one(conn, "SELECT COUNT(*) FROM fight_report")
        oob_arc_count = _one(conn, "SELECT COUNT(*) FROM _oob_arc")

        shadow_total = _one(
            conn,
            "SELECT COUNT(*) FROM checksum_verify c JOIN _oob_arc o ON o.arc_no=c.arc_no",
        )
        fake_green_total = _one(
            conn,
            "SELECT COUNT(*) FROM fight_report r JOIN _oob_chk c ON c.chk_no=r.chk_no",
        )
        dangling_chk_total = _one(
            conn,
            """SELECT COUNT(*) FROM checksum_verify c
                LEFT JOIN (SELECT DISTINCT arc_no FROM archive_expand) a ON a.arc_no=c.arc_no
                WHERE a.arc_no IS NULL""",
        )
        dangling_rpt_total = _one(
            conn,
            """SELECT COUNT(*) FROM fight_report r
                LEFT JOIN (SELECT DISTINCT chk_no FROM checksum_verify) k ON k.chk_no=r.chk_no
                WHERE k.chk_no IS NULL""",
        )
        dup_chk_extra = _one(
            conn,
            """SELECT COALESCE(SUM(c-1),0) FROM (
                 SELECT chk_no, COUNT(*) c FROM checksum_verify GROUP BY chk_no HAVING c>1
               )""",
        )
        dup_arc_keys = conn.execute(
            "SELECT arc_no, COUNT(*) c FROM archive_expand GROUP BY arc_no HAVING c>1 ORDER BY c DESC LIMIT ?",
            (limit,),
        ).fetchall()

        # 对抗分账实：越界影子报告的分数必须从正式对抗分中剔除。
        official_score = conn.execute(
            """SELECT COUNT(*) n, COALESCE(SUM(r.score),0.0) s, COALESCE(AVG(r.score),0.0) a
                 FROM fight_report r
                 JOIN checksum_verify c ON c.chk_no=r.chk_no
                 LEFT JOIN _oob_arc o ON o.arc_no=c.arc_no
                WHERE o.arc_no IS NULL"""
        ).fetchone()
        polluted_score = conn.execute(
            """SELECT COUNT(*) n, COALESCE(SUM(r.score),0.0) s
                 FROM fight_report r JOIN _oob_chk c ON c.chk_no=r.chk_no"""
        ).fetchone()

        # ---- bounded detail lists -------------------------------------------------
        oob_keys = [dict(r) for r in conn.execute(
            """SELECT o.arc_no AS arc_no,
                      (SELECT status FROM archive_expand a WHERE a.arc_no=o.arc_no
                       ORDER BY a.id DESC LIMIT 1) AS status,
                      (SELECT note FROM archive_expand a WHERE a.arc_no=o.arc_no
                       ORDER BY a.id DESC LIMIT 1) AS note,
                      (SELECT reason FROM arc_oob_evidence e WHERE e.arc_no=o.arc_no) AS evidence_reason,
                      (SELECT COUNT(*) FROM checksum_verify c WHERE c.arc_no=o.arc_no) AS checksum_edges,
                      (SELECT COUNT(*) FROM fight_report r WHERE r.chk_no IN
                         (SELECT c.chk_no FROM checksum_verify c WHERE c.arc_no=o.arc_no)) AS report_edges
                 FROM _oob_arc o
                ORDER BY o.arc_no LIMIT ?""",
            (limit,),
        ).fetchall()]
        for k in oob_keys:
            cls = arc_lock.classify_archive(
                {"arc_no": k["arc_no"], "status": k.get("status") or "", "note": k.get("note") or ""},
                {"verdict": "OOB", "reason": k.get("evidence_reason") or ""} if k.get("evidence_reason") else None,
            )
            k["reason"] = cls["reason"]
            k["badge"] = "越界锁"

        shadow_checksums = [dict(r) for r in conn.execute(
            """SELECT c.id, c.chk_no, c.arc_no, c.algo, c.status, c.expect_hex, c.got_hex,
                      c.note, c.actor, c.created_at
                 FROM checksum_verify c JOIN _oob_arc o ON o.arc_no=c.arc_no
                ORDER BY c.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()]
        for s in shadow_checksums:
            s["lock_state"] = "oob_shadow"
            s["badge"] = "越界锁·影子摘要"
            s["rejection_reason"] = next(
                (k["reason"] for k in oob_keys if k["arc_no"] == s["arc_no"]),
                "ARC-OOB 内层偏移越过包界",
            )

        fake_green_reports = [dict(r) for r in conn.execute(
            """SELECT r.id, r.rpt_no, r.chk_no, r.score, r.verdict, r.status, r.note,
                      cv.arc_no AS arc_no
                 FROM fight_report r
                 JOIN _oob_chk c ON c.chk_no=r.chk_no
                 JOIN checksum_verify cv ON cv.chk_no=r.chk_no
                 JOIN _oob_arc o ON o.arc_no=cv.arc_no
                ORDER BY r.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()]
        for g in fake_green_reports:
            g["lock_state"] = "fake_green_blocked"
            g["badge"] = "越界假绿·禁出报"
            g["fake_green"] = True
            g["rejection_reason"] = "报告候补对账：挂靠核验属于 ARC-OOB 越界档，不得渲染为可出报"

        dangling_checksums = [dict(r) for r in conn.execute(
            """SELECT c.id, c.chk_no, c.arc_no, c.status, c.note
                 FROM checksum_verify c
                 LEFT JOIN (SELECT DISTINCT arc_no FROM archive_expand) a ON a.arc_no=c.arc_no
                WHERE a.arc_no IS NULL ORDER BY c.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()]
        dangling_reports = [dict(r) for r in conn.execute(
            """SELECT r.id, r.rpt_no, r.chk_no, r.score, r.verdict, r.status
                 FROM fight_report r
                 LEFT JOIN (SELECT DISTINCT chk_no FROM checksum_verify) k ON k.chk_no=r.chk_no
                WHERE k.chk_no IS NULL ORDER BY r.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()]
        duplicate_chk = [dict(r) for r in conn.execute(
            "SELECT chk_no, COUNT(*) AS copies FROM checksum_verify GROUP BY chk_no HAVING COUNT(*)>1 "
            "ORDER BY copies DESC, chk_no LIMIT ?",
            (limit,),
        ).fetchall()]

        candidates = [dict(r) for r in conn.execute(
            """SELECT c.id, c.chk_no, c.arc_no, c.algo, c.expect_hex, c.got_hex,
                      c.status AS chk_status, c.note AS chk_note, c.updated_at AS chk_updated_at,
                      r.rpt_no, r.status AS rpt_status, r.verdict AS rpt_verdict, r.score AS rpt_score
                 FROM checksum_verify c
                 JOIN (SELECT DISTINCT arc_no FROM archive_expand) a ON a.arc_no=c.arc_no
                 LEFT JOIN _oob_arc o ON o.arc_no=c.arc_no
                 LEFT JOIN (SELECT x.* FROM fight_report x
                              JOIN (SELECT chk_no, MAX(id) AS mid FROM fight_report GROUP BY chk_no) m
                                ON m.mid=x.id) r ON r.chk_no=c.chk_no
                WHERE o.arc_no IS NULL
                ORDER BY c.id DESC LIMIT ?""",
            (limit,),
        ).fetchall()]
        candidate_total = _one(
            conn,
            """SELECT COUNT(*) FROM checksum_verify c
                JOIN (SELECT DISTINCT arc_no FROM archive_expand) a ON a.arc_no=c.arc_no
                LEFT JOIN _oob_arc o ON o.arc_no=c.arc_no WHERE o.arc_no IS NULL""",
        )
        digest_mismatch_total = 0
        for c in candidates:
            exp = str(c.get("expect_hex") or "").strip().lower().replace("sha256:", "")
            got = str(c.get("got_hex") or "").strip().lower()
            c["digest_match"] = bool(exp and got and len(exp) == 64 and exp == got)
            if not c["digest_match"] and exp and got and len(exp) == 64 and len(got) == 64:
                digest_mismatch_total += 1
            c["reportable"] = True  # 口径 A：干净链键即可进报告候补；越界键在上方拦截列表
            c["badge"] = "可出报候补"

    finally:
        conn.close()

    # ---- 红账 mismatch（账实不符）------------------------------------------------
    mismatches: list[dict[str, Any]] = []
    for s in shadow_checksums:
        mismatches.append({
            "code": "ARC_OOB_SHADOW_CHECKSUM", "severity": "red",
            "arc_no": s.get("arc_no"), "chk_no": s.get("chk_no"), "rpt_no": None,
            "detail": "校验摘要主行已进库但归档仍越界，且校验挂靠边已写：越界影子摘要不得当正式",
            "row_id": s.get("id"),
        })
    for g in fake_green_reports:
        mismatches.append({
            "code": "REPORT_FAKE_GREEN_OOB", "severity": "red",
            "arc_no": g.get("arc_no"), "chk_no": g.get("chk_no"), "rpt_no": g.get("rpt_no"),
            "detail": "报告候补对账把越界核验渲成可出报假绿，对抗分污染",
            "row_id": g.get("id"),
        })
    for d in dangling_checksums:
        mismatches.append({
            "code": "DANGLING_CHECKSUM_ARC", "severity": "red",
            "arc_no": d.get("arc_no"), "chk_no": d.get("chk_no"), "rpt_no": None,
            "detail": "校验边挂靠的归档主行不存在，账册与边表对不上", "row_id": d.get("id"),
        })
    for d in dangling_reports:
        mismatches.append({
            "code": "DANGLING_REPORT_CHK", "severity": "red",
            "arc_no": None, "chk_no": d.get("chk_no"), "rpt_no": d.get("rpt_no"),
            "detail": "报告候补边挂靠的校验主行不存在，账册与边表对不上", "row_id": d.get("id"),
        })
    for d in duplicate_chk:
        mismatches.append({
            "code": "DUP_CHK_NO_DOUBLE_WRITE", "severity": "red",
            "arc_no": None, "chk_no": d.get("chk_no"), "rpt_no": None,
            "detail": f"同一核验单号存在 {d.get('copies')} 条摘要行（双席抢核验双写），账册边表不唯一",
        })
    warnings: list[dict[str, Any]] = [
        {"code": "DUP_ARCHIVE_KEY", "severity": "warn", "arc_no": str(k["arc_no"]),
         "detail": f"归档键 {k['arc_no']} 有 {k['c']} 条主行"}
        for k in dup_arc_keys
    ]
    if digest_mismatch_total:
        warnings.append({
            "code": "CHECKSUM_DIGEST_MISMATCH", "severity": "warn",
            "detail": f"{digest_mismatch_total} 条候补校验的期望/实测摘要不一致（核验失败应留失败态，不影响越界锁对账）",
        })

    red_total = (shadow_total + fake_green_total + dangling_chk_total
                 + dangling_rpt_total + dup_chk_extra)
    page_ok = red_total == 0
    memory_ok = bool(mem["within_red_line"])
    gate_ready = page_ok and memory_ok

    return {
        "ok": gate_ready,
        "page_reconcile_ok": page_ok,
        "gate": {
            "page_reconcile_ok": page_ok,
            "memory_ok": memory_ok,
            "ready": gate_ready,
            "red_mismatch_total": red_total,
            "warning_total": len(warnings),
            "rule": "交卷闸 = 页面对账一致 且 内存探针不越红线，缺一即失败",
        },
        "policy": POLICY,
        "memory": mem,
        "counts": {
            "archives": arc_total,
            "oob_arcs": oob_arc_count,
            "checksums": chk_total,
            "shadow_checksums": shadow_total,
            "reports": rpt_total,
            "fake_green_reports": fake_green_total,
            "report_candidates": candidate_total,
            "dangling_checksums": dangling_chk_total,
            "dangling_reports": dangling_rpt_total,
            "duplicate_chk_extra_rows": dup_chk_extra,
        },
        "score_ledger": {
            "official_reports": int(official_score["n"] or 0),
            "official_score_sum": round(float(official_score["s"] or 0.0), 3),
            "official_score_avg": round(float(official_score["a"] or 0.0), 3),
            "polluted_oob_reports": int(polluted_score["n"] or 0),
            "polluted_oob_score_sum": round(float(polluted_score["s"] or 0.0), 3),
            "polluted_excluded_from_official": True,
        },
        "oob_keys": oob_keys,
        "mismatches": mismatches,
        "warnings": warnings,
        "shadow_checksums": shadow_checksums,
        "fake_green_reports": fake_green_reports,
        "dangling_checksums": dangling_checksums,
        "dangling_reports": dangling_reports,
        "duplicate_chk": duplicate_chk,
        "candidates": candidates,
        "truncated": {
            "detail_limit": limit,
            "mismatches_listed": len(mismatches),
            "oob_keys_listed": len(oob_keys),
            "candidates_listed": len(candidates),
        },
        "generated_at": now_iso(),
    }


def gate_summary() -> dict[str, Any]:
    r = reconcile(detail_limit=100)
    return {
        "ok": r["ok"],
        "gate": r["gate"],
        "memory": r["memory"],
        "counts": r["counts"],
        "score_ledger": r["score_ledger"],
        "mismatch_codes": sorted({m["code"] for m in r["mismatches"]}),
        "oob_keys": [{"arc_no": k["arc_no"], "reason": k["reason"]} for k in r["oob_keys"]],
        "generated_at": r["generated_at"],
    }


def report_candidate_board(limit: int | None = None) -> dict[str, Any]:
    r = reconcile(detail_limit=limit)
    blocked = [
        {"chk_no": s["chk_no"], "arc_no": s["arc_no"], "badge": "越界锁·禁候补",
         "reason": s.get("rejection_reason") or "ARC-OOB 越界锁"}
        for s in r["shadow_checksums"]
    ]
    return {
        "title": "对抗报告候补策略（ARC-OOB 同锁）",
        "policy": r["policy"],
        "gate": r["gate"],
        "memory": r["memory"],
        "reportable": r["candidates"],
        "blocked_oob": blocked,
        "fake_green": r["fake_green_reports"],
        "dangling_reports": r["dangling_reports"],
        "counts": r["counts"],
        "score_ledger": r["score_ledger"],
        "generated_at": r["generated_at"],
    }


# ---------------------------------------------------------------- list enrichment

def enrich_archives(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    omap = arc_lock.oob_reason_map()
    for it in items:
        reason = omap.get(str(it.get("arc_no") or ""), "")
        it["oob_locked"] = bool(reason)
        it["oob_reason"] = reason
        it["lock_state"] = "oob_locked" if reason else "open"
        it["badge_text"] = "越界锁" if reason else ""
    return items


def enrich_checksums(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    omap = arc_lock.oob_reason_map()
    with connect() as conn:
        arc_keys = {str(r["arc_no"]) for r in conn.execute("SELECT DISTINCT arc_no FROM archive_expand")}
    for it in items:
        an = str(it.get("arc_no") or "")
        reason = omap.get(an, "")
        it["oob_locked"] = bool(reason)
        it["oob_reason"] = reason
        if reason:
            it["lock_state"] = "oob_shadow"
            it["badge_text"] = "越界锁·影子摘要"
        elif an not in arc_keys:
            it["lock_state"] = "dangling_arc"
            it["badge_text"] = "断边·归档缺失"
        else:
            it["lock_state"] = "verifiable"
            it["badge_text"] = "可核"
    return items


def enrich_reports(items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    with connect() as conn:
        chk_arc = {
            str(r["chk_no"]): str(r["arc_no"])
            for r in conn.execute("SELECT chk_no, arc_no FROM checksum_verify")
        }
    omap = arc_lock.oob_reason_map()
    for it in items:
        cn = str(it.get("chk_no") or "")
        an = chk_arc.get(cn, "")
        reason = omap.get(an, "") if an else ""
        it["arc_no"] = an
        it["oob_locked"] = bool(reason)
        it["oob_reason"] = reason
        it["fake_green"] = bool(reason)
        if reason:
            it["lock_state"] = "fake_green_blocked"
            it["badge_text"] = "越界假绿·禁出报"
        elif cn not in chk_arc:
            it["lock_state"] = "dangling_chk"
            it["badge_text"] = "断边·核验缺失"
        else:
            it["lock_state"] = "eligible_chain"
            it["badge_text"] = "候补可对账"
    return items
