# -*- coding: utf-8 -*-
"""ARC-OOB 内层越界锁 · 归档列表 / 校验详情 / 报告候补 三席同锁的唯一判定源。

口径（malframe-05 钉死，选定后禁止改口）：**ARC-OOB 硬锁口径 A**。

任一归档键 ``arc_no`` 被判定为“内层偏移越过包界”后，该键即为越界锁键：

1. 归档列表：只呈现 ``越界锁`` 徽标与 ``核验拒因``，绝不并写 ``可核`` 徽；
2. 校验详情/校验写口：拒绝该键的校验摘要落库（``ArcOobLocked`` / ``ARC_OOB_LOCK``），
   越界包不得进 checksum_verify 正式摘要；
3. 报告候补策略：挂靠该键的校验一律列为拦截/影子，永不渲染“可出报”假绿，
   既有污染行由对账门显式检出为影子摘要 / 假绿报告。

本口径不提供“同键清界后再点核验”的放行口；纠正须更换归档键（新 arc_no）重走链，
或由对账隔离把影子行标记为越界态。
"""
from __future__ import annotations

import re
import struct
from typing import Any

from db import audit, connect, now_iso

OOB_STATUS = "越界"
LOCK_CODE = "ARC_OOB_LOCK"
MAX_INNER_OFFSET = 1_000_000

# 与 ledger_svc 的 SQL 粗筛保持同一组信号词（Python 侧用正则做精确分类）。
OOB_NOTE_PATTERNS = (
    "越界",
    "越过包界",
    "内层偏移",
    "oob",
    "out-of-bounds",
    "out of bounds",
)
_OOB_RE = re.compile(
    r"(越界|越过包界|内层偏移|oob|out[_\- ]?of[_\- ]?bounds)",
    re.IGNORECASE,
)

LOCK_REASON_SHORT = "ARC-OOB 内层偏移越过包界，该档加越界锁：禁止校验摘要落库，报告候补不得出报"


class ArcOobLocked(ValueError):
    """越界锁拒绝落库/出报。携带机器可读 code 与核验拒因。"""

    def __init__(self, arc_no: str, reason: str, *, evidence: dict[str, Any] | None = None,
                 code: str = LOCK_CODE) -> None:
        self.code = code
        self.arc_no = str(arc_no or "")
        self.reason = reason or LOCK_REASON_SHORT
        self.evidence = evidence or {}
        super().__init__(f"[{code}] 归档 {self.arc_no or '?'} 越界锁：{self.reason}")


def probe_payload(data: bytes | None) -> dict[str, Any]:
    """对 NB 嵌套包做结构化 ARC-OOB 判定（兼容台内两种 NB 头读法）。

    紧凑头（fixture/单测惯用）：``NB`` + ``>I off@2`` + ``>I len@6``（头长 10）；
    编解码内核读法（codec_core.expand_archive）：``NB`` + 2 字节保留 +
    ``>I off@4`` + ``>I len@8``（头长 12）。任一种读法下偏移/终点越过包界即 OOB。
    """
    packet = bytes(data or b"")
    packet_len = len(packet)
    base: dict[str, Any] = {
        "kind": "NB-嵌套归档",
        "packet_len": packet_len,
        "inner_off": None,
        "inner_len": None,
        "end_off": None,
        "oob": False,
        "reason": "",
        "framings": [],
        "codec_verdict": None,
    }
    if not packet:
        base["reason"] = "空包：无内层边界可供对账"
        return base
    if packet[:2] != b"NB":
        base["kind"] = "非NB包"
        base["reason"] = "非 NB 嵌套标记包，ARC-OOB 内层偏移判定不适用"
        return base
    try:
        from services import codec_core
        base["codec_verdict"] = codec_core.expand_archive(packet)
    except Exception as exc:  # 内核判定异常不应影响锁判定
        base["codec_verdict"] = {"status": "失败", "reason": "codec探针异常：" + str(exc)}
    kv = base["codec_verdict"] or {}
    # 台内编解码内核的规范读法（12 字节头 off@4/len@8）是 ARC-OOB 的权威口径；
    # 内核因越界/出界/截断而失败时，顶层直接判 OOB（覆盖随仓 nested_probe.bin 这类
    # 紧凑构造但被规范读法判越界的事故包）。
    kernel_oob = bool(
        kv.get("status") == "失败"
        and _OOB_RE.search(str(kv.get("reason") or ""))
    )
    base["kernel_oob"] = kernel_oob

    if packet_len < 10:
        base["oob"] = True
        base["reason"] = f"NB 嵌套头截断：至少需10字节，实际包界仅 {packet_len} 字节"
        base["adjudication"] = "truncated-header"
        return base

    interpretations: list[tuple[str, int, int, int]] = []
    off_c, len_c = struct.unpack(">II", packet[2:10])
    interpretations.append(("compact-NB+off+len@2", off_c, len_c, 10))
    if packet_len >= 12:
        off_x, len_x = struct.unpack(">II", packet[4:12])
        interpretations.append(("codec-NB+rsv+off+len@4", off_x, len_x, 12))
    else:
        base["framings"].append({
            "framing": "codec-NB+rsv+off+len@4", "oob": True, "coherent": False,
            "reason": f"12字节嵌套头截断：包界仅{packet_len}字节（codec内核亦判嵌套头截断）",
        })

    reasons: list[str] = []
    primary_off = primary_len = primary_end = None
    cross_flags: list[bool] = []
    for name, off, length, hdr in interpretations:
        end = off + length
        fr_reasons: list[str] = []
        if off > packet_len:
            fr_reasons.append(f"内层偏移 {off} 越过包界 {packet_len}")
        if end > packet_len:
            fr_reasons.append(f"内层切片终点 {end} 越过包界 {packet_len}（off={off},len={length}）")
        if off > MAX_INNER_OFFSET:
            fr_reasons.append(f"内层偏移 {off} 超过安全上限 {MAX_INNER_OFFSET}")
        is_oob = bool(fr_reasons)
        cross_flags.append(is_oob)
        base["framings"].append({
            "framing": name, "inner_off": off, "inner_len": length, "end_off": end,
            "header_len": hdr, "oob": is_oob, "coherent": not is_oob,
            "reason": "；".join(fr_reasons),
        })
        if primary_off is None:
            primary_off, primary_len, primary_end = off, length, end
        if is_oob:
            reasons.append(f"[{name}] " + "；".join(fr_reasons))

    base.update(inner_off=primary_off, inner_len=primary_len, end_off=primary_end)

    # 顶层裁决（避免两种头读法互相误读造成的假锁）：
    #   1) 规范内核已判边界 OOB —— 以台内权威口径为准，判 OOB；
    #   2) 否则两种头读法都越过包界 —— 任一规范下都无法自洽，判 OOB；
    #   3) 仅一种读法越界而另一种自洽 —— 包在某一现行帧格式下完整，不判 OOB
    #      （交叉误读只保留在 framings 诊断里；真正的锁入由归档主行/证据信号兜底）。
    dual_cross = len(cross_flags) >= 2 and all(cross_flags)
    if kernel_oob or dual_cross:
        base["oob"] = True
        base["adjudication"] = "kernel-authority" if kernel_oob else "both-framings-cross"
        base["reason"] = "ARC-OOB 内层偏移越过包界：" + " || ".join(
            [("内核：" + str(kv.get("reason") or "")) if kernel_oob else ""] + reasons
        ).strip(" |")
    else:
        base["oob"] = False
        base["adjudication"] = "one-framing-in-bounds" if any(cross_flags) else "all-framings-in-bounds"
        base["reason"] = (
            f"内层切片在至少一种 NB 头读法下落在包界 {packet_len} 之内"
            f"（主读法 [{primary_off}:{primary_end}]；内核：{kv.get('status')}"
            + (f"/{kv.get('reason')}" if kv.get("reason") else "") + "）"
        )
    return base


def get_evidence_map() -> dict[str, dict[str, Any]]:
    with connect() as conn:
        rows = conn.execute("SELECT * FROM arc_oob_evidence").fetchall()
    return {str(r["arc_no"]): dict(r) for r in rows}


def classify_archive(row: Any, evidence: dict[str, Any] | None = None) -> dict[str, Any]:
    """把一条 archive_expand 主行（dict/Row）分类为越界锁或开放档。"""
    if row is None:
        return {"arc_no": "", "oob": False, "reason": "", "reasons": [], "sources": []}
    d = dict(row) if not isinstance(row, dict) else dict(row)
    arc_no = str(d.get("arc_no") or "")
    status = str(d.get("status") or "").strip()
    note = str(d.get("note") or "")
    reasons: list[str] = []
    sources: list[str] = []
    if status == OOB_STATUS:
        reasons.append(f"归档主行状态为「{OOB_STATUS}」")
        sources.append("archive_expand.status=越界")
    if _OOB_RE.search(note):
        hit = _OOB_RE.search(note)
        token = hit.group(0) if hit else "越界"
        reasons.append(f"归档备注携带 ARC-OOB 信号（{token}）：{note.strip()[:100]}")
        sources.append("archive_expand.note")
    ev = evidence if evidence is not None else None
    if ev is None and arc_no:
        ev = get_evidence_map().get(arc_no)
    if ev and str(ev.get("verdict") or "") == "OOB":
        reasons.append("越界锁证据登记：" + str(ev.get("reason") or "结构化探针判定 OOB"))
        sources.append("arc_oob_evidence")
    oob = bool(reasons)
    return {
        "arc_no": arc_no,
        "oob": oob,
        "reason": "；".join(reasons) if oob else "",
        "reasons": reasons,
        "sources": sources,
        "status": status,
    }


def oob_reason_map() -> dict[str, str]:
    """流式扫描归档主账，返回 {arc_no: 核验拒因}（仅越界锁键）。内存 O(越界键数)。"""
    evidence = get_evidence_map()
    out: dict[str, str] = {}
    with connect() as conn:
        cur = conn.execute("SELECT arc_no, status, note FROM archive_expand ORDER BY id")
        while True:
            batch = cur.fetchmany(2000)
            if not batch:
                break
            for r in batch:
                an = str(r["arc_no"] or "")
                if not an or an in out:
                    continue
                cls = classify_archive(r, evidence.get(an))
                if cls["oob"]:
                    out[an] = cls["reason"]
    return out


def assert_verifiable(arc_no: str) -> dict[str, Any]:
    """校验写口守门：越界锁键直接抛 ArcOobLocked，且不产生任何摘要行。"""
    key = str(arc_no or "").strip()
    if not key:
        raise ValueError("arc_no 不能为空")
    with connect() as conn:
        row = conn.execute(
            "SELECT * FROM archive_expand WHERE arc_no=? ORDER BY id DESC LIMIT 1", (key,)
        ).fetchone()
        ev = conn.execute("SELECT * FROM arc_oob_evidence WHERE arc_no=?", (key,)).fetchone()
    cls = classify_archive(row, dict(ev) if ev else None)
    if cls["oob"]:
        raise ArcOobLocked(key, cls["reason"], evidence={"classification": cls})
    return cls


def assert_chk_not_oob(chk_no: str) -> dict[str, Any]:
    """报告写口守门：沿 chk_no -> arc_no 边确认不在越界锁上。"""
    key = str(chk_no or "").strip()
    if not key:
        raise ValueError("chk_no 不能为空")
    with connect() as conn:
        chk = conn.execute(
            "SELECT chk_no, arc_no FROM checksum_verify WHERE chk_no=? ORDER BY id DESC LIMIT 1",
            (key,),
        ).fetchone()
    if chk is None:
        # 断边不在本锁职责内，交由对账门判 DANGLING；这里不拦新报告的业务录入。
        return {"chk_no": key, "arc_no": "", "oob": False}
    return assert_verifiable(str(chk["arc_no"] or ""))


def upsert_evidence(arc_no: str, probe: dict[str, Any], actor: str) -> None:
    ts = now_iso()
    with connect() as conn:
        conn.execute(
            """
            INSERT INTO arc_oob_evidence(arc_no, verdict, reason, packet_len, inner_off,
                inner_len, end_off, packet_hex, actor, created_at, updated_at)
            VALUES (?,?,?,?,?,?,?,?,?,?,?)
            ON CONFLICT(arc_no) DO UPDATE SET
              verdict=excluded.verdict, reason=excluded.reason, packet_len=excluded.packet_len,
              inner_off=excluded.inner_off, inner_len=excluded.inner_len, end_off=excluded.end_off,
              packet_hex=excluded.packet_hex, actor=excluded.actor, updated_at=excluded.updated_at
            """,
            (
                arc_no,
                "OOB" if probe.get("oob") else "IN_BOUNDS",
                str(probe.get("reason") or ""),
                float(probe["packet_len"]) if probe.get("packet_len") is not None else None,
                float(probe["inner_off"]) if probe.get("inner_off") is not None else None,
                float(probe["inner_len"]) if probe.get("inner_len") is not None else None,
                float(probe["end_off"]) if probe.get("end_off") is not None else None,
                probe.get("packet_hex"),
                actor or "system",
                ts,
                ts,
            ),
        )
        conn.commit()


def record_oob_check(arc_no: str, data: bytes, actor: str, *, packet_hex: str | None = None) -> dict[str, Any]:
    """归档页 ARC-OOB 判定：跑探针 -> 登记证据 -> 必要时把归档主行钉为越界锁。"""
    probe = probe_payload(data)
    if packet_hex is None:
        try:
            packet_hex = bytes(data or b"").hex()
        except Exception:
            packet_hex = ""
    probe["packet_hex"] = packet_hex[:2000]
    key = str(arc_no or "").strip()
    archive = None
    if key:
        upsert_evidence(key, probe, actor)
        if probe["oob"]:
            ts = now_iso()
            with connect() as conn:
                row = conn.execute(
                    "SELECT * FROM archive_expand WHERE arc_no=? ORDER BY id DESC LIMIT 1", (key,)
                ).fetchone()
                if row is None:
                    cur = conn.execute(
                        """INSERT INTO archive_expand(arc_no, job_no, inner_count, depth, status,
                           note, actor, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                        (key, "-", 0.0, 0.0, OOB_STATUS, probe["reason"], actor or "system", ts, ts),
                    )
                    conn.commit()
                    new_id = int(cur.lastrowid)
                else:
                    note = str(row["note"] or "")
                    if probe["reason"] not in note:
                        note = (note + " || " + probe["reason"]).strip(" |")
                    conn.execute(
                        "UPDATE archive_expand SET status=?, note=?, updated_at=? WHERE id=?",
                        (OOB_STATUS, note[:2000], ts, int(row["id"])),
                    )
                    conn.commit()
                    new_id = int(row["id"])
            audit("archive_expand", new_id, "arc_oob_lock", probe["reason"], actor or "system")
            with connect() as conn:
                archive = dict(conn.execute(
                    "SELECT * FROM archive_expand WHERE id=?", (new_id,)).fetchone())
        else:
            with connect() as conn:
                row = conn.execute(
                    "SELECT * FROM archive_expand WHERE arc_no=? ORDER BY id DESC LIMIT 1", (key,)
                ).fetchone()
            archive = dict(row) if row else None
    classification = classify_archive(archive) if archive is not None else (
        {"arc_no": key, "oob": bool(probe["oob"]), "reason": probe["reason"],
         "reasons": [probe["reason"]] if probe["oob"] else [], "sources": ["probe"]}
    )
    return {"probe": probe, "archive": archive, "classification": classification}
