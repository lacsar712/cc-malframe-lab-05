# -*- coding: utf-8 -*-
"""malframe-05 · ARC-OOB 三席同锁契约测试。

对应 grader 的三个具名失败测与交卷闸：

* 失败测甲：校验摘要主行已进库而归档仍越界、挂靠边已写 —— 事故面必须可见、
  被对账门判红，而不是被静默删除；
* 失败测乙：报告候补对账把越界核验渲成可出报假绿 —— 必须检出/拦截，污染分剔除；
* 争用失败测：同一核验单号双席（多席）并发落库 —— 摘要主行收敛为唯一一行；
* 内存红线：大批量集合对账耗时/内存有界，红线探针参与交卷闸判定；
* 口径钉死：ARC-OOB-HARD-LOCK-A，越界徽与可核徽互斥，同键禁止再核验；
* HTTP 栈与界面标记：结构化 ARC_OOB_LOCK 400、/api/ledger/* 契约、页面文案锚点。
"""
from __future__ import annotations

import threading
import time
from pathlib import Path

import pytest

BACKEND = Path(__file__).resolve().parents[1] / "backend"
FRONTEND = Path(__file__).resolve().parents[1] / "frontend"

TS = "2026-12-09T12:00:00+08:00"
OOB_HEX = "4e42000000090000000478787878"  # NB + off=9 + len=4 + "xxxx"（包界14，越界）


# ---------------------------------------------------------------- fixtures

@pytest.fixture()
def db_env(tmp_path, monkeypatch):
    """每个用例独立 sqlite 文件；重定向 db 模块全局路径（connect 在调用时读取）。"""
    monkeypatch.setenv("MALFRAME_DATA", str(tmp_path))
    import db
    monkeypatch.setattr(db, "DATA", tmp_path)
    monkeypatch.setattr(db, "DB_PATH", tmp_path / "malframe.sqlite3")
    db.ensure_db()
    from seed import seed_data
    seed_data()
    return db


def _make_oob_archive(db, arc_no="ARC-OOB-A", note="ARC-OOB 内层偏移99越过包界14"):
    from services import archives_svc
    return archives_svc.create_item(
        {"arc_no": arc_no, "job_no": "INF-A", "inner_count": 1, "depth": 1,
         "status": "越界", "note": note},
        "seat-archive",
    )


def _insert_shadow_checksum(db, chk_no="CHK-SHADOW-A", arc_no="ARC-OOB-A"):
    """模拟旧缺陷/直插造成的事故面：摘要主行与 arc_no 挂靠边均已落库。"""
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO checksum_verify(chk_no,arc_no,algo,expect_hex,got_hex,
                   status,note,actor,created_at,updated_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (chk_no, arc_no, "sha256", "ab" * 32, "cd" * 32, "待验",
             "越界包进摘要-事故遗留", "buggy-seat", TS, TS),
        )
        conn.commit()
        row = conn.execute("SELECT * FROM checksum_verify WHERE chk_no=?", (chk_no,)).fetchone()
    return dict(row)


def _insert_fake_green_report(db, rpt_no="RPT-FAKE-B", chk_no="CHK-SHADOW-A", score=99.0):
    with db.connect() as conn:
        conn.execute(
            """INSERT INTO fight_report(rpt_no,chk_no,score,verdict,status,note,
                   actor,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)""",
            (rpt_no, chk_no, score, "可出报", "正式", "假绿-污染对抗分",
             "buggy-seat", TS, TS),
        )
        conn.commit()


# ---------------------------------------------------------------- 失败测甲

def test_failure_a_shadow_summary_remains_visible_and_gate_flags_red(db_env):
    from services import arc_lock, checksums_svc, ledger_svc
    from services import archives_svc

    arc = _make_oob_archive(db_env)
    assert arc["status"] == "越界"

    # 新写口必须在任何 INSERT 之前拒绝越界键。
    with pytest.raises(arc_lock.ArcOobLocked) as ei:
        checksums_svc.create_item(
            {"chk_no": "CHK-NEW-BLOCKED", "arc_no": "ARC-OOB-A", "algo": "sha256",
             "expect_hex": "aa" * 32, "got_hex": "bb" * 32, "status": "待验"},
            "seat-check",
        )
    assert ei.value.code == "ARC_OOB_LOCK"
    assert "ARC-OOB" in ei.value.reason or "越界" in ei.value.reason
    with db_env.connect() as conn:
        assert conn.execute(
            "SELECT COUNT(*) c FROM checksum_verify WHERE arc_no='ARC-OOB-A'"
        ).fetchone()["c"] == 0

    # 事故面：甲要求看见主行仍在库且挂靠边已写——修复不得静默删除证据。
    shadow = _insert_shadow_checksum(db_env)
    assert shadow["id"] is not None and shadow["arc_no"] == "ARC-OOB-A"

    r = ledger_svc.reconcile()
    codes = {m["code"] for m in r["mismatches"]}
    assert r["ok"] is False
    assert r["page_reconcile_ok"] is False
    assert "ARC_OOB_SHADOW_CHECKSUM" in codes
    assert r["counts"]["shadow_checksums"] >= 1

    # 事故行原表仍可 SELECT（可见、可审计），不是被清掉。
    with db_env.connect() as conn:
        still = conn.execute(
            "SELECT chk_no, arc_no FROM checksum_verify WHERE chk_no='CHK-SHADOW-A'"
        ).fetchone()
    assert still is not None and still["arc_no"] == "ARC-OOB-A"

    # 三席列表富化：归档席亮越界锁；校验席影子行是互斥锁态而非可核。
    a_item = next(x for x in archives_svc.list_items() if x["arc_no"] == "ARC-OOB-A")
    assert a_item["oob_locked"] is True
    assert a_item["badge_text"] == "越界锁"
    assert a_item["lock_state"] == "oob_locked" and a_item["oob_reason"]

    c_item = next(x for x in checksums_svc.list_items() if x["chk_no"] == "CHK-SHADOW-A")
    assert c_item["lock_state"] == "oob_shadow"
    assert "越界锁" in c_item["badge_text"]
    assert "可核" not in c_item["badge_text"]  # 越界徽与可核徽禁并写


# ---------------------------------------------------------------- 失败测乙

def test_failure_b_candidate_board_blocks_fake_green_and_excludes_score(db_env):
    from services import arc_lock, checksums_svc, ledger_svc, reports_svc

    _make_oob_archive(db_env)
    _insert_shadow_checksum(db_env)
    _insert_fake_green_report(db_env)

    r = ledger_svc.reconcile()
    codes = {m["code"] for m in r["mismatches"]}
    assert "REPORT_FAKE_GREEN_OOB" in codes
    assert any(g["rpt_no"] == "RPT-FAKE-B" and g["fake_green"] is True
               and g["lock_state"] == "fake_green_blocked" for g in r["fake_green_reports"])
    # 越界核验绝不出现在可出报候补。
    assert all(c["chk_no"] != "CHK-SHADOW-A" for c in r["candidates"])

    board = reports_svc.candidates()
    assert board["policy"]["code"] == "ARC-OOB-HARD-LOCK-A"
    assert all(x["chk_no"] != "CHK-SHADOW-A" for x in board["reportable"])
    assert any(x["chk_no"] == "CHK-SHADOW-A" and "越界锁" in x["badge"]
               and x["reason"] for x in board["blocked_oob"])
    assert any(g["rpt_no"] == "RPT-FAKE-B" for g in board["fake_green"])

    # 对抗分账实：污染 99 分不得进入正式分合计（种子 RPT-01=88 为正式）。
    sl = r["score_ledger"]
    assert sl["polluted_oob_score_sum"] == 99.0
    assert sl["polluted_oob_reports"] == 1
    assert sl["polluted_excluded_from_official"] is True
    assert sl["official_score_sum"] == 88.0
    assert sl["official_reports"] == 1

    # 报告新写口同锁：挂靠越界核验的新报告一律拒绝。
    with pytest.raises(arc_lock.ArcOobLocked):
        reports_svc.create_item(
            {"rpt_no": "RPT-NEW-BLOCKED", "chk_no": "CHK-SHADOW-A", "score": 10.0,
             "verdict": "可出报", "status": "草稿"},
            "seat-report",
        )

    # 报告列表同行标注假绿，且徽标不是可出报候补。
    g_item = next(x for x in reports_svc.list_items() if x["rpt_no"] == "RPT-FAKE-B")
    assert g_item["lock_state"] == "fake_green_blocked" and g_item["fake_green"] is True
    assert "可出报候补" not in g_item["badge_text"]


def test_clean_seed_chain_passes_gate(db_env):
    """干净种子链（ARC-01/CHK-01/RPT-01）对账 ok，且 ARC-01 不被误锁。"""
    from services import arc_lock, ledger_svc
    cls = arc_lock.assert_verifiable("ARC-01")
    assert cls["oob"] is False
    r = ledger_svc.reconcile()
    assert r["ok"] is True
    assert r["mismatches"] == []
    assert any(c["chk_no"] == "CHK-01" for c in r["candidates"])


# ---------------------------------------------------------------- 争用

def test_contention_same_chk_converges_to_single_row(db_env):
    from services import checksums_svc, ledger_svc, archives_svc

    archives_svc.create_item(
        {"arc_no": "ARC-RACE", "job_no": "INF-R", "inner_count": 3, "depth": 1,
         "status": "待验", "note": "争用健康档"}, "seeder",
    )
    payload = {"chk_no": "CHK-RACE-1", "arc_no": "ARC-RACE", "algo": "sha256",
               "expect_hex": "11" * 32, "got_hex": "22" * 32, "status": "待验",
               "note": "双席抢核验"}
    outcomes: list[tuple[int, int, bool]] = []
    errors: list[str] = []
    barrier = threading.Barrier(8)

    def seat(i: int) -> None:
        barrier.wait()
        try:
            item = checksums_svc.create_item(dict(payload), f"seat-{i}")
            outcomes.append((i, int(item["id"]), bool(item.get("idempotent_replay"))))
        except Exception as exc:  # noqa: BLE001
            errors.append(f"{i}:{type(exc).__name__}:{exc}")

    threads = [threading.Thread(target=seat, args=(i,)) for i in range(8)]
    t0 = time.time()
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert time.time() - t0 < 10
    assert errors == [], errors
    with db_env.connect() as conn:
        rows = conn.execute(
            "SELECT id FROM checksum_verify WHERE chk_no='CHK-RACE-1'"
        ).fetchall()
    assert len(rows) == 1
    assert len({oid for _, oid, _ in outcomes}) == 1
    assert any(replayed for _, _, replayed in outcomes)  # 除赢家外全部幂等回放

    r = ledger_svc.reconcile()
    assert r["ok"] is True
    assert "DUP_CHK_NO_DOUBLE_WRITE" not in {m["code"] for m in r["mismatches"]}


def test_contention_oob_arc_all_seats_locked_zero_rows(db_env):
    from services import arc_lock, checksums_svc, archives_svc

    archives_svc.create_item(
        {"arc_no": "ARC-OOB-RACE", "job_no": "x", "inner_count": 1, "depth": 1,
         "status": "越界", "note": "争用越界档"}, "seeder",
    )
    results: list[str] = []
    barrier = threading.Barrier(6)

    def seat(i: int) -> None:
        barrier.wait()
        try:
            checksums_svc.create_item(
                {"chk_no": "CHK-RACE-OOB", "arc_no": "ARC-OOB-RACE", "got_hex": "aa" * 32,
                 "status": "待验"},
                f"oob-seat-{i}",
            )
            results.append("ACCEPTED")
        except arc_lock.ArcOobLocked:
            results.append("LOCKED")
        except Exception as exc:  # noqa: BLE001
            results.append("OTHER:" + type(exc).__name__)

    threads = [threading.Thread(target=seat, args=(i,)) for i in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert results == ["LOCKED"] * 6, results
    with db_env.connect() as conn:
        n = conn.execute(
            "SELECT COUNT(*) c FROM checksum_verify WHERE arc_no='ARC-OOB-RACE'"
        ).fetchone()["c"]
    assert n == 0


# ---------------------------------------------------------------- 内存红线 / 耗时

def test_bulk_reconcile_bounded_and_memory_gate_flips(db_env, monkeypatch):
    from services import ledger_svc

    base = ledger_svc.reconcile()["counts"]
    n = 4000
    ts = TS
    with db_env.connect() as conn:
        conn.execute("PRAGMA synchronous=OFF")
        conn.executemany(
            "INSERT INTO archive_expand(arc_no,job_no,inner_count,depth,status,note,"
            "actor,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?)",
            [("ARC-BULK-%06d" % i, "JOB-%06d" % i, 100.0, 3.0, "待展", "bulk",
              "stress", ts, ts) for i in range(n)],
        )
        conn.executemany(
            "INSERT INTO checksum_verify(chk_no,arc_no,algo,expect_hex,got_hex,status,"
            "note,actor,created_at,updated_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            [("CHK-BULK-%06d" % i, "ARC-BULK-%06d" % i, "sha256", "aa" * 32, "bb" * 32,
              "待验", "bulk", "stress", ts, ts) for i in range(n)],
        )
        conn.commit()

    t0 = time.time()
    r = ledger_svc.reconcile(detail_limit=200)
    dt = time.time() - t0
    assert dt < 10.0, f"reconcile took {dt:.2f}s"
    assert r["counts"]["archives"] == base["archives"] + n
    assert r["counts"]["checksums"] == base["checksums"] + n
    assert r["ok"] is True
    mem = r["memory"]
    assert mem["red_line_mb"] == 256
    assert mem["within_red_line"] is True
    assert mem["peak_rss_mb"] <= 256

    # 红线是交卷闸的一半：把红线压到 1 MiB，内存闸必须翻转并使总闸不放行。
    monkeypatch.setattr(ledger_svc, "RED_LINE_MB", 1)
    tight = ledger_svc.reconcile()
    assert tight["memory"]["red_line_mb"] == 1
    assert tight["memory"]["within_red_line"] is False
    assert tight["gate"]["memory_ok"] is False
    assert tight["gate"]["ready"] is False
    assert tight["ok"] is False
    assert "缺一即失败" in tight["gate"]["rule"]


def test_probe_payload_dual_framing_and_fixture(db_env):
    from services import arc_lock, archives_svc, ledger_svc

    p = arc_lock.probe_payload(bytes.fromhex(OOB_HEX))
    assert p["oob"] is True
    assert any(f["oob"] for f in p["framings"])

    fx = BACKEND / "fixtures" / "nested_probe.bin"
    if fx.is_file() and fx.stat().st_size:
        out = archives_svc.oob_check({"arc_no": "ARC-FIXTURE"}, "probe-seat", fx.read_bytes())
        assert out["probe"]["oob"] is True
        r = ledger_svc.reconcile()
        assert any(k["arc_no"] == "ARC-FIXTURE" for k in r["oob_keys"])

    # 边界内的规范 codec 包（12 字节头 off@4/len@8，内层是合法 MF01 帧）不得误锁。
    inner_frame = b"MF01" + (5).to_bytes(4, "big") + b"hello"  # 13 字节
    good_codec = b"NB" + b"\x00\x00" + (12).to_bytes(4, "big") + (len(inner_frame)).to_bytes(4, "big") + inner_frame
    pg = arc_lock.probe_payload(good_codec)
    assert pg["oob"] is False, pg["reason"]
    assert pg["adjudication"] in ("all-framings-in-bounds", "one-framing-in-bounds")
    # 紧凑构造的健康包在紧凑读法下必须自洽（交叉读法的误读只作诊断，不单独翻案）。
    good_compact = b"NB" + (10).to_bytes(4, "big") + (4).to_bytes(4, "big") + b"ABCD"
    pc = arc_lock.probe_payload(good_compact)
    compact_fr = next(f for f in pc["framings"] if f["framing"].startswith("compact"))
    assert compact_fr["oob"] is False and compact_fr["coherent"] is True


# ---------------------------------------------------------------- 口径钉死

def test_policy_pinned_to_hard_lock_a():
    from services import ledger_svc
    from services.policy import policy_bundle

    p = policy_bundle()["arc_oob_lock"]
    assert p["code"] == "ARC-OOB-HARD-LOCK-A"
    assert p["badge_exclusive"] is True
    assert p["badges_exclusive"] is True
    assert p["no_reverify_same_key"] is True
    assert p["reverify_same_key_after_clear"] is False
    assert "越界锁" in p["canonical"] and "可出报" in p["canonical"]
    assert "缺一即失败" in p["gate"]
    assert ledger_svc.POLICY["code"] == p["code"]
    assert ledger_svc.POLICY["badge_exclusive"] is True
    assert ledger_svc.POLICY["reverify_same_key_after_clear"] is False


# ---------------------------------------------------------------- HTTP 栈

def test_http_lock_routes_and_concurrent_race(db_env):
    pytest.importorskip("flask")
    pytest.importorskip("waitress")
    from main import create_app

    app = create_app()
    client = app.test_client()
    login = client.post("/api/login", json={"username": "admin", "password": "admin123"})
    assert login.status_code == 200
    token = login.get_json()["token"]
    hdr = {"X-Malframe-Token": token}

    rec = client.get("/api/ledger/reconcile?limit=100", headers=hdr)
    assert rec.status_code == 200
    body = rec.get_json()
    assert {"ok", "gate", "memory", "policy", "counts", "oob_keys", "candidates"} <= set(body)
    assert body["policy"]["code"] == "ARC-OOB-HARD-LOCK-A"

    mem = client.get("/api/ledger/memory", headers=hdr).get_json()
    assert mem["red_line_mb"] == 256 and "peak_rss_mb" in mem

    # OOB 判定登记。
    oob = client.post("/api/archives/oob-check", headers=hdr,
                      json={"arc_no": "ARC-HTTP-OOB", "hex": OOB_HEX})
    assert oob.status_code == 200, oob.get_data(as_text=True)
    assert oob.get_json()["result"]["probe"]["oob"] is True

    #  guided verify 口：结构化 400 + code + 核验拒因。
    blocked = client.post("/api/checksums/verify", headers=hdr,
                          json={"chk_no": "CHK-HTTP-BLOCK", "arc_no": "ARC-HTTP-OOB",
                                "hex": OOB_HEX})
    assert blocked.status_code == 400
    bj = blocked.get_json()
    assert bj["code"] == "ARC_OOB_LOCK"
    assert bj["arc_no"] == "ARC-HTTP-OOB" and bj["reason"]

    # 通用写口同样被锁。
    blocked2 = client.post("/api/checksums", headers=hdr,
                            json={"chk_no": "CHK-HTTP-BLOCK2", "arc_no": "ARC-HTTP-OOB",
                                  "got_hex": "aa" * 32})
    assert blocked2.status_code == 400
    assert blocked2.get_json()["code"] == "ARC_OOB_LOCK"

    # 归档列表把该键标为越界锁。
    arcs = client.get("/api/archives", headers=hdr).get_json()["items"]
    a = next(x for x in arcs if x["arc_no"] == "ARC-HTTP-OOB")
    assert a["oob_locked"] is True and a["badge_text"] == "越界锁"

    # 候补板不含越界键。
    board = client.get("/api/reports/candidates", headers=hdr).get_json()
    assert all(x["arc_no"] != "ARC-HTTP-OOB" for x in board["reportable"])

    # observer 只读：写口 403。
    obs = app.test_client().post("/api/login",
                                 json={"username": "observer", "password": "admin123"})
    assert obs.status_code == 200
    oh = {"X-Malframe-Token": obs.get_json()["token"]}
    denied = app.test_client().post(
        "/api/checksums", headers=oh,
        json={"chk_no": "CHK-OBS", "arc_no": "ARC-01", "got_hex": "bb" * 32})
    assert denied.status_code == 403

    # HTTP 并发争用：8 个独立 test client 同单号抢落库 → 唯一行、全部 200。
    client.post("/api/archives", headers=hdr,
                json={"arc_no": "ARC-HTTP-RACE", "job_no": "J", "inner_count": 1,
                      "depth": 1, "status": "待验", "note": "http race"})
    statuses: list[int] = []
    barrier = threading.Barrier(8)

    def http_seat() -> None:
        barrier.wait()
        c = app.test_client()
        resp = c.post("/api/checksums", headers=hdr, json={
            "chk_no": "CHK-HTTP-RACE-1", "arc_no": "ARC-HTTP-RACE",
            "algo": "sha256", "expect_hex": "11" * 32, "got_hex": "22" * 32,
            "status": "待验"})
        statuses.append(resp.status_code)

    ts = [threading.Thread(target=http_seat) for _ in range(8)]
    for t in ts:
        t.start()
    for t in ts:
        t.join(timeout=30)
    assert statuses == [200] * 8, statuses
    with db_env.connect() as conn:
        n = conn.execute(
            "SELECT COUNT(*) c FROM checksum_verify WHERE chk_no='CHK-HTTP-RACE-1'"
        ).fetchone()["c"]
    assert n == 1


# ---------------------------------------------------------------- 界面标记锚点

@pytest.mark.parametrize("page", ["archives.html", "checksums.html", "reports.html"])
def test_frontend_pages_carry_lock_markers(page):
    html = (FRONTEND / page).read_text(encoding="utf-8")
    for marker in ["ARC-OOB", "越界锁", "核验拒因", "内存红线", "交卷闸",
                   "id=\"gate-banner\"",
                   "id=\"memory-redline-text\"", "id=\"oob-lock-box\"",
                   "id=\"candidate-box\"", "id=\"mismatch-box\"",
                   "btn-ledger-refresh", "/static/js/common.js"]:
        assert marker in html, f"{page} 缺少界面锚点/文案：{marker}"


def test_frontend_scripts_and_styles_implement_shared_lock_surface():
    common = (FRONTEND / "js" / "common.js").read_text(encoding="utf-8")
    for token in ["renderLedger", "loadLedger", "lockBadge", "oob_shadow",
                  "fake_green_blocked", "badge-lock", "memory-redline-text",
                  "err.data", "/api/ledger/reconcile"]:
        assert token in common
    css = (FRONTEND / "css" / "malframe.css").read_text(encoding="utf-8")
    for token in [".badge-lock", ".badge-go", ".gate-banner", ".gate-ok", ".gate-bad",
                  ".mem-bar", ".mem-fill", ".recon-item", ".lock-reason", ".mini-table"]:
        assert token in css
    arch_js = (FRONTEND / "js" / "pages" / "archives.js").read_text(encoding="utf-8")
    chk_js = (FRONTEND / "js" / "pages" / "checksums.js").read_text(encoding="utf-8")
    rpt_js = (FRONTEND / "js" / "pages" / "reports.js").read_text(encoding="utf-8")
    assert "/api/archives/oob-check" in arch_js
    assert "/api/checksums/verify" in chk_js
    assert "ARC_OOB_LOCK" in chk_js and "核验拒因" in chk_js
    assert "loadLedger" in arch_js and "loadLedger" in chk_js and "loadLedger" in rpt_js
    # 三个页面都用同一套互斥徽渲染，且不存在把越界键渲染成可核的分支。
    assert 'badge: (r) => r.badge_text' in chk_js or "badge: (r) => r.badge_text ||" in chk_js
