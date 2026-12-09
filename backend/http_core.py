# -*- coding: utf-8 -*-
"""Framework-agnostic handlers."""
from __future__ import annotations

import base64
import json
from importlib import import_module
from pathlib import Path
import os

from auth import ensure_users, login, user_of
from db import ensure_db
from seed import seed_data
from session_util import COOKIE, current_user, require_login, require_write
from services.policy import policy_bundle
from services import GATE_MOD

FRONTEND = Path(os.environ.get("LAB_FRONTEND") or str(Path(__file__).resolve().parents[1] / "frontend"))


def boot() -> None:
    ensure_users()
    ensure_db()
    seed_data()


def json_bytes(data, status: int = 200):
    return status, json.dumps(data, ensure_ascii=False).encode("utf-8"), "application/json; charset=utf-8"


def html_bytes(name: str):
    path = FRONTEND / name
    if not path.is_file():
        return 404, b"not found", "text/plain"
    return 200, path.read_text(encoding="utf-8").encode("utf-8"), "text/html; charset=utf-8"


def static_bytes(rel: str):
    base = FRONTEND.resolve()
    fp = (FRONTEND / rel).resolve()
    if not str(fp).startswith(str(base)) or not fp.is_file():
        return 404, b"not found", "text/plain"
    ctype = "application/octet-stream"
    if fp.suffix == ".css":
        ctype = "text/css; charset=utf-8"
    elif fp.suffix == ".js":
        ctype = "application/javascript; charset=utf-8"
    return 200, fp.read_bytes(), ctype


def decode_payload(body: dict | None) -> bytes:
    """从 {data_b64|hex} 解码载荷；解码失败抛 ValueError。"""
    body = body or {}
    raw_b64 = str(body.get("data_b64") or "")
    raw_hex = str(body.get("hex") or "")
    try:
        if raw_b64:
            return base64.b64decode(raw_b64)
        if raw_hex:
            return bytes.fromhex(raw_hex.replace(" ", "").replace("\n", ""))
    except Exception as exc:
        raise ValueError("载荷解码失败：" + str(exc))
    return b""


def error_json(exc: Exception, status: int = 400):
    """把业务异常序列化为带 code/arc_no/reason 的结构化错误（越界锁可被页面与测试机读）。"""
    payload: dict = {"error": str(exc)}
    code = getattr(exc, "code", None)
    if code:
        payload["code"] = code
        payload["arc_no"] = getattr(exc, "arc_no", "") or ""
        payload["reason"] = getattr(exc, "reason", str(exc))
    return json_bytes(payload, status) + (None, None, None)


def handle(method: str, path: str, body: dict | None, cookies: dict, headers: dict, path_params: dict | None = None):
    class R:
        pass
    req = R()
    req.cookies = cookies or {}
    req.headers = headers or {}
    req.json_body = body or {}
    req.query = {}
    if "?" in path:
        path, qs = path.split("?", 1)
        for part in qs.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                req.query[k] = v

    def _user():
        return current_user(req)

    if method == "GET" and path == "/login":
        return html_bytes("login.html") + (None, None, None)
    if method == "GET" and path in ("/", ""):
        if not _user():
            return 302, b"", "text/plain", None, None, "/login"
        from services import FIRST_PAGE
        return html_bytes(f"{FIRST_PAGE}.html") + (None, None, None)
    if method == "GET" and path.endswith(".html"):
        if not _user():
            return 302, b"", "text/plain", None, None, "/login"
        return html_bytes(path.lstrip("/")) + (None, None, None)
    if method == "GET" and path.startswith("/static/"):
        return static_bytes(path[len("/static/"):]) + (None, None, None)

    if method == "POST" and path == "/api/login":
        token = login(str((body or {}).get("username") or ""), str((body or {}).get("password") or ""))
        if not token:
            return json_bytes({"error": "用户名或密码错误"}, 401) + (None, None, None)
        st, b, ct = json_bytes({"ok": True, "user": user_of(token), "token": token})
        return st, b, ct, (COOKIE, token), None, None
    if method == "POST" and path == "/api/logout":
        return json_bytes({"ok": True}) + (None, COOKIE, None)
    if method == "GET" and path == "/api/me":
        try:
            u = require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes({"user": u}) + (None, None, None)
    if method == "GET" and path == "/api/policy":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(policy_bundle()) + (None, None, None)

    # ---- ARC-OOB 三席同锁：账实对账门 / 内存红线探针 / 候补策略 ----------------
    if method == "GET" and path == "/api/ledger/reconcile":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import ledger_svc
        try:
            limit = int(req.query.get("limit") or ledger_svc.DETAIL_LIMIT)
        except (TypeError, ValueError):
            limit = ledger_svc.DETAIL_LIMIT
        return json_bytes(ledger_svc.reconcile(limit)) + (None, None, None)
    if method == "GET" and path == "/api/ledger/gate":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import ledger_svc
        return json_bytes(ledger_svc.gate_summary()) + (None, None, None)
    if method == "GET" and path == "/api/ledger/memory":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import ledger_svc
        return json_bytes(ledger_svc.memory_snapshot()) + (None, None, None)
    if method == "GET" and path == "/api/reports/candidates":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import reports_svc
        try:
            limit = int(req.query.get("limit") or 200)
        except (TypeError, ValueError):
            limit = 200
        return json_bytes(reports_svc.candidates(limit)) + (None, None, None)
    if method == "POST" and path == "/api/archives/oob-check":
        try:
            u = require_write(req)
        except PermissionError as e:
            return json_bytes({"error": str(e)}, 403) + (None, None, None)
        from services import archives_svc
        try:
            data = decode_payload(body or {})
            if not data:
                raise ValueError("缺少 ARC 载荷：请提供 hex 或 data_b64")
            out = archives_svc.oob_check(body or {}, u["username"], data)
            return json_bytes({"ok": True, "result": out}) + (None, None, None)
        except ValueError as e:
            return error_json(e, 400)
    if method == "POST" and path == "/api/checksums/verify":
        try:
            u = require_write(req)
        except PermissionError as e:
            return json_bytes({"error": str(e)}, 403) + (None, None, None)
        from services import checksums_svc
        try:
            # 空载荷 -> None：核验口退回手工 got_hex 路径（仍过越界锁与幂等收敛）。
            data = decode_payload(body or {}) or None
            out = checksums_svc.verify_persist(body or {}, u["username"], data)
            return json_bytes({"ok": True, **out}) + (None, None, None)
        except ValueError as e:
            return error_json(e, 400)

    gate = import_module(f"services.{GATE_MOD}")
    if method == "GET" and path.startswith("/api/gate/snapshot"):
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.snapshot(req.query.get("ref") or "")) + (None, None, None)
    if method == "GET" and path == "/api/gate/triage":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.triage()) + (None, None, None)
    if method == "GET" and path == "/api/gate/board":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        return json_bytes(gate.board()) + (None, None, None)
    if method == "POST" and path == "/api/gate/probe":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        payload = body or {}
        return json_bytes(gate.run_probe(str(payload.get("hex") or ""), str(payload.get("expect") or ""))) + (None, None, None)

    if path.startswith("/api/codec/") and method == "POST":
        try:
            require_login(req)
        except PermissionError:
            return json_bytes({"error": "未登录"}, 401) + (None, None, None)
        from services import codec_core
        raw_b64 = str((body or {}).get("data_b64") or "")
        raw_hex = str((body or {}).get("hex") or "")
        try:
            if raw_b64:
                data = base64.b64decode(raw_b64)
            elif raw_hex:
                data = bytes.fromhex(raw_hex.replace(" ", ""))
            else:
                data = b""
        except Exception:
            return json_bytes({"status": "失败", "reason": "载荷解码失败"}, 400) + (None, None, None)
        action = path.rsplit("/", 1)[-1]
        if action == "sniff":
            res = codec_core.sniff_magic(data)
        elif action == "parse_frame":
            res = codec_core.parse_frame(data)
        elif action == "inflate":
            res = codec_core.inflate_layer(data)
        elif action == "expand_archive":
            res = codec_core.expand_archive(data)
        elif action == "checksum":
            res = codec_core.checksum_ok(data, (body or {}).get("expect"))
        elif action == "chain":
            res = codec_core.probe_chain(data, (body or {}).get("expect"))
        else:
            return json_bytes({"error": "unknown codec action"}, 404) + (None, None, None)
        return json_bytes(res) + (None, None, None)

    from services import API_MAP
    for slug, modname in API_MAP.items():
        base = f"/api/{slug}"
        if path == base and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return json_bytes({"error": "未登录"}, 401) + (None, None, None)
            svc = import_module(f"services.{modname}")
            return json_bytes({"items": svc.list_items()}) + (None, None, None)
        if path == base + "/summary" and method == "GET":
            try:
                require_login(req)
            except PermissionError:
                return json_bytes({"error": "未登录"}, 401) + (None, None, None)
            svc = import_module(f"services.{modname}")
            return json_bytes(svc.summarize()) + (None, None, None)
        if path == base and method == "POST":
            try:
                u = require_write(req)
            except PermissionError as e:
                return json_bytes({"error": str(e)}, 403) + (None, None, None)
            svc = import_module(f"services.{modname}")
            try:
                item = svc.create_item(body or {}, u["username"])
            except ValueError as e:
                return error_json(e, 400)
            return json_bytes({"item": item}) + (None, None, None)
        if path.startswith(base + "/") and path.endswith("/status") and method == "POST":
            try:
                u = require_write(req)
            except PermissionError as e:
                return json_bytes({"error": str(e)}, 403) + (None, None, None)
            parts = path.strip("/").split("/")
            try:
                item_id = int(parts[2])
            except Exception:
                return json_bytes({"error": "bad id"}, 400) + (None, None, None)
            svc = import_module(f"services.{modname}")
            try:
                item = svc.update_status(item_id, str((body or {}).get("status") or ""), u["username"])
            except ValueError as e:
                return json_bytes({"error": str(e)}, 400) + (None, None, None)
            return json_bytes({"item": item}) + (None, None, None)

    return 404, b"not found", "text/plain", None, None, None
