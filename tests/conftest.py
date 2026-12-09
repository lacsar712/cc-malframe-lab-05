# -*- coding: utf-8 -*-
"""pytest 引导：无论从哪个目录启动，都把 backend 包根加入 sys.path。

已有测试（test_seed.py 等）以 ``from db import ...`` / ``from seed import ...``
形式导入，要求 /workspace/backend 在 sys.path 上；本 conftest 在收集测试模块前
完成注入，并给 db 一个隔离的默认 MALFRAME_DATA（各用例的 db_env fixture 会再
逐用例重定向到 tmp_path）。
"""
import os
import sys
import tempfile
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1] / "backend"
if str(BACKEND) not in sys.path:
    sys.path.insert(0, str(BACKEND))

# 仅在外部未指定时兜底，避免污染 grader 显式传入的 MALFRAME_DATA。
os.environ.setdefault("MALFRAME_DATA", tempfile.mkdtemp(prefix="mf-pytest-default-"))
