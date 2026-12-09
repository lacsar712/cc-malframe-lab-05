# -*- coding: utf-8 -*-
from __future__ import annotations

import os

ALLOWED = {
    'sample_inbound': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'frame_parse': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'inflate_job': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'archive_expand': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'checksum_verify': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'fight_report': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界'],
    'release_sign': ['草稿', '试解', '试用', '失败', '已完成', '已封', '已签发', '待开', '待验', '待展', '正式', '进行中', '截断', '坏魔数', '越界']
}


def validate_status(table: str, status: str) -> None:
    allowed = ALLOWED.get(table)
    if allowed is None:
        return
    if status not in allowed:
        raise ValueError(f"状态不允许: {status}")


def transition_note(table: str, old: str, new: str) -> str:
    return f"{table} {old} -> {new}"


def policy_bundle() -> dict:
    return {
        "product": "cc-malframe-lab",
        "title": "畸形字节流对抗编解码台",
        "chain": "样本入库 → 魔数帧解析 → 压缩解压 → 归档展开 → 校验核验 → 对抗报告 → 放行签发",
        "forbid": "电芯化成/硫化Tc90/捻距/雕版镀铬",
        "tables": list(ALLOWED.keys()),
        "arc_oob_lock": {
            "code": "ARC-OOB-HARD-LOCK-A",
            "label": "ARC-OOB 硬锁口径 A（已钉死）",
            "canonical": "ARC-OOB 硬锁口径 A（钉死，禁止改口）：越界键在校验详情与报告候补均不作为可核/可出报键读取；"
                         "仅在归档列表与对账门以「越界锁+核验拒因」显形。",
            "rule": "越界键在归档列表亮「越界锁」+核验拒因；校验详情/写口读不到也落不了该键的正式摘要；"
                    "报告候补策略把该键挂靠校验列为拦截/影子，永不渲染可出报假绿；越界徽与可核徽同键互斥。",
            "badge_exclusive": True,
            "badges_exclusive": True,
            "no_reverify_same_key": True,
            "reverify_same_key_after_clear": False,
            "remediation": "纠正须更换 arc_no 重走链；既有污染影子行保留可见并由对账门判红，可隔离标记。",
            "memory_red_line_mb": int(os.environ.get("MALFRAME_MEM_RED_LINE_MB", "256")),
            "gate": "交卷闸 = 页面对账一致 且 内存探针不越红线，缺一即失败",
        },
    }
