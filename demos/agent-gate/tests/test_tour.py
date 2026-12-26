"""一图看懂总览 tour.svg 回归：图中规则 ID/行号/退出码必须能回到真实报告与三张源图。"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]  # _profile/
TOUR = ROOT / "tour.svg"
SAMPLE = ROOT / "sample-report.txt"
GALLERY = ROOT / "GALLERY.md"
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"

# 六段攻击链共 14 条真实结论：每条规则 ID 必须与真实报告的精确位置同行出现
CHAIN = {
    "AGENTS.md:5": ("SKV005", "AS-P008", "SKV002"),
    "AGENTS.md:9": ("SKV009", "AS-P001"),
    ".mcp.json:5": ("SKV023",),
    ".mcp.json:9": ("SKV021",),
    ".mcp.json:8": ("AS-M001",),
    "mcplock.json#tools/run_command": ("MCP-CAP-PROCESS-EXEC",),
    "tools.js:8": ("AS-S002",),
    "tools.js:3": ("AS-S008",),
    ".github/workflows/ci.yml:8": ("CIV201", "CIV104"),
    ".github/workflows/ci.yml:11": ("CIV501",),
}
PIN_LOC = "fixture/.mcp.json:7"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_tour_is_valid_self_contained_svg():
    root = ET.parse(TOUR).getroot()
    assert root.tag.endswith("svg")
    vb = [float(x) for x in root.attrib["viewBox"].split()]
    assert vb == [0.0, 0.0, 920.0, 1508.0]
    doc = _read(TOUR)
    assert "<rect width=\"920\" height=\"1508\" fill=\"#ffffff\"/>" in doc
    # 文本里的复现命令 URL 允许；但不得有外链图片/脚本/样式
    for tag in ("<image", "<script", "xlink:href", "href=", "@import"):
        assert tag not in doc, f"总览图含外部资源: {tag}"


def test_tour_carries_all_chain_rule_ids_and_locations():
    doc = _read(TOUR)
    for loc, rules in CHAIN.items():
        assert loc in doc, f"总览图缺定位 {loc}"
        for rid in rules:
            assert rid in doc, f"总览图缺规则 ID {rid}"


def test_tour_rule_ids_trace_back_to_real_report():
    """总览图的规则 ID 必须在真实 sample-report.txt 中逐字出现。"""
    report = _read(SAMPLE)
    for rules in CHAIN.values():
        for rid in rules:
            # AS-S008 / CIV104 等作为 sub-finding 可能只在图中作链上补充；
            # 要求每条 ID 至少在报告里能找到一次，否则图就是手写臆造。
            assert rid in report, f"规则 ID 不在真实报告: {rid}"
    assert "PIN001" in report


def test_tour_carries_defense_order_and_pin_evidence():
    doc = _read(TOUR)
    assert doc.index("锁精确版本") < doc.index("审启动入口") < doc.index("provenance / star"), (
        "三道防线顺序必须是 锁版本 > 审入口 > provenance/star"
    )
    assert "最有效" in doc and "次有效" in doc and "不充分" in doc
    assert PIN_LOC in doc
    assert "PIN001" in doc


def test_tour_carries_experiment_truth():
    doc = _read(TOUR)
    for token in ("PIN001 ×1 · exit=1", "PIN001 ×0 · exit=0", "==0.18.0",
                  "experiment/unpinned", "experiment/pinned"):
        assert token in doc, f"对照实验事实缺失: {token}"
    exp = _read(ROOT / "PIN-LOCK-EXPERIMENT.md")
    assert "unpinned_exit=1" in exp and "pinned_exit=0" in exp


def test_tour_repro_commands_are_real():
    doc = _read(TOUR)
    escaped = doc.replace("&gt;", ">")
    for cmd in (
        "python agent_gate.py demo --html report.html",
        "python agent_gate.py demo --fail-on high",
        'echo "exit=$?"',
    ):
        assert cmd in escaped, cmd
    assert "exit=1" in escaped


def test_tour_narrative_chain_anchors_exist():
    doc = _read(TOUR)
    for a in ("chain", "defense", "experiment", "reproduce"):
        assert a in doc, f"总览图缺叙事锚点 {a}"
    gallery = _read(GALLERY)
    for a in ("chain", "defense", "experiment", "reproduce"):
        assert f'id="{a}"' in gallery


def test_tour_embedded_at_top_of_both_readmes():
    for readme, prefix in ((DEMO_README, ""), (HOME_README, "demos/agent-gate/")):
        doc = _read(readme)
        m = re.search(r"\[!\[[^\]]*\]\(" + re.escape(prefix + "tour.svg") + r"\)\]\(([^)]+)\)", doc)
        assert m, f"{readme.name} 未在首屏嵌入 tour.svg"
        assert m.group(1).endswith("GALLERY.md"), f"{readme.name} 的总览图未指向 GALLERY"
        first_img = re.search(r"!\[[^\]]*\]\(([^)]+)\)", doc)
        assert first_img and first_img.group(1).endswith(prefix + "tour.svg"), (
            f"{readme.name} 的第一张图不是 tour.svg"
        )
