"""三道防线 SVG 的同步回归：分级顺序、出处编号与 PIN001 定位必须能回到真实证据。"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "defense-ladder.svg"
STORY = ROOT / "docs" / "PIN-ATTACK-STORY.md"
REPORT = ROOT / "sample-report.txt"
DEMO_README = ROOT / "README.md"
HOME_README = ROOT.parents[1] / "README.md"

# 图中出处编号 → PIN-ATTACK-STORY.md 第 7 节的真实链接；编号写进图就必须在此登记。
SOURCES = {
    1: "https://infrastack.ai/live/CMP-202612-clguol",
    2: "https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos",
    3: "https://developer.cloud.tencent.com/article/2809092",
    4: "https://eyeon.ai/zh/f/4381",
    5: "https://eyeon.ai/zh/f/4382",
    6: "https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215",
}


def _svg() -> str:
    return SVG.read_text(encoding="utf-8")


def test_svg_is_valid_xml_with_positive_viewbox():
    root = ET.fromstring(_svg())
    assert root.tag.endswith("svg")
    parts = root.get("viewBox").split()
    assert len(parts) == 4
    assert int(parts[2]) > 0 and int(parts[3]) > 0


def test_graph_is_self_contained_and_theme_safe():
    doc = _svg()
    low = doc.lower()
    assert "<script" not in low and "<image" not in low
    assert not re.search(r'href="https?://', doc)
    assert "@import" not in low and "<link" not in low
    assert 'fill="#ffffff"' in doc  # 自带白底，GitHub 明暗主题均可读


def test_three_ranks_are_ordered_by_effectiveness():
    doc = _svg()
    first = doc.index("锁精确版本")
    second = doc.index("审启动入口")
    third = doc.index("provenance / star / 提交历史")
    assert first < second < third
    assert "最有效" in doc and "次有效" in doc and "不充分" in doc


def test_source_numbers_map_to_clickable_sources_in_story():
    doc = _svg()
    story = STORY.read_text(encoding="utf-8")
    for num, url in SOURCES.items():
        assert "[" + str(num) + "]" in doc, f"图中缺少出处编号 [{num}]"
        assert url in story, f"出处 [{num}] 在深度复盘里没有可点开的链接"


def test_pin001_location_is_reviewable_in_report():
    doc = _svg()
    assert "PIN001" in doc and "fixture/.mcp.json:7" in doc
    report = REPORT.read_text(encoding="utf-8")
    assert "PIN001" in report and ".mcp.json:7" in report


def test_story_and_readmes_embed_or_link_the_graph():
    story = STORY.read_text(encoding="utf-8")
    assert "defense-ladder.svg" in story
    assert "](defense-ladder.svg)" in DEMO_README.read_text(encoding="utf-8")
    assert "demos/agent-gate/defense-ladder.svg" in HOME_README.read_text(encoding="utf-8")
