"""证据链 SVG 的同步回归：图里写的规则与行号必须能回到真实报告复核。"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "evidence-chain.svg"
REPORT = ROOT / "sample-report.txt"

# 图中六段链路标注的规则；新增一段就必须在此登记，并在报告里可复核。
CHAIN_RULES = [
    "SKV005", "AS-P008", "SKV002",
    "SKV009", "AS-P001",
    "SKV023", "SKV021", "AS-M001",
    "MCP-CAP-PROCESS-EXEC", "MCP-ARG-UNBOUNDED", "MCP-CAP-FILE-WRITE",
    "AS-S002", "AS-S008",
    "CIV201", "CIV501", "CIV104",
]
CHAIN_LOCS = [
    "AGENTS.md:5", "AGENTS.md:9", ".mcp.json:5", ".mcp.json:9",
    "mcplock.json#tools/run_command", "tools.js:8", ".github/workflows/ci.yml:8",
]


def _svg() -> str:
    return SVG.read_text(encoding="utf-8")


def test_svg_is_valid_xml_with_positive_viewbox():
    root = ET.fromstring(_svg())
    assert root.tag.endswith("svg")
    parts = root.get("viewBox").split()
    assert len(parts) == 4
    assert int(parts[2]) > 0 and int(parts[3]) > 0


def test_every_rule_in_the_graph_is_reviewable_in_the_report():
    doc = REPORT.read_text(encoding="utf-8")
    missing = [r for r in CHAIN_RULES if r not in doc or r not in _svg()]
    assert not missing, f"图中规则无法在报告中复核: {missing}"


def test_every_location_in_the_graph_is_reviewable_in_the_report():
    doc = REPORT.read_text(encoding="utf-8")
    missing = [loc for loc in CHAIN_LOCS if loc not in doc]
    assert not missing, f"定位无法在报告中复核: {missing}"


def test_graph_is_self_contained_and_theme_safe():
    doc = _svg().lower()
    svg = _svg()
    assert "<script" not in doc and "<image" not in doc
    assert not re.search(r'href="https?://', svg)
    assert "@import" not in svg and "<link" not in doc
    assert 'fill="#ffffff"' in svg  # 自带白底，GitHub 明暗主题均可读
