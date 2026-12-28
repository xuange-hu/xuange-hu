"""证据链 SVG 的同步回归：图里写的规则与行号必须能回到真实报告复核。

核心守护：每条规则 ID 必须与它的夹具定位**逐条配对**出现 —— 报告里该规则所在行的
定位，必须同样出现在图里（同一阶段），防止「规则在图里、位置也在图里，但两者错配」。
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SVG = ROOT / "evidence-chain.svg"
REPORT = ROOT / "sample-report.txt"

# 六段链路的逐条「规则 → 夹具定位」配对。新增一段必须在报告里可复核，
# 并把 (rule, loc) 登记在此 —— 断言要求图里该规则与其定位成对出现。
CHAIN_PAIRS = [
    ("SKV005", "AGENTS.md:5"),
    ("AS-P008", "AGENTS.md:5"),
    ("SKV002", "AGENTS.md:5"),
    ("SKV009", "AGENTS.md:9"),
    ("AS-P001", "AGENTS.md:9"),
    ("SKV023", ".mcp.json:5"),
    ("SKV021", ".mcp.json:9"),
    ("AS-M001", ".mcp.json:8"),
    ("MCP-CAP-PROCESS-EXEC", "mcplock.json#tools/run_command"),
    ("MCP-ARG-UNBOUNDED", "mcplock.json#tools/run_command/command"),
    ("MCP-CAP-FILE-WRITE", "mcplock.json#tools/write_file"),
    ("AS-S002", "tools.js:8"),
    ("AS-S008", "tools.js:3"),
    ("CIV201", ".github/workflows/ci.yml:8"),
    ("CIV501", ".github/workflows/ci.yml:11"),
    ("CIV104", ".github/workflows/ci.yml:8"),
]

# 图中引言声明的聚合口径，必须与真实样本一致（防止数字漂移）。
INTRO_COUNT = ("32 条结论", "12 条互证")


def _svg() -> str:
    return SVG.read_text(encoding="utf-8")


def _report_lines() -> list[str]:
    return REPORT.read_text(encoding="utf-8").splitlines()


def _loc_on_report_line(rule: str, loc: str) -> bool:
    """报告里该规则所在行，其定位字符串必须逐字出现。"""
    for line in _report_lines():
        if rule in line:
            if loc in line:
                return True
    return False


def test_svg_is_valid_xml_with_positive_viewbox():
    root = ET.fromstring(_svg())
    assert root.tag.endswith("svg")
    parts = root.get("viewBox").split()
    assert len(parts) == 4
    assert int(parts[2]) > 0 and int(parts[3]) > 0


def test_intro_counts_match_real_sample():
    svg = _svg()
    missing = [c for c in INTRO_COUNT if c not in svg]
    assert not missing, f"图内聚合口径与真实样本漂移: {missing}"


def test_every_rule_in_the_graph_is_reviewable_in_the_report():
    doc = REPORT.read_text(encoding="utf-8")
    svg = _svg()
    missing = [r for r, _ in CHAIN_PAIRS if r not in doc or r not in svg]
    assert not missing, f"图中规则无法在报告中复核: {missing}"


def test_every_location_in_the_graph_is_reviewable_in_the_report():
    doc = REPORT.read_text(encoding="utf-8")
    svg = _svg()
    missing = [loc for _, loc in CHAIN_PAIRS if loc not in doc or loc not in svg]
    assert not missing, f"图中定位无法在报告中复核: {missing}"


def test_rule_and_location_paired_per_row():
    """核心：每条规则的配对定位必须与其在同一阶段出现。

    做法：把图按阶段块切分，要求对每条 (rule, loc)，存在某个阶段块同时
    包含 rule 与 loc —— 防止规则在图 A 段、定位在图 B 段的错配。
    """
    svg = _svg()
    # 按阶段注释切分，每个阶段块是一个 <g>…</g> 段。
    blocks = re.split(r"<!-- STAGE \d\d -->", svg)[1:]
    for rule, loc in CHAIN_PAIRS:
        paired = any(rule in b and loc in b for b in blocks)
        assert paired, f"规则 {rule} 与其定位 {loc} 未在同一阶段配对出现（错配）"


def test_report_line_location_matches_graph_pairing():
    """反向：报告里该规则所在行的真实定位，必须等于图里登记的配对定位。

    防止图里写的定位与报告真实行不一致（例如 AS-S002 写成 tools.js:3
    而报告实为 tools.js:8）。
    """
    for rule, loc in CHAIN_PAIRS:
        assert _loc_on_report_line(rule, loc), (
            f"图里登记 {rule} → {loc}，但报告该规则所在行不含此定位"
        )


def test_graph_is_self_contained_and_theme_safe():
    doc = _svg().lower()
    svg = _svg()
    assert "<script" not in doc and "<image" not in doc
    assert not re.search(r'href="https?://', svg)
    assert "@import" not in svg and "<link" not in doc
    assert 'fill="#ffffff"' in svg  # 自带白底，GitHub 明暗主题均可读
