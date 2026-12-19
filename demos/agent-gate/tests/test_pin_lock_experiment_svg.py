"""锁版本对照实验 SVG 图证回归：图中文本必须与实验真实结论逐字一致。"""
from __future__ import annotations

import json
import re
import sys
import unicodedata
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agent_gate  # noqa: E402

SVG = ROOT / "pin-lock-experiment.svg"
DOC = ROOT / "PIN-LOCK-EXPERIMENT.md"
EXP = ROOT / "experiment"
DEMO_README = ROOT / "README.md"
HOME_README = ROOT.parents[1] / "README.md"
NS = "{http://www.w3.org/2000/svg}"


def _svg() -> str:
    return SVG.read_text(encoding="utf-8")


def test_svg_is_valid_xml_with_positive_viewbox():
    root = ET.fromstring(_svg())
    assert root.tag.endswith("svg")
    _, _, width, height = (int(v) for v in root.get("viewBox").split())
    assert width > 0 and height > 0


def test_graph_is_self_contained_and_theme_safe():
    doc = _svg()
    low = doc.lower()
    assert "<script" not in low and "<image" not in low
    assert not re.search(r'href="https?://', doc)
    assert "@import" not in low and "<link" not in low
    assert 'fill="#ffffff"' in doc  # 自带白底，GitHub 明暗主题均可读


def test_two_columns_show_the_one_variable():
    doc = _svg()
    assert "未锁版本" in doc and "已锁精确版本" in doc
    assert "zotero-mcp-server==0.18.0" in doc
    assert "唯一变量" in doc


def test_config_lines_match_the_real_fixture_files():
    """图中展示的 JSON 原文必须与真实 .mcp.json 的 args 逐字一致。"""
    doc = _svg()
    for case, args in (
        ("unpinned", ["zotero-mcp-server", "serve"]),
        ("pinned", ["zotero-mcp-server==0.18.0", "serve"]),
    ):
        cfg = json.loads((EXP / case / ".mcp.json").read_text(encoding="utf-8"))
        real_args = cfg["mcpServers"]["zotero"]["args"]
        assert real_args == args
        rendered = '"args": [' + ", ".join(f'"{a}"' for a in real_args) + "]"
        assert rendered in doc, f"图中缺少 {case} 的真实配置行: {rendered}"


def test_verdict_matches_real_scan():
    """图中两列结论必须与 scan_unpinned_mcp 的真实输出一致。"""
    doc = _svg()
    bad = agent_gate.scan_unpinned_mcp(EXP / "unpinned")
    good = agent_gate.scan_unpinned_mcp(EXP / "pinned")
    assert len(bad) == 1 and bad[0]["rule"] == "PIN001" and bad[0]["severity"] == "high"
    assert good == []
    assert agent_gate.gate_reached(bad, "high") is True  # exit=1
    assert agent_gate.gate_reached(good, "high") is False  # exit=0
    for token in (
        "PIN001 × 1 high",
        "unpinned_exit=1",
        "PIN001 × 0",
        "pinned_exit=0",
    ):
        assert token in doc, token


def test_review_paths_are_reviewable():
    doc = _svg()
    for token in (
        "experiment/unpinned/.mcp.json:5",
        "experiment/pinned/.mcp.json:5",
        "PIN001 · .mcp.json:3",
        "PIN-LOCK-EXPERIMENT.md",
    ):
        assert token in doc, token
    assert "experiment/unpinned/.mcp.json:5" in DOC.read_text(encoding="utf-8")


def test_both_readmes_embed_the_graph():
    assert "](pin-lock-experiment.svg)" in DEMO_README.read_text(encoding="utf-8")
    assert "demos/agent-gate/pin-lock-experiment.svg" in HOME_README.read_text(encoding="utf-8")


def _approx_width(text: str, font_size: float) -> float:
    """粗略估算渲染宽度：CJK/全角按 1em，ASCII 按 0.6em（含宽松余量）。"""
    total = 0.0
    for ch in text:
        if unicodedata.east_asian_width(ch) in ("F", "W"):
            total += font_size
        else:
            total += font_size * 0.6
    return total


def test_every_text_stays_inside_canvas():
    """按字体尺寸估算文本宽度，防止长句压出卡片 / 画布。"""
    root = ET.fromstring(_svg())
    _, _, width, height = (int(v) for v in root.get("viewBox").split())
    for t in root.iter(NS + "text"):
        text = "".join(t.itertext())
        x = float(t.get("x"))
        y = float(t.get("y"))
        size = float(t.get("font-size", 16))
        anchor = t.get("text-anchor", "start")
        w = _approx_width(text, size)
        left = x - w / 2 if anchor == "middle" else (x - w if anchor == "end" else x)
        right = x + w / 2 if anchor == "middle" else (x if anchor == "end" else x + w)
        assert left >= -1, f"文本越过左边界: {text}"
        assert right <= width + 1, f"文本越过右边界: {text}"
        assert 0 < y < height, f"文本越过垂直边界: {text}"
