"""锁版本对照实验回归：两份配置只能差一处，PIN001 结论必须真的相反。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import agent_gate  # noqa: E402

EXP = ROOT / "experiment"
DOC = ROOT / "PIN-LOCK-EXPERIMENT.md"
SVG = ROOT / "defense-ladder.svg"
DEMO_README = ROOT / "README.md"
HOME_README = ROOT.parents[1] / "README.md"


def _cfg(case: str) -> dict:
    return json.loads((EXP / case / ".mcp.json").read_text(encoding="utf-8"))


def test_two_configs_differ_only_by_version_pin():
    unpinned = _cfg("unpinned")["mcpServers"]["zotero"]
    pinned = _cfg("pinned")["mcpServers"]["zotero"]
    assert unpinned["command"] == pinned["command"] == "uvx"
    assert unpinned["args"] == ["zotero-mcp-server", "serve"]
    assert pinned["args"] == ["zotero-mcp-server==0.18.0", "serve"]


def test_unpinned_hits_pin001_and_pinned_does_not():
    bad = agent_gate.scan_unpinned_mcp(EXP / "unpinned")
    good = agent_gate.scan_unpinned_mcp(EXP / "pinned")
    assert len(bad) == 1
    assert bad[0]["rule"] == "PIN001" and bad[0]["severity"] == "high"
    assert bad[0]["file"] == ".mcp.json" and bad[0]["line"] == 3
    assert bad[0]["evidence"] == "uvx zotero-mcp-server serve"
    assert good == []


def test_gate_decision_is_opposite():
    bad = agent_gate.scan_unpinned_mcp(EXP / "unpinned")
    good = agent_gate.scan_unpinned_mcp(EXP / "pinned")
    assert agent_gate.gate_reached(bad, "high") is True
    assert agent_gate.gate_reached(good, "high") is False


def test_doc_quotes_real_commands_and_real_outputs():
    doc = DOC.read_text(encoding="utf-8")
    for token in (
        "experiment/unpinned --pin-html",
        "experiment/pinned --pin-html",
        "unpinned_exit=1",
        "pinned_exit=0",
        "'line': 3",
        "uvx zotero-mcp-server serve",
    ):
        assert token in doc, token


def test_svg_and_both_readmes_link_the_experiment():
    doc = SVG.read_text(encoding="utf-8")
    assert "PIN-LOCK-EXPERIMENT.md" in doc
    assert "](PIN-LOCK-EXPERIMENT.md)" in DEMO_README.read_text(encoding="utf-8")
    assert "demos/agent-gate/PIN-LOCK-EXPERIMENT.md" in HOME_README.read_text(encoding="utf-8")


def test_svg_footer_stays_inside_its_canvas():
    import xml.etree.ElementTree as ET

    ns = "{http://www.w3.org/2000/svg}"
    root = ET.fromstring(SVG.read_text(encoding="utf-8"))
    _, _, width, height = (int(v) for v in root.get("viewBox").split())
    bg = root.find(ns + "rect")
    assert (bg.get("width"), bg.get("height")) == (str(width), str(height))
    last_text_y = max(int(float(t.get("y"))) for t in root.iter(ns + "text"))
    assert last_text_y < height, "脚注文本超出画布"
    assert "第 ① 级可复核" in SVG.read_text(encoding="utf-8")
