"""英文首屏总览 tour-en.svg 回归：与中文总览同源事实，双向可回查真实报告，且无语言墙。"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from test_tour import CHAIN, PIN_LOC

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]  # _profile/
TOUR_EN = ROOT / "tour-en.svg"
TOUR_ZH = ROOT / "tour.svg"
SAMPLE = ROOT / "sample-report.txt"
GALLERY = ROOT / "GALLERY.md"
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"
EN_TOUR = ROOT / "docs" / "ONE-MINUTE-TOUR.md"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_tour_en_is_valid_self_contained_svg():
    root = ET.parse(TOUR_EN).getroot()
    assert root.tag.endswith("svg")
    vb = [float(x) for x in root.attrib["viewBox"].split()]
    assert vb == [0.0, 0.0, 920.0, 1508.0]
    doc = _read(TOUR_EN)
    assert '<rect width="920" height="1508" fill="#ffffff"/>' in doc
    for tag in ("<image", "<script", "xlink:href", "href=", "@import"):
        assert tag not in doc, f"英文总览含外部资源: {tag}"
    # 英文首屏不得残留中文，否则语言墙仍在
    assert not re.search(r"[\u4e00-\u9fff]", doc), "英文总览含中文字符"


def test_tour_en_text_stays_inside_canvas():
    """按字体尺寸保守估算文本宽度，防止英文比中文长导致溢出/重叠。"""
    root = ET.parse(TOUR_EN).getroot()
    for el in root.iter():
        if not el.tag.endswith("text"):
            continue
        x = float(el.attrib["x"])
        y = float(el.attrib["y"])
        size = float(el.attrib.get("font-size", "14"))
        mono = "monospace" in el.attrib.get("font-family", "")
        text = "".join(el.itertext())
        factor = 0.62 if mono else 0.56
        width = len(text) * size * factor
        assert 0 <= x <= 920 and 0 <= y <= 1508, f"文本出画布: {text!r}"
        anchor = el.attrib.get("text-anchor", "start")
        if anchor == "middle":
            left, right = x - width / 2, x + width / 2
        else:
            left, right = x, x + width
        assert left >= 20 and right <= 900, f"文本可能溢出({left:.0f}..{right:.0f}px): {text!r}"


def test_tour_en_carries_all_chain_rule_ids_and_locations():
    doc = _read(TOUR_EN)
    for loc, rules in CHAIN.items():
        assert loc in doc, f"英文总览缺定位 {loc}"
        for rid in rules:
            assert rid in doc, f"英文总览缺规则 ID {rid}"


def test_tour_en_rule_ids_trace_back_to_real_report():
    report = _read(SAMPLE)
    for rules in CHAIN.values():
        for rid in rules:
            assert rid in report, f"规则 ID 不在真实报告: {rid}"
    assert "PIN001" in report


def test_tour_en_carries_defense_order_and_pin_evidence():
    doc = _read(TOUR_EN)
    assert doc.index("Pin exact version") < doc.index("Audit startup entry") < doc.index("Provenance / stars"), (
        "三道防线英文顺序必须与中文/出处一致"
    )
    assert "Most effective" in doc and "Second best" in doc and "Not enough" in doc
    assert PIN_LOC in doc and "PIN001" in doc


def test_tour_en_carries_experiment_truth():
    doc = _read(TOUR_EN)
    for token in ("PIN001 ×1 · exit=1", "PIN001 ×0 · exit=0", "==0.18.0",
                  "experiment/unpinned", "experiment/pinned"):
        assert token in doc, f"对照实验事实缺失: {token}"
    exp = _read(ROOT / "PIN-LOCK-EXPERIMENT.md")
    assert "unpinned_exit=1" in exp and "pinned_exit=0" in exp


def test_tour_en_repro_commands_are_real_and_complete():
    """3 步复现必须包含 profile clone，否则干净目录执行到 cd 即失败。"""
    for svg in (TOUR_EN, TOUR_ZH):
        escaped = _read(svg).replace("&gt;", ">")
        for cmd in (
            "git clone -q https://github.com/xuange-hu/xuange-hu.git profile",
            "cd profile/demos/agent-gate",
            "python agent_gate.py demo --html report.html",
            "python agent_gate.py demo --fail-on high",
            'echo "exit=$?"',
        ):
            assert cmd in escaped, f"{svg.name} 复现命令缺失: {cmd}"
        assert "exit=1" in escaped
    demo_readme = _read(DEMO_README)
    assert "git clone -q https://github.com/xuange-hu/xuange-hu.git profile" in demo_readme


def test_tour_en_narrative_chain_anchors_exist():
    doc = _read(TOUR_EN)
    for a in ("chain", "defense", "experiment", "reproduce"):
        assert a in doc, f"英文总览缺叙事锚点 {a}"
    gallery = _read(GALLERY)
    for a in ("chain", "defense", "experiment", "reproduce"):
        assert f'id="{a}"' in gallery


def test_tour_en_embedded_at_top_of_both_readmes_and_english_tour():
    for readme, prefix in ((DEMO_README, ""), (HOME_README, "demos/agent-gate/")):
        doc = _read(readme)
        m = re.search(r"\[!\[[^\]]*\]\(" + re.escape(prefix + "tour-en.svg") + r"\)\]\(([^)]+)\)", doc)
        assert m, f"{readme.name} 未嵌入英文首屏 tour-en.svg"
        assert m.group(1).endswith("docs/ONE-MINUTE-TOUR.md"), f"{readme.name} 英文总览未指向英文导览"
        # 中文总览仍是首屏第一张图，英文总览紧随其后
        first_img = re.search(r"!\[[^\]]*\]\(([^)]+)\)", doc)
        assert first_img and first_img.group(1).endswith(prefix + "tour.svg")
        assert doc.index(prefix + "tour.svg") < doc.index(prefix + "tour-en.svg")
    assert "tour-en.svg" in _read(EN_TOUR)
