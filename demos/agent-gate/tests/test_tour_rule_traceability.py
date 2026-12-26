"""首屏 30 秒英文价值主张 + 总览图 14 条链规则与真实报告的双向回溯守护。

12-26 只同步了总览图 34->32 的标题，未复核图内规则 ID 与 file:line 的配对；
本模块把「同一行里规则 ID 与位置必须逐字回到真实报告」固化为回归断言。
"""
from __future__ import annotations

import re
import xml.etree.ElementTree as ET
from pathlib import Path

from test_tour import CHAIN, PIN_LOC

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]
SAMPLE = ROOT / "sample-report.txt"
TOURS = (ROOT / "tour.svg", ROOT / "tour-en.svg")
READMES = ((ROOT / "README.md", ""), (PROFILE / "README.md", "demos/agent-gate/"))

PITCH_HEADER = "**30-second pitch (copy-paste)**"
PITCH_TOKENS = (
    "6,400-star",
    "11 minutes",
    "valid provenance",
    "zero-dependency CI gate",
    "PIN001",
    "file:line",
    "==0.18.0",
    "exit=1",
    "exit=0",
)
RULE_RE = re.compile(r"\b(?:[A-Z]{2,5}[0-9]{3}|AS-[A-Z][0-9]{3}|MCP-[A-Z-]+)\b")
FINDING_RE = re.compile(r"^\[\s*\w+\s*\]\s+(\S+)\s+(\S+)")


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _real_pairs() -> set[tuple[str, str]]:
    return {
        (m.group(1), m.group(2))
        for line in _read(SAMPLE).splitlines()
        if (m := FINDING_RE.match(line))
    }


def _svg_texts(path: Path) -> list[str]:
    return ["".join(el.itertext()).strip() for el in ET.parse(path).getroot().iter()
            if el.tag.endswith("text")]


def test_first_screen_pitch_is_copyable_english_on_both_readmes():
    """双 README 首屏必须有不点图片即可读懂、可直接复制的英文价值主张。"""
    for readme, prefix in READMES:
        doc = _read(readme)
        assert PITCH_HEADER in doc, f"{readme.name} 缺 30 秒英文价值主张"
        start = doc.index(PITCH_HEADER)
        end = doc.find("\n\n", start)
        block = doc[start:end if end != -1 else None]
        assert "**30-second English proof" in doc[end:], f"{readme.name} 价值主张未放在英文证明块之前"
        first_img = doc.index(f"]({prefix}tour.svg)")
        assert start < first_img, f"{readme.name} 价值主张必须在首屏图片之前"
        assert not re.search(r"[\u4e00-\u9fff]", block), f"{readme.name} 价值主张含中文，非纯英文"
        assert "](" not in block and "![" not in block, f"{readme.name} 价值主张含链接/图片，不可直接复制"
        for token in PITCH_TOKENS:
            assert token in block, f"{readme.name} 价值主张缺事实 token {token}"
    exp = _read(ROOT / "PIN-LOCK-EXPERIMENT.md")
    assert "unpinned_exit=1" in exp and "pinned_exit=0" in exp
    story = _read(ROOT / "docs" / "PIN-ATTACK-STORY.md")
    assert "6,400" in story or "6400" in story
    assert "11 分钟" in story


def test_chain_pairs_are_exact_in_both_tours():
    """14 条链规则的每一条，都必须在图中与真实报告的精确位置同行出现。"""
    real = _real_pairs()
    assert len(real) == 32, "样本报告结论数漂移，请重建样本后复核图证"
    chain_pairs = [(rid, loc) for loc, rules in CHAIN.items() for rid in rules]
    assert len(chain_pairs) == 14
    for rid, loc in chain_pairs:
        assert (rid, loc) in real, f"链规则与真实报告不符: {rid} @ {loc}"
    for path in TOURS:
        texts = _svg_texts(path)
        for rid, loc in chain_pairs:
            assert any(loc in t and rid in t for t in texts), (
                f"{path.name} 缺同行配对 {rid} @ {loc}"
            )


def test_every_rule_id_in_tour_chains_matches_its_line_location():
    """反向守卫：图中链明细行出现的规则 ID，其同行位置必须命中真实报告。"""
    real = _real_pairs()
    real_locs = {loc for _, loc in real}
    for path in TOURS:
        for t in _svg_texts(path):
            if "·" not in t or not RULE_RE.search(t):
                continue
            # 链明细行：含 · 分隔、规则 ID 与文件位置
            if "PIN001 ×" in t or "Where attacks enter" in t or "攻击从哪进来" in t:
                continue
            locs = [tok for tok in real_locs if tok in t]
            assert locs, f"{path.name} 链明细行缺真实文件位置: {t}"
            for rid in RULE_RE.findall(t):
                matched = [loc for loc in locs if (rid, loc) in real]
                assert matched, f"{path.name} 规则 {rid} 与同行位置无法回查真实报告: {t}"


def test_pin_evidence_still_traces_to_real_report():
    real = _real_pairs()
    assert ("PIN001", ".mcp.json:7") in real
    assert PIN_LOC in _read(ROOT / "PIN-LOCK-EXPERIMENT.md") or "fixture/.mcp.json:7" in _read(ROOT / "docs" / "PIN-ATTACK-STORY.md")
