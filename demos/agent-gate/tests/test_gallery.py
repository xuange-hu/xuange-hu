"""三图索引页 GALLERY.md 回归：链接闭环必须真实可达、跳转目标必须存在。"""
from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]  # _profile/
sys.path.insert(0, str(ROOT))

GALLERY = ROOT / "GALLERY.md"
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"
SVGS = ("evidence-chain.svg", "defense-ladder.svg", "pin-lock-experiment.svg")
ANCHORS = ("chain", "defense", "experiment", "reproduce")
IMG_LINK = re.compile(r"\[!\[[^\]]*\]\(([^)]+\.svg)\)\]\(([^)]+)\)")


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_gallery_has_four_anchors():
    doc = _read(GALLERY)
    for a in ANCHORS:
        assert f'id="{a}"' in doc, f"GALLERY 缺少锚点 #{a}"


def test_gallery_wraps_all_three_svgs_as_links():
    doc = _read(GALLERY)
    linked = dict(IMG_LINK.findall(doc))
    for svg in SVGS:
        assert svg in linked, f"GALLERY 中图片未被包成可点链接: {svg}"
        assert (ROOT / svg).exists(), f"图片文件不存在: {svg}"


def test_gallery_navigation_chain_is_closed():
    """点图跳下一张：①→②→③→复现，终点必须落在有效锚点。"""
    doc = _read(GALLERY)
    linked = dict(IMG_LINK.findall(doc))
    expected = {
        "evidence-chain.svg": "GALLERY.md#defense",
        "defense-ladder.svg": "GALLERY.md#experiment",
        "pin-lock-experiment.svg": "GALLERY.md#reproduce",
    }
    for svg, target in expected.items():
        assert linked.get(svg) == target, f"{svg} 应跳 {target}，实际 {linked.get(svg)}"
    for a in ANCHORS:
        assert f"](#{a})" in doc, f"GALLERY 缺少锚点链接 #{a}"


def test_gallery_outbound_links_point_to_existing_files():
    doc = _read(GALLERY)
    body = re.sub(r"```.*?```", "", doc, flags=re.S)  # 代码块内不是 Markdown 链接
    for target in re.findall(r"\]\(([^)]+)\)", body):
        if target.startswith("http"):
            continue
        path, _, anchor = target.partition("#")
        if path in ("", "GALLERY.md"):
            assert anchor == "" or anchor in ANCHORS, f"无效页内锚点: {target}"
            continue
        if path.endswith(".md") and anchor:
            assert anchor in ANCHORS, f"外页锚点未在 GALLERY 定义: {target}"
        assert (ROOT / path).exists(), f"链接目标不存在: {target}"


def test_both_readmes_wrap_svgs_as_gallery_links():
    for readme, prefix in ((DEMO_README, ""), (HOME_README, "demos/agent-gate/")):
        doc = _read(readme)
        for svg, anchor in zip(SVGS, ANCHORS):
            pattern = (
                r"\[!\[[^\]]*\]\(" + re.escape(prefix + svg)
                + rf"\)\]\({re.escape(prefix)}GALLERY.md#{anchor}\)"
            )
            assert re.search(pattern, doc), (
                f"{readme.name} 的 {svg} 未包成 GALLERY#{anchor} 可点链接"
            )


def test_nav_bar_present_in_all_three_pages():
    for p in (GALLERY, DEMO_README, HOME_README):
        doc = _read(p)
        for a in ANCHORS:
            assert f"#{a}" in doc, f"{p.name} 缺少导航 #{a}"


def test_reproduce_commands_match_real_cli():
    doc = _read(GALLERY)
    for cmd in (
        "python agent_gate.py demo --html report.html",
        "python agent_gate.py demo --fail-on high",
    ):
        assert cmd in doc, cmd
    for token in ("exit=1", "unpinned_exit=1", "pinned_exit=0"):
        assert token in doc, token
