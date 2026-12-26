"""英文 60 秒导览 ONE-MINUTE-TOUR.md 回归：首屏主张、三图、3 步复现、六条出处与双 README 入口闭环。"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]
TOUR = ROOT / "docs" / "ONE-MINUTE-TOUR.md"
STORY = ROOT / "docs" / "PIN-ATTACK-STORY.md"
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def test_first_screen_has_one_sentence_value_proposition():
    head = "\n".join(_read(TOUR).splitlines()[:5])
    assert "11 minutes" in head
    assert "CI" in head
    assert "`file:line`" in head
    assert "verify yourself" in head


def test_all_four_diagrams_linked_and_exist():
    doc = _read(TOUR)
    for svg in ("tour.svg", "evidence-chain.svg", "defense-ladder.svg", "pin-lock-experiment.svg"):
        assert f"](../{svg})" in doc, f"导览缺少图链: {svg}"
        assert (ROOT / svg).exists(), f"图片不存在: {svg}"


def test_reproduce_commands_and_real_outputs_match_cli():
    doc = _read(TOUR)
    for cmd in (
        "python agent_gate.py demo --html report.html",
        "python agent_gate.py demo --fail-on high >/dev/null; echo \"exit=$?\"",
        "python agent_gate.py experiment/unpinned --pin-html /tmp/u.html --fail-on high; echo \"unpinned_exit=$?\"",
        "python agent_gate.py experiment/pinned   --pin-html /tmp/p.html --fail-on high; echo \"pinned_exit=$?\"",
    ):
        assert cmd in doc, cmd
    for token in ("exit=1", "unpinned_exit=1", "pinned_exit=0", "PIN001", "==0.18.0"):
        assert token in doc, token
    assert "引擎: skillvet=12 · civet=7 · mcplock=5 · agent-scan=7 · pincheck=1" in doc
    assert "合计 32 条 · 最高 critical · 13 条含互证标记" in doc
    assert (ROOT / "sample-report.txt").exists()


def test_six_sources_match_story_source_list():
    urls = re.findall(r"https?://[^\s)]+", _read(TOUR))
    story_urls = re.findall(r"https?://[^\s)]+", _read(STORY))
    required = [
        "https://infrastack.ai/live/CMP-202612-clguol",
        "https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos",
        "https://developer.cloud.tencent.com/article/2809092",
        "https://eyeon.ai/zh/f/4381",
        "https://eyeon.ai/zh/f/4382",
        "https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215",
    ]
    for url in required:
        assert url in urls, f"导览缺少出处: {url}"
        assert url in story_urls, f"出处不在深度复盘清单中: {url}"


def test_local_links_resolve():
    doc = _read(TOUR)
    body = re.sub(r"```.*?```", "", doc, flags=re.S)
    for target in re.findall(r"\]\(([^)]+)\)", body):
        if target.startswith("http"):
            continue
        assert (TOUR.parent / target).exists(), f"断链: {target}"


def test_both_readmes_expose_tour_in_first_screen():
    for readme, prefix in ((DEMO_README, ""), (HOME_README, "demos/agent-gate/")):
        doc = _read(readme)
        link = f"({prefix}docs/ONE-MINUTE-TOUR.md)"
        assert link in doc, f"{readme.name} 缺少英文导览入口"
        assert doc.index(link) < doc.index("## 3 步跑通") if readme == DEMO_README else True


def test_honest_boundaries_present():
    doc = _read(TOUR)
    for token in ("never executes", "exits `2`", "never a silent", "Output is capped", "Node.js 18+"):
        assert token in doc, token
