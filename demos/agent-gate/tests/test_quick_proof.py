"""英文单页证据卡 QUICK-PROOF.html 回归：与真实报告逐字一致、链接可回查原文行、双 README 英文 CTA 闭环。"""
from __future__ import annotations

import html
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]  # _profile/
DOCS = ROOT / "docs"
CARD = DOCS / "QUICK-PROOF.html"
EN_TOUR = DOCS / "ONE-MINUTE-TOUR.md"
SAMPLE = ROOT / "sample-report.txt"
EXPERIMENT = ROOT / "PIN-LOCK-EXPERIMENT.md"
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _pre_blocks(doc: str) -> list[list[str]]:
    return [
        [html.unescape(line) for line in block.splitlines()]
        for block in re.findall(r"<pre><code>(.*?)</code></pre>", doc, flags=re.S)
    ]


def test_quick_proof_is_self_contained_english_html():
    doc = _read(CARD)
    assert doc.startswith("<!doctype html>") and '<html lang="en">' in doc
    assert "<script" not in doc and "@import" not in doc and "<image" not in doc
    assert not re.search(r'(?:src|href)\s*=\s*["\']https?://', doc), "英文证据卡不得依赖外部资源"
    prose = re.sub(r"<pre>.*?</pre>", "", doc, flags=re.S)
    assert not re.search(r"[\u4e00-\u9fff]", prose), "英文叙述不得含中文；<pre> 内为逐字真实输出，保留原文"
    assert "2026-12-25" not in doc, "证据卡必须确定性，不得含当日时间戳"


def test_quick_proof_claim_matches_english_tour():
    card, tour = _read(CARD), _read(EN_TOUR)
    for token in (
        "An unpinned MCP server hijacked a trusted, 6,400-star project in 11 minutes",
        "in CI before merge",
        "you can verify yourself, not trust",
        "30-second overview",
        "3-step proof",
    ):
        assert token in card and token in tour, f"首屏主张与英文导览不一致: {token}"


def test_quick_proof_commands_match_english_tour():
    blocks = _pre_blocks(_read(CARD))
    assert len(blocks) == 4, f"预期 4 个代码块（3 步命令 / 真实输出 / 实验命令 / 实验输出），实际 {len(blocks)}"
    tour = _read(EN_TOUR)
    exp = _read(EXPERIMENT)
    for line in blocks[0]:
        assert line.strip(), "代码块不得含空行"
        assert line in tour, f"3 步命令不在英文导览中: {line!r}"
    for line in blocks[2]:
        assert line.strip(), "代码块不得含空行"
        assert line in exp, f"实验命令不在对照实验文档中: {line!r}"
    for cmd in (
        "git clone -q https://github.com/xuange-hu/xuange-hu.git profile",
        "python agent_gate.py demo --html report.html",
        'python agent_gate.py demo --fail-on high >/dev/null; echo "exit=$?"',
    ):
        assert cmd in blocks[0][0] or any(cmd in line for line in blocks[0]), cmd


def test_quick_proof_output_lines_are_verbatim_from_real_reports():
    blocks = _pre_blocks(_read(CARD))
    sample_lines = set(_read(SAMPLE).splitlines())
    exp_lines = set(_read(EXPERIMENT).splitlines())
    for line in blocks[1]:
        assert line in sample_lines, f"步骤 2 输出不是 sample-report.txt 原文: {line!r}"
    for line in blocks[3]:
        assert line in exp_lines, f"实验输出不是 PIN-LOCK-EXPERIMENT.md 原文: {line!r}"
    # 关键事实双向可回查
    assert "合计 34 条 · 最高 critical · 13 条含互证标记" in blocks[1]
    assert "[high    ] PIN001                 .mcp.json:7" in blocks[1]
    assert "unpinned_exit=1" in blocks[3] and "pinned_exit=0" in blocks[3]
    assert any("==0.18.0" in line for line in blocks[3])


def test_quick_proof_local_links_resolve_and_cite_real_lines():
    doc = _read(CARD)
    expected_anchors = {
        "../sample-report.txt#L5": "CIV201",
        "../sample-report.txt#L8": "AS-P001",
        "../sample-report.txt#L11": "SKV009",
        "../sample-report.txt#L23": "MCP-CAP-PROCESS-EXEC",
        "../sample-report.txt#L35": "PIN001",
        "../PIN-LOCK-EXPERIMENT.md#L30": "unpinned_exit=1",
        "../PIN-LOCK-EXPERIMENT.md#L32": "pinned_exit=0",
        "../PIN-LOCK-EXPERIMENT.md#L36": "experiment/unpinned/.mcp.json:5",
        "../PIN-LOCK-EXPERIMENT.md#L38": "zotero-mcp-server==0.18.0",
    }
    for href, token in expected_anchors.items():
        assert href in doc, f"缺少可回查证据链接: {href}"
        target, line_no = href.split("#L")
        lines = _read((DOCS / target).resolve()).splitlines()
        assert token in lines[int(line_no) - 1], f"锚点 {href} 指向的行不含 {token!r}"
    for href in re.findall(r'href="([^"]+)"', doc):
        target = href.split("#")[0]
        assert (DOCS / target).exists(), f"断链: {href}"


def test_quick_proof_ctas_close_the_loop():
    for readme, prefix in ((DEMO_README, ""), (HOME_README, "demos/agent-gate/")):
        doc = _read(readme)
        cta = f"({prefix}docs/QUICK-PROOF.html)"
        assert cta in doc, f"{readme.name} 缺少英文 Quick Proof CTA"
        assert "30 秒看完 → 3 步自证" in doc and "English CTA" in doc
        if readme == DEMO_README:
            assert doc.index(cta) < doc.index("## 3 步跑通"), "CTA 必须在首屏"
            assert doc.index(f"({prefix}tour-en.svg)") < doc.index(cta)
            assert f"({prefix}docs/ONE-MINUTE-TOUR.md)" in doc[:doc.index("## 3 步跑通")]
    assert "](QUICK-PROOF.html)" in _read(EN_TOUR), "英文导览缺少 Quick Proof 入口"
