"""双 README 首屏「无图 30 秒零依赖英文自证」回归：3 步命令、逐字真实输出与渲染提示。"""
from __future__ import annotations

import re
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILE = ROOT.parents[1]
DEMO_README = ROOT / "README.md"
HOME_README = PROFILE / "README.md"
CARD = ROOT / "docs" / "QUICK-PROOF.html"
EN_TOUR = ROOT / "docs" / "ONE-MINUTE-TOUR.md"
EXPERIMENT = ROOT / "PIN-LOCK-EXPERIMENT.md"
UNPINNED = ROOT / "experiment" / "unpinned" / ".mcp.json"
PINNED = ROOT / "experiment" / "pinned" / ".mcp.json"

CLAIM_LINES = (
    "1. **Pain:** an unpinned `uvx`/`npx` MCP server let a malicious release reach a 6,400-star project in 11 minutes, with valid provenance.",
    "2. **Fix:** `agent-gate` catches that line — plus skills, workflows, capability lockfiles and tool code — **in CI before merge**, with rule IDs and `file:line` evidence you can verify yourself, not trust.",
    "3. **Proof:** 3 commands below, zero dependencies, verbatim real output; adding `==0.18.0` flips `PIN001` from `exit=1` to `exit=0`.",
)
COMMANDS = (
    "# 1. Clone this demo (no Python packages, no upstream engines)",
    "git clone -q https://github.com/xuange-hu/xuange-hu.git profile",
    "cd profile/demos/agent-gate",
    "# 2. Check the unpinned config with the zero-dependency pincheck",
    'python agent_gate.py experiment/unpinned --pin-html u.html --fail-on high >/dev/null; echo "unpinned_exit=$?"',
    "# 3. Change one line (==0.18.0) and run the same check on the pinned config",
    'python agent_gate.py experiment/pinned --pin-html p.html --fail-on high >/dev/null; echo "pinned_exit=$?"',
)
OUTPUT_LINES = (
    "unpinned_exit=1",
    "pinned_exit=0",
    'experiment/unpinned/.mcp.json:5:      "args": ["zotero-mcp-server", "serve"]',
    'experiment/pinned/.mcp.json:5:      "args": ["zotero-mcp-server==0.18.0", "serve"]',
)


def _read(p: Path) -> str:
    return p.read_text(encoding="utf-8")


def _first_screen_block(doc: str) -> str:
    """取首屏无图英文自证区块（从标题到代码块闭合）。"""
    start = doc.find("30-second English proof")
    assert start != -1, "README 缺少首屏无图英文自证区块"
    end = doc.find("```text", start)
    assert end != -1, "缺少真实输出代码块"
    end = doc.find("```", end + len("```text"))
    assert end != -1, "真实输出代码块未闭合"
    return doc[start:end + 3]


def test_both_readmes_share_identical_first_screen_proof():
    demo, home = _read(DEMO_README), _read(HOME_README)
    demo_block, home_block = _first_screen_block(demo), _first_screen_block(home)
    assert demo_block == home_block, "双 README 首屏英文自证内容不同步"
    for line in CLAIM_LINES + COMMANDS + OUTPUT_LINES:
        assert line in demo_block, f"首屏自证缺行: {line!r}"


def test_first_screen_proof_precedes_any_image():
    for doc in (_read(DEMO_README), _read(HOME_README)):
        start = doc.find("30-second English proof")
        first_img = doc.find("![")
        assert start < first_img, "无图英文自证必须排在首屏图片之前"
    demo = _read(DEMO_README)
    assert demo.find("30-second English proof") < demo.find("## 3 步跑通")


def test_first_screen_commands_are_zero_dependency_and_match_card():
    card = _read(CARD)
    assert "for r in skillvet civet mcplock agent-scan" not in _first_screen_block(_read(DEMO_README))
    for cmd in COMMANDS:
        if cmd.startswith("#") or cmd.startswith("cd "):
            continue
        normalized = cmd.replace(" >/dev/null", "").replace("--pin-html u.html", "--pin-html experiment/unpinned-report.html").replace(
            "--pin-html p.html", "--pin-html experiment/pinned-report.html"
        )
        assert normalized in card, f"3 步命令与 QUICK-PROOF.html 实验命令不一致: {cmd!r}"
    assert "git clone -q https://github.com/xuange-hu/xuange-hu.git profile" in _read(EN_TOUR)


def test_first_screen_output_is_verbatim_from_real_configs_and_experiment():
    exp = _read(EXPERIMENT)
    for line in OUTPUT_LINES:
        assert line in exp, f"输出不是对照实验原文: {line!r}"
    assert _read(UNPINNED).splitlines()[4] == '      "args": ["zotero-mcp-server", "serve"]'
    assert _read(PINNED).splitlines()[4] == '      "args": ["zotero-mcp-server==0.18.0", "serve"]'
    # 唯一变量：两份配置除版本外逐字相等
    a, b = _read(UNPINNED), _read(PINNED).replace("==0.18.0", "")
    assert a == b, "对照实验两份配置必须只有版本差异"
    assert "PIN001" in CLAIM_LINES[2] and "PIN001" in _read(CARD)


def test_first_screen_claim_matches_english_tour_and_card():
    tour, card = _read(EN_TOUR), _read(CARD)
    for token in ("6,400-star", "11 minutes", "in CI before merge", "verify yourself, not trust"):
        assert token in tour and token in card, f"首屏主张与英文导览/证据卡不一致: {token}"


def test_html_card_render_warning_closes_the_loop():
    note = "点 Raw 下载后本地打开即见渲染版"
    for doc in (_read(DEMO_README), _read(HOME_README)):
        assert "QUICK-PROOF.html" in doc and note in doc, "README 缺少 GitHub 显示 HTML 源码的诚实提示"
    assert "Raw → download" in _read(EN_TOUR), "英文导览缺少渲染版查看提示"
    assert not re.search(r"https?://[^\s)]+", " ".join(CLAIM_LINES)), "首屏主张不应引入外部链接"
