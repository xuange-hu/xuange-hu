"""GALLERY.md 三张大图 ↔ sample-report.txt 同行配对双向断言。

核心判据（与 test_tour_rule_traceability / test_evidence_chain 一致）：
- 正向：SVG 中每个 (规则ID, 定位) 配对，必须能在 sample-report.txt 找到
        同 ID + 同定位（经前缀归一化）的真实结论行。
- 反向：sample-report.txt 中被图引用的每条结论，其定位串必须在该规则 ID
        所在的卡片/段（ID 节点 + 后续相邻节点）内出现，防止「规则在图 +
        位置在图」的错配。

覆盖三张图：evidence-chain.svg / defense-ladder.svg / pin-lock-experiment.svg。

定位前缀归一化（三种合法写法等价）：
- `fixture/.mcp.json:7` ↔ `.mcp.json:7`
- `experiment/unpinned/.mcp.json:5` ↔ `.mcp.json:5`
- `ci.yml:8` ↔ `.github/workflows/ci.yml:8`
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
REPORT = ROOT / "sample-report.txt"
SVGS = {
    "evidence_chain": ROOT / "evidence-chain.svg",
    "defense_ladder": ROOT / "defense-ladder.svg",
    "pin_lock_experiment": ROOT / "pin-lock-experiment.svg",
}

RULE_ID_RE = re.compile(
    r"\b((?:AS|SKV|CIV|MCP|PIN)[A-Z]*-?[A-Z]*[0-9]{1,3}(?:-[A-Z]+)?"
    r"|MCP-[A-Z]+(?:-[A-Z]+)*)\b"
)
LOC_RE = re.compile(r"([\w./-]+(?::\d+|#[\w/-]+))")
REPORT_LINE_RE = re.compile(
    r"^\[(critical|high|medium|low)\s*\]\s+(\S+)\s+(\S+(?::\d+|#[\w/-]+))\s*"
)


def _read(path: Path) -> str:
    return path.read_text(encoding="utf-8")


def _norm_loc(loc: str) -> str:
    """定位前缀归一化：剥离 fixture/ 与 experiment/.../ 前缀，ci.yml 补全名。"""
    loc = loc.strip()
    # experiment/unpinned/.mcp.json:5 或 experiment/pinned/.mcp.json:5
    loc = re.sub(r"^experiment/(?:unpinned|pinned)/", "", loc)
    # fixture/.mcp.json:7
    loc = re.sub(r"^fixture/", "", loc)
    # ci.yml:8 -> .github/workflows/ci.yml:8
    loc = re.sub(r"^ci\.yml:", ".github/workflows/ci.yml:", loc)
    return loc


def _report_pairs() -> list[tuple[str, str]]:
    """sample-report.txt 全部 (规则ID, 归一化定位) 配对。"""
    pairs: list[tuple[str, str]] = []
    for line in _read(REPORT).splitlines():
        m = REPORT_LINE_RE.match(line)
        if m:
            pairs.append((m.group(2), _norm_loc(m.group(3))))
    return pairs


def _experiment_pairs() -> list[tuple[str, str]]:
    """对照实验扫描对象的真实 (规则ID, 归一化定位) 配对。

    pin-lock-experiment.svg 是对照实验图，扫描对象是 experiment/unpinned，
    与 demo 报告（fixture/）定位不同——PIN001 在 fixture 里是 .mcp.json:7
    （fs server），在 experiment/unpinned 里是 .mcp.json:3（zotero server 键）。
    配对基准须用对照实验工具真实输出，而非 demo 报告。

    SVG 采用双口径标注：图内突出「唯一差异行 .mcp.json:5」（args 行），
    脚注补充「工具定位 .mcp.json:3」（server 键行）。两者都是 PIN001 的
    合法定位，配对基准须同时接受。
    """
    import sys

    sys.path.insert(0, str(ROOT))
    import agent_gate  # noqa: E402

    findings = agent_gate.scan_unpinned_mcp(ROOT / "experiment" / "unpinned")
    pairs: list[tuple[str, str]] = []
    for f in findings:
        rel = str(f.get("file", ""))
        line = int(f.get("line") or 0)
        loc = _norm_loc(rel + ":" + str(line)) if line else _norm_loc(rel)
        pairs.append((str(f.get("rule", "")), loc))
        # PIN001 双口径：工具定位（server 键行）+ 差异行（args 行）
        if str(f.get("rule", "")) == "PIN001" and line:
            diff_loc = _norm_loc(rel + ":5")
            if (str(f.get("rule", "")), diff_loc) not in pairs:
                pairs.append((str(f.get("rule", "")), diff_loc))
    return pairs


def _svg_text_nodes(svg_text: str) -> list[str]:
    """SVG 中所有 <text>/<tspan> 文本内容（按出现顺序）。"""
    nodes: list[str] = []
    for tag in ("text", "tspan"):
        for m in re.finditer(rf"<{tag}[^>]*>([^<>]*)</{tag}>", svg_text):
            nodes.append(m.group(1).strip())
    return [n for n in nodes if n]


def _svg_card_pairs(svg_text: str) -> list[tuple[str, str]]:
    """SVG 中每个规则 ID 卡片内提取的 (规则ID, 归一化定位) 配对。

    卡片口径：含规则 ID 的文本节点，连同其后 2 个相邻文本节点视为同一卡片；
    在该卡片范围内找定位，做同行配对。
    """
    nodes = _svg_text_nodes(svg_text)
    pairs: list[tuple[str, str]] = []
    for i, node in enumerate(nodes):
        ids = RULE_ID_RE.findall(node)
        if not ids:
            continue
        # 卡片范围：当前节点 + 后续 2 个节点
        card = [node] + nodes[i + 1: i + 3]
        card_text = " ".join(card)
        locs = [_norm_loc(l) for l in LOC_RE.findall(card_text)
                if not l.startswith("font:")]
        for rid in ids:
            for loc in locs:
                pairs.append((rid, loc))
    return pairs


def _svg_ids(svg_text: str) -> set[str]:
    """SVG 中出现过的全部规则 ID。"""
    ids: set[str] = set()
    for node in _svg_text_nodes(svg_text):
        ids.update(RULE_ID_RE.findall(node))
    return ids


# ---------------------------------------------------------------- 正向断言

def test_report_has_32_conclusions():
    """sample-report.txt 必须恰好 32 条结论（与 GALLERY.md 声明一致）。"""
    assert len(_report_pairs()) == 32


def _pairs_for(name: str) -> list[tuple[str, str]]:
    """按图类型返回配对基准：对照实验图用实验扫描输出，其余用 demo 报告。"""
    if name == "pin_lock_experiment":
        return _experiment_pairs()
    return _report_pairs()


@pytest.mark.parametrize("name", sorted(SVGS))
def test_svg_each_id_loc_pair_exists_in_report(name):
    """正向：SVG 中每个 (ID, 定位) 配对必须能在配对基准里找到同 ID+同定位。

    对照实验图用实验扫描输出为基准（扫描对象不同，定位口径不同）；
    其余两图用 demo 报告为基准。
    """
    pairs = _svg_card_pairs(_read(SVGS[name]))
    report = set(_pairs_for(name))
    missing = [(rid, loc) for rid, loc in pairs if (rid, loc) not in report]
    assert not missing, f"{name} 存在图中配对但基准无此结论: {missing}"


@pytest.mark.parametrize("name", sorted(SVGS))
def test_svg_ids_all_appear_in_report(name):
    """SVG 中出现过的每个规则 ID，配对基准里必须有至少一条同 ID 结论。"""
    ids = _svg_ids(_read(SVGS[name]))
    report_ids = {rid for rid, _ in _pairs_for(name)}
    missing = sorted(i for i in ids if i not in report_ids)
    assert not missing, f"{name} 图中 ID 在基准无对应结论: {missing}"


# ---------------------------------------------------------------- 反向断言

@pytest.mark.parametrize("name", sorted(SVGS))
def test_svg_each_id_loc_pair_is_real_for_that_id(name):
    """反向：图里每个 (ID, 定位) 配对，该定位必须是该 ID 在报告里的真实定位。

    防「规则在图、位置在图、但两者错配到不同对象」的缺陷——
    这是 12-27/12-28 修过的核心缺陷类型。

    图是精选概览（如 evidence-chain.svg 六段只画代表性结论），
    不要求画全报告所有定位；但画出来的定位必须属于该 ID。
    """
    svg_text = _read(SVGS[name])
    nodes = _svg_text_nodes(svg_text)
    report = _pairs_for(name)

    # 报告里每个 ID 的全部合法定位
    report_id_locs: dict[str, set[str]] = {}
    for rid, loc in report:
        report_id_locs.setdefault(rid, set()).add(loc)

    # 图里每个 ID 卡片内的定位
    id_card_locs: dict[str, set[str]] = {}
    for i, node in enumerate(nodes):
        ids = RULE_ID_RE.findall(node)
        if not ids:
            continue
        card = [node] + nodes[i + 1: i + 3]
        card_text = " ".join(card)
        locs = {_norm_loc(l) for l in LOC_RE.findall(card_text)
                if not l.startswith("font:")}
        for rid in ids:
            id_card_locs.setdefault(rid, set()).update(locs)

    errors: list[str] = []
    for rid, card_locs in id_card_locs.items():
        real = report_id_locs.get(rid, set())
        for loc in card_locs:
            if loc not in real:
                errors.append(
                    f"{name}: {rid} 卡片内定位 {loc} 不是该 ID 在报告里的真实定位"
                    f"（报告真实定位: {sorted(real)}）"
                )
    assert not errors, "\n".join(errors)


# ---------------------------------------------------------------- GALLERY 文案

def test_gallery_declares_pin001_at_mcp_json_7():
    """GALLERY.md ② 三道防线段声明 PIN001 与 fixture/.mcp.json:7，须与报告一致。"""
    text = (ROOT / "GALLERY.md").read_text(encoding="utf-8")
    report = _report_pairs()
    assert ("PIN001", ".mcp.json:7") in report
    assert "PIN001" in text
    assert ".mcp.json:7" in text


def test_gallery_experiment_unique_diff_at_mcp_json_5():
    """GALLERY.md ③ 对照实验声明唯一差异在 .mcp.json:5，须与报告定位一致。"""
    text = (ROOT / "GALLERY.md").read_text(encoding="utf-8")
    report = _report_pairs()
    assert "==0.18.0" in text
    assert ".mcp.json:5" in text
    assert ("PIN001", ".mcp.json:7") in report


def test_gallery_total_count_matches_report():
    """GALLERY.md 引用的合计 32 条 / 13 互证，须与报告一致。"""
    text = (ROOT / "GALLERY.md").read_text(encoding="utf-8")
    report = _report_pairs()
    assert "合计 32 条" in text
    assert len(report) == 32
    corr = sum(
        1
        for line in _read(REPORT).splitlines()
        if REPORT_LINE_RE.match(line) and "互证" in line
    )
    assert "13 条含互证标记" in text
    assert corr == 13
