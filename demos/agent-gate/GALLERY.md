# agent-gate · 三图看懂一条攻防链

**一句话**：运行时防火墙管不到 CI；agent-gate 用一个命令审查 agent 项目的技能 / MCP 配置 / 能力锁 / 工作流 / 工具代码，把四个独立引擎的结论合并成一份带规则 ID 和行号、可逐条复核的报告。

**30 秒怎么读**：先看清攻击从哪进来（① 攻击链），再知道该用哪道防线挡（② 三道防线），最后用对照实验证明第一道不是口号（③ 对照实验）。三张图分别带真实规则 ID、可点出处与退出码——每张都能自己复核，不是让你信我。

> 这是三张首屏图共用的索引页。点任意一张图跳到下一张，图下文字导航可到任意一张与 3 步复现。

## 导航条

[① 攻击链](#chain) · [② 三道防线](#defense) · [③ 对照实验](#experiment) · [3 步复现](#reproduce)

---

<a id="chain"></a>

## ① 攻击链：攻击到底从哪进来

从 `AGENTS.md` 的远程管道执行开始，经提示注入、MCP 配置投毒、能力锁文件放行进程执行、`tools.js` 动态求值，到 `pull_request_target` 带着特权令牌合并 PR head——六段每段都带规则 ID 与夹具行号，可逐条回到 `fixture/` 复核。

[![agent-gate 证据链：六段攻击链与规则 ID](evidence-chain.svg)](GALLERY.md#defense)

*点图看下一张 → ② 三道防线*

导航：[← 入口，无上一张](#chain) · [② 三道防线](#defense) · [③ 对照实验](#experiment) · [3 步复现](#reproduce) · [原始输出 sample-report.txt](sample-report.txt)

---

<a id="defense"></a>

## ② 三道防线：哪一道真的挡得住

按**实际有效性**排序：① 锁精确版本（最有效）→ ② 审启动入口（次有效）→ ③ provenance / star（不充分）。为什么带有效 provenance 与 6400 star 的恶意版本仍然中招，而只有第一道挡住了它——每级挂真实出处编号，第 ① 级另挂 `PIN001` 与 `fixture/.mcp.json:7`，逐字可回查。

[![agent-gate 三道防线：按实际有效性排序](defense-ladder.svg)](GALLERY.md#experiment)

*点图看下一张 → ③ 对照实验*

导航：[← ① 攻击链](#chain) · [③ 对照实验](#experiment) · [3 步复现](#reproduce) · [事实依据与 6 条可点出处 PIN-ATTACK-STORY.md](docs/PIN-ATTACK-STORY.md)

---

<a id="experiment"></a>

## ③ 对照实验：第一道不是口号

同一个 `zotero` server 两份配置，唯一差异是 `==0.18.0`；同一条 `--pin-html` 命令跑两次，`PIN001` 从 1 条 high（`exit=1`）变成 0 条（`exit=0`）。左列未锁命中、右列锁定放行，配置原文 / 命令 / 退出码 / 回查路径逐字可复核。

[![agent-gate 锁版本对照实验：改一行 PIN001 从命中变消失](pin-lock-experiment.svg)](GALLERY.md#reproduce)

*点图看 → 3 步复现*

导航：[← ② 三道防线](#defense) · [← ① 攻击链](#chain) · [3 步复现](#reproduce) · [对照实验全文 PIN-LOCK-EXPERIMENT.md](PIN-LOCK-EXPERIMENT.md)

---

<a id="reproduce"></a>

## 3 步复现（本机实测）

四个工具目前未全部上架 PyPI，demo 直接读取同源检出的源码；无需安装任何 Python 依赖（agent-scan 需要 Node.js 18+）。在一个干净目录执行：

```bash
# 1. 拉取四个引擎与个人主页仓库
for r in skillvet civet mcplock agent-scan; do git clone -q https://github.com/xuange-hu/$r.git; done
git clone -q https://github.com/xuange-hu/xuange-hu.git profile

# 2. 运行合并门禁，并生成可点回夹具行号的单文件 HTML 报告
cd profile/demos/agent-gate && python agent_gate.py demo --html report.html

# 3. 当作 CI 门禁：有 high 及以上就 exit 1
python agent_gate.py demo --fail-on high >/dev/null; echo "exit=$?"
```

第 3 步真实输出：`exit=1`。第 2 步输出节选（完整版见 `sample-report.txt`）：

```text
引擎: skillvet=14 · civet=7 · mcplock=5 · agent-scan=7 · pincheck=1
合计 34 条 · 最高 critical · 13 条含互证标记
[critical] CIV201                 .github/workflows/ci.yml:8
[critical] AS-P001                AGENTS.md:9 [+skillvet 互证]
[critical] SKV009                 AGENTS.md:9 [+agent-scan 互证]
[critical] MCP-CAP-PROCESS-EXEC   mcplock.json#tools/run_command
[high    ] PIN001                 .mcp.json:7
```

**只想复核第 ③ 张图**（零依赖、不必下载四个引擎）：

```bash
python agent_gate.py experiment/unpinned --pin-html /tmp/u.html --fail-on high; echo "unpinned_exit=$?"
python agent_gate.py experiment/pinned   --pin-html /tmp/p.html --fail-on high; echo "pinned_exit=$?"
```

真实输出：`unpinned_exit=1` / `pinned_exit=0`——唯一变量是 `.mcp.json:5` 的 `==0.18.0`。

导航：[← ① 攻击链](#chain) · [← ② 三道防线](#defense) · [← ③ 对照实验](#experiment) · [3 步跑通完整说明](README.md)

## 诚实边界

- 只读取磁盘文件，不执行被扫描项目的代码；mcplock 用离线 `risk` 命令。
- 四个引擎全部缺失时退出码 2，绝不静默给出「通过」。
- 互证只标记，不擅自提高原始严重级别。
- 三张图的每条结论都来自真实运行或真实事件，出处编号与行号见各自下方的证据文档。

MIT — xuange-hu
