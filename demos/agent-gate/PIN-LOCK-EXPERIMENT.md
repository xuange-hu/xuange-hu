# 锁版本有效性对照实验：同一 server，只改一行，PIN001 从命中变消失

**一句话：把 MCP 配置里 `uvx zotero-mcp-server` 改成 `uvx zotero-mcp-server==0.18.0`，同一条门禁命令从 `exit=1`（拦住）变成 `exit=0`（放行）——这不是理论建议，是同一工具两次真实扫描的对照结果。**

## 为什么这个实验重要

2026-12-10 的 `zotero-mcp-server` 0.18.1 投毒事件里，恶意版本带**有效 provenance attestation** 和 6400 star，仍从项目自己的发布工作流进入了 PyPI、MCP Registry 与 GHCR。CSA Labs 12-15 的研究结论是：构建来源证明「从哪来」，不能证明「这次源码改动被授权」；真正挡住这次攻击的，是把客户端启动配置锁定到精确版本或 digest。[出处 6](docs/PIN-ATTACK-STORY.md)

本实验把那句结论压缩成可复核的两列：同一份 server 配置、同一条命令、唯一变量是版本约束。

## 3 步复现（本机实测）

在本仓库 `demos/agent-gate/` 目录执行（零依赖，不需要四个上游引擎，不需要联网）：

```bash
# 1. 未锁版本：复现 zotero 事件里的启动入口
python agent_gate.py experiment/unpinned --pin-html experiment/unpinned-report.html --fail-on high; echo "unpinned_exit=$?"

# 2. 只改一处：给同一 server 加 ==0.18.0（事件中最后一个已知干净版本）
python agent_gate.py experiment/pinned --pin-html experiment/pinned-report.html --fail-on high; echo "pinned_exit=$?"

# 3. 逐字回查配置原文（两份文件只有第 5 行不同）
grep -n zotero experiment/unpinned/.mcp.json experiment/pinned/.mcp.json
```

真实输出（Windows，Python 3.13）：

```text
agent-gate: 未锁版本专注报告已写入 experiment\unpinned-report.html（1 条 pincheck 结论）
unpinned_exit=1
agent-gate: 未锁版本专注报告已写入 experiment\pinned-report.html（0 条 pincheck 结论）
pinned_exit=0

$ grep -n zotero experiment/unpinned/.mcp.json experiment/pinned/.mcp.json
experiment/unpinned/.mcp.json:3:    "zotero": {
experiment/unpinned/.mcp.json:5:      "args": ["zotero-mcp-server", "serve"]
experiment/pinned/.mcp.json:3:    "zotero": {
experiment/pinned/.mcp.json:5:      "args": ["zotero-mcp-server==0.18.0", "serve"]
```

## 对照结果

| | 未锁：`experiment/unpinned/.mcp.json:3` | 已锁：`experiment/pinned/.mcp.json:3` |
|---|---|---|
| 配置原文 | `uvx zotero-mcp-server serve` | `uvx zotero-mcp-server==0.18.0 serve` |
| 唯一变量 | 无版本约束 | 精确版本 `==0.18.0` |
| `PIN001` 结论 | **1 条 high** | **0 条** |
| 证据原文 | `uvx zotero-mcp-server serve` | — |
| `--fail-on high` 退出码 | **1（拦下）** | **0（放行）** |
| 客户端启动时 | 解析 latest，投毒窗口内自动拉取恶意版本 | 只解析到 0.18.0 |

两条结论的原始结构（由 `scan_unpinned_mcp()` 对上面两份目录直接得出）：

```text
unpinned [{'source': 'pincheck', 'rule': 'PIN001', 'severity': 'high',
           'file': '.mcp.json', 'line': 3,
           'evidence': 'uvx zotero-mcp-server serve',
           'message': "MCP server 'zotero' 以 uvx 启动但未锁定版本；客户端启动时解析到最新版本，供应链投毒可在数分钟内进入 agent"}]
pinned []
```

`file:line` 可直接回查：`experiment/unpinned/.mcp.json:3` 就是 `"zotero"` 这个 server 键所在行；第 5 行的 `args` 是唯一差异。生成的 `experiment/unpinned-report.html` / `experiment/pinned-report.html` 是真实运行产物，不是手写页面。

## 诚实边界

1. **锁版本防的是「名字静默移动」，不是「已锁版本本身可信」。** 如果 0.18.0 后来被证实恶意，仍需轮换凭据；本实验只证明启动解析不再漂移到 latest。
2. **digest 比版本号更强。** `uvx`/`npx` 客户端配置通常只支持版本约束；能指定 digest 时应优先用 digest。
3. **这是静态证据，不执行任何命令。** `pincheck` 只读 JSON，不安装、不联网、不启动 server——实验复现的是「配置会不会解析到最新版」，不是实际投毒过程。
4. **覆盖面有限。** 规则只认 `npx`/`uvx`/`uv`/`npm exec`/`dnx`/`dlx` 启动器；Python/Node 项目依赖锁文件不属于 `PIN001`。
5. **锁定不等于审查。** 它把不确定性变成确定性，让后来的扫描与审批有固定对象；仍需配合 [三道防线](defense-ladder.svg) 的第 ② 级审启动入口。

## 与已有资产的关系

本实验是 [pincheck.html](pincheck.html) 单页图证的「反事实对照」：前者展示一行未锁配置如何成为入口，这里用同一工具证明改一行就能关掉这个入口。三道防线排序不变，第 ① 级新增一条可复核脚注。
