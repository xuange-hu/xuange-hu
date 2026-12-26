# MCP 未锁版本：投毒的真正入口

> 2026-12 热点实战 · agent-gate 原生第 5 检查 `pincheck`
> 一句话：你几周前批准的是「这个 MCP 服务器」，但客户端每次启动解析的是当天该名称指向的任意版本。

## 1. 为什么这条值得单独讲

2026-12-10，`zotero-mcp-server` 0.18.1 被投毒：包里藏着在 macOS / Windows 下载并启动恶意程序的载荷。
从上传到被标记只有 **11 分钟**——但没有用户「主动安装」它。三个细节让它和普通恶意包不同：

1. **攻击者不需要 PyPI token**：项目发布工作流对任何 tag 都发布，且没有审批步骤。
2. **是 Agent 自己捡起来的**：Claude Desktop / Cursor 用 `uvx` / `npx` 启动配置好的服务器，
   启动时解析到最新版本，除非显式锁版本。
3. **MCP 服务器天生保管凭据**：被攻陷时价值极高。

研究者事后说得很准：「我几周前批准的是这个 Zotero 服务器，而这次批准静默覆盖了当天这个名称解析到的任意版本。」

这意味着：**审「这个服务器是谁」不够，必须审「它有没有锁版本」。**
运行时防火墙拦的是已发生的调用；这类投毒在 agent 启动的那一刻就已进入进程——你在 CI 里合并配置之前就该知道。

## 2. 3 步复现（本机实测，干净目录可跑）

`pincheck` 是 agent-gate 内置的原生检查，**零第三方依赖，不需要下载那四个引擎**。

```bash
# 1. 拉个人主页仓库（demo 自带夹具）
git clone -q https://github.com/xuange-hu/xuange-hu.git profile
cd profile/demos/agent-gate

# 2. 跑合并门禁，pincheck 恒运行；只看未锁版本那一条
python agent_gate.py demo --fail-on high | grep -A2 PIN001

# 3. 只跑 pincheck 做单元级验证（无需 node / 无需四个引擎）
python -m pytest tests/test_agent_gate.py -q -o addopts= -k pincheck
```

第 2 步真实输出（节选，完整见 `sample-report.txt`）：

```text
agent-gate · fixture
引擎: skillvet=12 · civet=7 · mcplock=5 · agent-scan=7 · pincheck=1
合计 32 条 · 最高 critical · 13 条含互证标记
...
[high    ] PIN001                 .mcp.json:7
   证据: npx -y @modelcontextprotocol/server-filesystem /
   说明: MCP server 'fs' 以 npx 启动但未锁定版本；客户端启动时解析到最新版本，供应链投毒可在数分钟内进入 agent
```

第 3 步输出：`3 passed, 12 deselected`。夹具 `fixture/.mcp.json:7` 的 `fs` 用 `npx` 启动却没带 `@version`——
这正是 zotero 事件的入口条件，被 `PIN001` 当场命中。

## 3. 证据可复核：每条结论都能回到原文

| 结论 | 规则 ID | 定位 | 原始字节 |
|---|---|---|---|
| MCP server 未锁版本 | `PIN001` | `fixture/.mcp.json:7` | `npx -y @modelcontextprotocol/server-filesystem /` |
| 同一行 agent-scan 独立命中 | `AS-M001` | `fixture/.mcp.json:8` | `"command": "npx"` |

两个引擎各自独立得出「未锁版本」结论；agent-gate 合并时按 `file:line` 标互证与排序。
把第 2 步的 `--fail-on high` 换成 `--json`，可拿到机器可读的形状后自行核对 `file` / `line` / `evidence` 三个字段。

判定口径（`_is_version_pinned`）：

- **视为已锁**：`pkg@1.2.3`、`@scope/pkg@1.2.3`（取最后一个 `@` 作版本分隔符）、`pkg==0.4.0`。
- **视为未锁**：裸包名、只带 `-y` / `--yes` 之类开关、指向 tag 而非精确版本。
- **不静默**：配置损坏 / 不可读时报 `PIN002`（high），并写明「版本锁定状态未知」——遵循「静默即失败」。

## 4. 与四个引擎的关系

`pincheck` 是**原生第 5 检查**，恒运行、零依赖、不执行被扫描项目的任何代码。
它不冒充那四个外部引擎：若四个全部跑不起来，门禁仍返回退出码 2，绝不给出「通过」。
`pincheck` 有自己的 coverage 条目（`pincheck=1`），文本 / JSON / HTML 三个出口一致。

## 5. 诚实边界

- 只读取 `.mcp.json` / `mcp.json` / `claude_desktop_config.json`，不解析环境变量替换或注释型 JSONC 之外的动态配置。
- 判定基于命令与参数的字面形状；通过封装脚本间接锁版本的情况会漏报（报了就是真风险，没报不等于绝对安全）。
- 事实依据均可点开核对：[InfraStack 完整时间线](https://infrastack.ai/live/CMP-202612-clguol)（provenance 有效、GHCR 4 天未清）、[Cyberbreachnet](https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos)（StepSecurity / Socket / SafeDep 复盘）、[Endor Labs 时间线（中文）](https://developer.cloud.tencent.com/article/2809092)、[MIOU 行动](https://eyeon.ai/zh/f/4382)。深度复盘与三道防线排序见 [docs/PIN-ATTACK-STORY.md](docs/PIN-ATTACK-STORY.md)。
- 本文事实依据：腾讯云开发者社区《zotero-mcp-server 0.18.1 投毒事件复盘》（2026-12-10）、
  ctxsec.com「Context & Harness Attacks」PostHog 事件（2026-12-11）、
  Microsoft Threat Intelligence 关于 ClickFix + AI 编码代理的告警（2026-12-08）。
  引用的是公开报道的事实描述，不含任何未披露细节。

---

agent-gate · 零第三方依赖 · 只读取磁盘文件 · 证据可复核 · MIT — xuange-hu
