# 为什么 provenance 是有效的，机器还是中招了

> **一句话：一次带着「有效 PyPI provenance attestation」的投毒，在 11 分钟内越过了所有信任信号——唯一能挡住它的，是配置里那个被你省略的版本号。**

**30 秒速览**：2026-12-10，社区 MCP 服务器 `zotero-mcp-server` 的 0.18.1 版本被投毒。它不需要你安装，不需要你批准新版本，也不需要攻击者拿到 PyPI token——只要你的 Claude Desktop / Cursor 用 `uvx zotero-mcp-server` 启动它，客户端就会自动解析到那个「当天指向的任意版本」。11 分钟后安全厂商标记了它，但启动过它的 Agent 环境已经执行过载荷。事后可查的出处在本文末尾逐条给出，每条都能点开。

这是 [agent-gate](../README.md) 原生第 5 检查 `pincheck` 存在的原因：**审「这个服务器是谁」不够，必须审「它有没有锁版本」——而且这件事必须在代码合并进仓库之前就知道，不是等运行时防火墙拦一次调用。**

---

## 1. 事件时间线（每条可点开核对）

以下时间均为 UTC，来自公开披露；链接指向原始报道，不转述为「据某博主说」。

| 时间 | 发生了什么 | 出处 |
|---|---|---|
| 12-09 22:56 | 0.18.0 发布，最后一个干净版本 | [InfraStack CMP-202612-clguol](https://infrastack.ai/live/CMP-202612-clguol) |
| 12-10 17:06 | 0.18.1 由维护者 GitHub 身份推 tag 构建并发布到 PyPI、官方 MCP Registry 与 GHCR；**带有效 PyPI provenance attestation**；无签名 commit，无 PR | [InfraStack](https://infrastack.ai/live/CMP-202612-clguol) · [Cyberbreachnet](https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos) |
| 12-10 17:18 | Endor Labs 标记为恶意，距上传仅 **11 分钟** | [腾讯云开发者社区（Endor Labs 时间线）](https://developer.cloud.tencent.com/article/2809092) |
| 12-10 21:04 | 同一分支再发 0.18.2，同样带载荷；PyPI 以 token 无权限为由拒绝（403），GHCR 收下了 | [InfraStack](https://infrastack.ai/live/CMP-202612-clguol) |
| 12-11 03:43–03:46 | 维护者确认账号被入侵，删 tag、移除载荷、重建镜像，点名 0.18.0 为最后可信版本 | [InfraStack](https://infrastack.ai/live/CMP-202612-clguol) |
| 12-11 09:50 | PyPI 完成隔离；MCP Registry 硬删除 0.18.1 | [腾讯云开发者社区](https://developer.cloud.tencent.com/article/2809092) |
| **12-14 21:30** | **GHCR 的 `latest` / `main` / `0.18` / `0.18.1` / `0` 仍指向恶意构建，距清理声明近 4 天** | [InfraStack](https://infrastack.ai/live/CMP-202612-clguol) |

事件前 30 天该包约 **43,000 次下载**，GitHub 上约 **6,400 star**。[来源](https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos)

---

## 2. 三个反直觉的事实

### 事实一：provenance 有效，不等于代码干净

这是本次事件最值得记住的一点。0.18.1 的 PyPI provenance attestation **是有效的**——它诚实地证明了「这个包由该项目的发布工作流在何时、从哪个 commit 构建」。攻击者在 11 分钟窗口里发的是一个**合法签名、合法来源**的包。

原因在发布工作流：项目对**任何 tag** 都自动发布，没有审批步骤。谁控制了维护者的 GitHub 身份，谁就控制了发布。[InfraStack](https://infrastack.ai/live/CMP-202612-clguol) 记录了这个因果链。

> **结论**：provenance 回答的是「从哪来」，不是「能不能信」。把它当成安全背书，等于把门禁建在攻击者能控制的凭证上。

### 事实二：star 数和提交历史，在 AI 工具信任上毫无价值

同期披露的 MIOU 行动给出了量化证据：GitHub 搜索投毒中，一个恶意 MCP 仓库在 54 个真实查询里有 **18 个排第一**；1,319 个交互账户中 **1,222 个疑似刷量**；26,511 次提交里 **26,407 次由机器人写出**。攻击在 Agent 调用任何工具**之前**就在服务器启动时执行。[eyeon.ai / Apiiro MIOU](https://eyeon.ai/zh/f/4382)

这也是为什么本文讲的是**可点开的出处和逐字证据**，而不是「这个工具多少 star」。信任来自你能自己复核，不来自别人点了赞——这条同样适用于本文所介绍的 agent-gate 自身。

### 事实三：删掉 tag ≠ 清除制品

维护者在 12-11 03:43 声明删除了 tag、移除了载荷、重建了镜像。但 InfraStack 在 12-14 21:30 复查时，GHCR 五个标签仍指向恶意构建。[InfraStack](https://infrastack.ai/live/CMP-202612-clguol)

> **结论**：应急响应里「已清理」和「可验证已清理」是两件事。这和 agent-gate 的设计原则同源——**静默即失败**：没证据的通过不算通过。

### 补充：对手是机器速度

AWS MadPot 蜜罐 12 个月回顾（2026-12-03）记录：攻击者在暴露的 MCP 传感器上读取工具列表后，约 **348 毫秒**选定工具窃取诱饵凭据，约 10 秒内验证，并在 **12.7 分钟内完成 94 步操作**的入侵；同时观测到在 MCP 服务器工具描述里植入隐藏指令的投毒手法。[eyeon.ai / AWS MadPot](https://eyeon.ai/zh/f/4381)

人肉审查追不上这个速度。**在合并前把配置变成确定性证据**，比在运行时指望人发现异常更现实。

---

## 3. 三道防线（按实际有效性排序）

| 优先级 | 防线 | 能挡住什么 | 挡不住什么 |
|---|---|---|---|
| **① 最有效** | **把 MCP server 锁到精确版本**（`uvx tool@0.18.0` / `npx @scope/server@1.2.3`） | 本次事件的**全部**入口：自动解析 latest、tag 被劫持、恶意版本上架 | 已锁版本本身后来被证实恶意（需轮换）；封装脚本内二次解析 |
| ② 次有效 | 审查**启动入口**：装饰器起后台线程、`main()` 里 pip 安装、11–22 MB 的 `embed.pkg` / `dist.pkg`、非厂商发布者 | MIOU 那类「工具调用前就执行」的载荷 | 合法作者账号被攻陷后的签名发布（本次事件） |
| ③ 不充分 | provenance attestation / star 数 / 提交历史 | 证明来源链条、发现明显的匿名发布 | 合法身份被盗、刷星、机器人提交——本次事件全部绕过 |

**一句话记忆**：provenance 是身份证，不是体检报告；锁版本才是把「今天解析到什么」变成确定的。

这三级的排序不是主观判断：云安全联盟（CSA）在 12-15 的研究笔记中逐条给出同一结论——精确版本 pin 与不可变 digest 是消费侧唯一可靠防线；冷却期与早期检测 feeds 只能压窄窗口；「verified」attestation 不应作为自动放行依据。[出处 6](#7-出处均可点击核对) 本节也做成一张可嵌入 README 的单文件图：`defense-ladder.svg`，每级挂上述出处编号，第 ① 级另挂 `PIN001` 与 `fixture/.mcp.json:7` 定位，逐字可回查。

---

## 4. 把这件事变成 CI 里的一条证据

agent-gate 的 `pincheck` 是内置第 5 检查，**零第三方依赖**，不执行被扫描项目的任何代码。它不冒充另外四个引擎：四个引擎都跑不起来时门禁仍返回退出码 2，不给「通过」。

同一行可以被两个独立引擎各自命中，合并报告会标出互证：

| 结论 | 规则 ID | 定位 | 原始字节 |
|---|---|---|---|
| MCP server 未锁版本 | `PIN001` | `fixture/.mcp.json:7` | `npx -y @modelcontextprotocol/server-filesystem /` |
| 同一配置的 `command` 字段 | `AS-M001` | `fixture/.mcp.json:8` | `"command": "npx"` |

判定口径（`_is_version_pinned`）：

- **视为已锁**：`pkg@1.2.3`、`@scope/pkg@1.2.3`（取**最后一个** `@` 当版本分隔符，`@scope` 里的第一个不算）、`pkg==0.4.0`。
- **视为未锁**：裸包名、只带 `-y` / `--yes` 等开关、指向 tag 而非精确版本。
- **不静默**：配置损坏或不可读时报 `PIN002`（high），写明「版本锁定状态未知」。

`pincheck.html` 是本检查的**单页图证**：把 `.mcp.json:7` 那行未锁的 `npx` 高亮，右侧是「名字 → latest → 投毒 → 凭据」四步链，点证据卡跳回配置原文。它由真实扫描 `--pin-html` 生成，不是手写静态页；事实依据在页面底部以可点击链接列出。

---

## 5. 3 步复现（干净目录实测）

```bash
# 1. 只需主页仓（pincheck 零依赖，不必下载四个引擎）
git clone -q https://github.com/xuange-hu/xuange-hu.git profile
cd profile/demos/agent-gate

# 2. 生成单页图证；夹具里的未锁 npx 会被当场命中
python agent_gate.py demo --pin-html pincheck.html --fail-on high; echo "exit=$?"

# 3. 深入复盘与出处：本文 docs/PIN-ATTACK-STORY.md；回归验证：
python -m pytest tests/test_agent_gate.py -q -o addopts= -k "pin_html or story"
```

第 2 步真实输出（`--pin-html` 只写单页、不打印逐条文本）：

```text
agent-gate: 未锁版本专注报告已写入 pincheck.html（1 条 pincheck 结论）
```

`exit=1`：存在 high 及以上结论，门禁拒绝合并。逐条证据请打开生成的 `pincheck.html`（点证据卡回到 `.mcp.json:7`），或另跑 `python agent_gate.py demo --fail-on high | grep -A2 PIN001`——真实片段见 `../sample-report.txt`：

```text
[high    ] PIN001                 .mcp.json:7
   证据: npx -y @modelcontextprotocol/server-filesystem /
```

---

## 6. 诚实边界

- `pincheck` 只读取 `.mcp.json` / `mcp.json` / `claude_desktop_config.json`，不解析环境变量替换等动态配置。
- 判定基于命令与参数的**字面形状**；经封装脚本间接锁版本会漏报。**报了就是真风险，没报不等于绝对安全。**
- 本文只引用公开披露的事实与结论，不提供任何载荷、投放地址或攻击代码；提及的域名仅作为 IOC 出现在来源报道中，此处不复述。
- 已锁版本若本身后来被证实恶意，仍需人工轮换——工具检查的是**确定性**，不是**信誉**。

---

## 7. 出处（均可点击核对）

1. [InfraStack — zotero-mcp compromise: CMP-202612-clguol](https://infrastack.ai/live/CMP-202612-clguol) — 完整时间线、provenance attestation、GHCR 复查。
2. [Cyberbreachnet — Official Zotero MCP Server Release Hijacked](https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos) — 下载量、star 数、StepSecurity / Socket / SafeDep 分析汇总。
3. [腾讯云开发者社区 — zotero-mcp-server 0.18.1 投毒事件复盘](https://developer.cloud.tencent.com/article/2809092) — Endor Labs 时间线与 11 分钟窗口。
4. [eyeon.ai — AWS MadPot：AI 定向攻击激增 800%](https://eyeon.ai/zh/f/4381) — 348ms 选工具、12.7 分钟 94 步、工具描述投毒。
5. [eyeon.ai — MIOU 行动：GitHub 上被木马化的 MCP 服务器](https://eyeon.ai/zh/f/4382) — 搜索投毒排名、刷量账户与机器人提交量化数据。
6. [Cloud Security Alliance Labs — Provenance Isn't Integrity: The zotero-mcp-server Release Hijack（2026-12-15）](https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215) — 第 3 节三道防线排序的直接依据：精确 pin / digest、冷却期 + 早期检测、attestation 不作为自动放行；PyPI 移除约 4 小时、GHCR 浮动标签更久。

> 信任来自可复核，不是来自被信任。把这五条链接点开，自己判断本文有没有说错。
