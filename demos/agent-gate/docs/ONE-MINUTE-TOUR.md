# agent-gate — A 60-Second Tour

**One sentence:** An unpinned MCP server hijacked a trusted, 6,400-star project in 11 minutes; `agent-gate` catches that entry point — and five other agent-supply-chain attack classes — **in CI before merge**, with rule IDs and `file:line` evidence you can verify yourself, not trust.

**Why now:** Verno Index tracks 568 public-PoC critical/high vulnerabilities in AI agents and MCP servers (updated 2026-12-21); vibevulns lists 550 advisories across 125 AI tools with 36 added in one week, including `lighter-points-mcp` 1.0.0–1.0.1 (MAL-2026-22079), a PyPI package posing as a read-only MCP server while dropping a Windows DLL. Runtime firewalls see a call *after* the agent starts. A CI gate sees the config line *before* it ships.

**30-second overview → 3-step proof:** open the [single-page English Quick Proof card](QUICK-PROOF.html) — the same claim, commands and verbatim real outputs with clickable `file:line` links, in one self-contained HTML file. On GitHub, `.html` is displayed as source: click **Raw → download** and open it locally to see the rendered card (zero external resources).

## The pictures (30 seconds)

- **[The whole story in one image (English)](../tour-en.svg)** — six attack stages → three defenses → a controlled experiment → 3-step reproduction, all tied to real rule IDs and line numbers. Click the image to stay on this page; the [Chinese overview](../tour.svg) and [full-size diagram gallery](../GALLERY.md) are one click away.
- **[① Attack chain](../evidence-chain.svg)** — `AGENTS.md:9` remote pipe → prompt injection → `.mcp.json` poisoning → `mcplock.json#tools/run_command` → `tools.js:8` dynamic eval → `pull_request_target` privilege escalation; every stage carries its rule ID and fixture line.
- **[② Three defenses](../defense-ladder.svg)** — ranked by what actually stopped the `zotero-mcp-server` 0.18.1 hijack: pin exact version > audit startup entry > provenance/stars (insufficient, despite valid attestation).
- **[③ Controlled experiment](../pin-lock-experiment.svg)** — same `zotero` server, two configs, one variable (`==0.18.0`), same command: `PIN001` goes from 1 high finding (`exit=1`) to 0 (`exit=0`).

## 3 steps to verify it (clean directory, no Python packages to install)

```bash
# 1. Clone the four independent engines + this demo
for r in skillvet civet mcplock agent-scan; do git clone -q https://github.com/xuange-hu/$r.git; done
git clone -q https://github.com/xuange-hu/xuange-hu.git profile

# 2. Run the merged gate and generate a self-contained HTML report
cd profile/demos/agent-gate && python agent_gate.py demo --html report.html

# 3. Use it as a CI gate: any high+ finding exits 1
python agent_gate.py demo --fail-on high >/dev/null; echo "exit=$?"
```

Real output from step 2 (excerpt; full text in [sample-report.txt](../sample-report.txt)):

```text
引擎: skillvet=12 · civet=7 · mcplock=5 · agent-scan=7 · pincheck=1
合计 32 条 · 最高 critical · 13 条含互证标记
[critical] CIV201                 .github/workflows/ci.yml:8
[critical] AS-P001                AGENTS.md:9 [+skillvet 互证]
[critical] SKV009                 AGENTS.md:9 [+agent-scan 互证]
[critical] MCP-CAP-PROCESS-EXEC   mcplock.json#tools/run_command
[high    ] PIN001                 .mcp.json:7
   证据: npx -y @modelcontextprotocol/server-filesystem /
```

Step 3 prints `exit=1`. To reproduce only the version-pinning experiment (zero dependencies, no need for the four engines):

```bash
python agent_gate.py experiment/unpinned --pin-html /tmp/u.html --fail-on high; echo "unpinned_exit=$?"
python agent_gate.py experiment/pinned   --pin-html /tmp/p.html --fail-on high; echo "pinned_exit=$?"
```

Real output: `unpinned_exit=1` / `pinned_exit=0`. The only difference is `==0.18.0` on `.mcp.json:5`. See [PIN-LOCK-EXPERIMENT.md](../PIN-LOCK-EXPERIMENT.md).

## Honest boundaries

- Read-only on disk: it never executes the scanned project's code; `mcplock` uses its offline `risk` command.
- If all four engines are missing, it exits `2` — never a silent "passed". Partial coverage is reported explicitly.
- Corroboration is a label, not a severity bump; upstream rules stay independent.
- Output is capped (40 findings by default) and prints how many were suppressed. `agent-scan` needs Node.js 18+; `pincheck` needs nothing.

## Sources (the incident behind the claim)

1. [InfraStack — zotero-mcp compromise CMP-202612-clguol](https://infrastack.ai/live/CMP-202612-clguol) — full timeline, provenance attestation, GHCR re-check.
2. [Cyberbreachnet — Official Zotero MCP Server Release Hijacked](https://cyberbreachnet.com/news/official-zotero-mcp-server-release-hijacked-to-deliver-malware-for-windows-and-macos) — 43k downloads, ~6,400 stars, StepSecurity/Socket/SafeDep summaries.
3. [Tencent Cloud Developer Community — zotero-mcp-server 0.18.1 retrospective](https://developer.cloud.tencent.com/article/2809092) — Endor Labs timeline, 11-minute window.
4. [eyeon.ai — AWS MadPot: AI-targeted attacks up 800%](https://eyeon.ai/zh/f/4381) — 348 ms tool selection, 94 steps in 12.7 minutes, tool-description poisoning.
5. [eyeon.ai — Operation MIOU: trojanized MCP servers on GitHub](https://eyeon.ai/zh/f/4382) — search poisoning rank, fake engagement accounts, bot commits.
6. [CSA Labs — Provenance Isn't Integrity (2026-12-15)](https://labs.cloudsecurityalliance.org/research/csa-research-note-zotero-mcp-server-release-hijack-20261215) — basis for the defense ranking; PyPI removal ~4 h, GHCR floating tags longer.

Threat-index context: [Verno Index](https://vernolabs.ai/verno-index) · [vibevulns](https://vibevulns.com/?type=ops). Full Chinese narrative: [PIN-ATTACK-STORY.md](PIN-ATTACK-STORY.md) · [GALLERY.md](../GALLERY.md) · [README](../README.md).

MIT — xuange-hu
