# PolyShield MCP — Zero-Dependency, Read-Only Polymarket Risk Server for AI Agents

> **100% Python 3.10+ Stdlib Only (Zero `pip` Runtime Dependencies) · 100% Read-Only Public GET · Zero Wallet Connect · Zero Private Keys · MIT Open Source**
>
> **纯 Python 3.10+ 标准库实现（零第三方依赖）· 100% 只读公开 GET · 不连钱包 · 不碰私钥 · 永久免费 MIT 开源**

**`polyshield-mcp`** is a standalone **Model Context Protocol (MCP)** stdio server that gives AI agents (**Claude Desktop, Cursor, Claude Code, Codex CLI, Antigravity**) deterministic, live Polymarket market-microstructure & UMA settlement risk checks before deploying LP capital or holding near expiry:

1. **Midnight UTC `<$1.00/Day` Forfeiture Cliff (`FORFEITED_LT_1USD`)**: Computes exact Polymarket quadratic LP scores $S(v,s)=((v-s)/v)^2$, two-sided $Q_{\min}$, and solves for exact `min_bankroll_for_1usd_daily` so agents never quote pools that silently forfeit to `$0.00` at `00:00 UTC`.
2. **`rewardsMinSize` Silent Assassin Drift (`MIN_SIZE_HIKE` / `POOL_CUT_30PCT` / `POOL_HALTED`)**: Detects pools that quietly hiked `rewardsMinSize` (dropping existing smaller resting bids to `scoring=false`), cut daily rewards by `>= 30%`, halted rewards (`-100%`), or tightened `rewardsMaxSpread`.
3. **UMA Resolution Rule & Metadata Traps (`STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF`)**: Catches hidden discrepancies between Gamma API's `endDate` metadata and the verbatim UMA resolution cutoff date (such as a **14-month / +429-day** gap), post-hoc `Clarification` / `Additional context` overrides, single-exchange sole-source candle rules (e.g., Binance 1m Low), and subjective `consensus of credible reporting` clauses.
4. **Zero-Latency Radar Overview**: Pulls compact live KPIs, top `[ANTI-007]` ultra-stable pools (`72h range <= 3.0c`), and top Silent Assassins directly from PolyShield Radar's public `feed.json`.

---

## Live Ecosystem & Alerts / 生态与实时监控

| Service | Description | Link |
|---|---|---|
| **PolyShield Live Web Terminal (Free)** | Zero-key browser bankroll calculator, Silent Assassin board & UMA wording trap leaderboard | https://polyshield-radar.mazhouyi0.workers.dev |
| **PolyShield CLI (`polyshield-check`)** | Standalone single-file terminal scanner & local baseline differ | https://github.com/mazhouyi0-hub/polyshield-check |
| **Free Daily Telegram Channel** | Daily Polymarket LP risk digest & `$1/day` cliff updates | https://t.me/PolyShieldRadar |
| **15-Min Auto Pro Alerts Bot** | Automated 15-minute `rewardsMinSize` hike, `>=30%` cut & `-100%` halt alerts | https://t.me/PolyShieldRadarAlertBot?start=pro |

---

## Quickstart / 快速开始

**Requirements:** Python `3.10+` only. Zero third-party runtime packages needed.

```bash
# Clone or download polyshield_mcp.py
git clone https://github.com/mazhouyi0-hub/polyshield-mcp.git
cd polyshield-mcp

# Verify offline protocol, allowlist security boundary & LP/UMA math
python polyshield_mcp.py --self-test

# Optional: install editable CLI console script (`polyshield-mcp`) with zero external deps
pip install --no-deps -e .
```

> **Proxy support:** `polyshield-mcp` automatically honors standard `HTTP_PROXY` / `HTTPS_PROXY` environment variables, or pass `--proxy http://127.0.0.1:7890` in `args`.

---

## Copy-Paste MCP Client Configurations / 一键接入各 AI 客户端

Replace `/path/to/polyshield-mcp/polyshield_mcp.py` with your local absolute path (or use `"command": "polyshield-mcp"` if installed via `pip install --no-deps -e .`).

### 1. Claude Desktop (`claude_desktop_config.json`)

```json
{
  "mcpServers": {
    "polyshield": {
      "command": "python",
      "args": ["-B", "/path/to/polyshield-mcp/polyshield_mcp.py"]
    }
  }
}
```

### 2. Cursor (`.cursor/mcp.json` or `~/.cursor/mcp.json`)

```json
{
  "mcpServers": {
    "polyshield": {
      "command": "python",
      "args": ["-B", "/path/to/polyshield-mcp/polyshield_mcp.py"]
    }
  }
}
```

### 3. Claude Code (`claude mcp add` or `.mcp.json`)

```bash
claude mcp add polyshield -- python -B /path/to/polyshield-mcp/polyshield_mcp.py
```

Or in project `.mcp.json`:

```json
{
  "mcpServers": {
    "polyshield": {
      "command": "python",
      "args": ["-B", "/path/to/polyshield-mcp/polyshield_mcp.py"]
    }
  }
}
```

### 4. Codex CLI (`~/.codex/config.toml`)

```toml
[mcp_servers.polyshield]
command = "python"
args = ["-B", "/path/to/polyshield-mcp/polyshield_mcp.py"]
```

### 5. Antigravity (`mcp_config.json`)

```json
{
  "mcpServers": {
    "polyshield": {
      "command": "python",
      "args": ["-B", "/path/to/polyshield-mcp/polyshield_mcp.py"]
    }
  }
}
```

---

## 5 Read-Only MCP Tools Reference / 5 大只读工具说明

| Tool Name | Parameters | What It Returns |
|---|---|---|
| `audit_lp_pool` | `slug_or_url: str`, `bankroll_usd: float = 500.0`, `utilization: float = 0.80` | Live Gamma + CLOB YES/NO orderbook audit: exact quadratic score $S(v,s)=((v-s)/v)^2$, two-sided $Q_{\min}$, `scoring_active`, `FORFEITED_LT_1USD` check, exact `min_bankroll_for_1usd_daily`, and `[ANTI-007]` `72h` price range (`<= 3.0c`). |
| `scan_top_lp_pools` | `bankroll_usd: float = 500.0`, `limit: int = 20`, `only_ultra_stable: bool = false` | Scans top live Polymarket reward pools for your bankroll, classifying every pool as `PASS`, `WARN_VOLATILE`, `FORFEITED_LT_1USD`, or `FAIL_MIN_SIZE`. |
| `audit_uma_resolution_risk` | `slug_or_url: str` | Audits verbatim UMA `description`, `resolutionSource`, Gamma `endDate`, and live CLOB bid/ask; detects `STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF`, `POST_HOC_CLARIFICATION_OVERRIDE`, `SINGLE_EXCHANGE_SOLE_SOURCE`, `AMBIGUOUS_CONSENSUS_REPORTING`, `FORMAL_COMPLETION_VS_ANNOUNCEMENT_TRAP`, and `MISSING_RESOLUTION_SOURCE`. |
| `check_silent_assassin_drift` | `baseline_path: str`, `save_current_path: str = ""`, `limit: int = 200` | Diffs live Polymarket reward catalog against a local baseline JSON (or creates one via `save_current_path`), catching `MIN_SIZE_HIKE`, `POOL_CUT_30PCT`, `POOL_HALTED` (`-100%`), and `MAX_SPREAD_TIGHTENED`. |
| `get_polyshield_live_snapshot` | *(none)* | Zero-latency compact snapshot from `https://polyshield-radar.mazhouyi0.workers.dev/feed.json`: global KPIs, top 10 ultra-stable pools, top 10 Silent Assassins, and top UMA resolution traps. |

---

## Real Live JSON-RPC Verification Output (`2026-12-06` UTC) / 真实实测输出

### Example 1: `audit_uma_resolution_risk` catching a 14.1-month Gamma `endDate` vs Verbatim UMA Rule Gap

```json
{
  "slug": "will-benjamin-netanyahu-be-the-next-prime-minister-of-israel",
  "risk_score": 100,
  "risk_tier": "CRITICAL",
  "risk_codes": [
    "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF",
    "AMBIGUOUS_CONSENSUS_REPORTING",
    "FORMAL_COMPLETION_VS_ANNOUNCEMENT_TRAP",
    "MISSING_RESOLUTION_SOURCE"
  ],
  "metadata": {
    "gamma_end_date": "2026-10-28T03:59:00Z",
    "days_to_gamma_end": -39.93,
    "latest_rule_cutoff_date": "2027-12-31",
    "metadata_vs_rule_gap_days": 429,
    "volume_24h_usd": 752952.17,
    "volume_total_usd": 39558385.9
  },
  "clob_snapshot": {
    "yes": {
      "best_bid": 0.052,
      "best_ask": 0.054,
      "mid": 0.053,
      "spread_cents": 0.2,
      "top3_bid_depth_usd": 209.24
    }
  },
  "findings": [
    {
      "code": "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF",
      "severity": "CRITICAL",
      "summary": "Gamma endDate (2026-10-28) is already 39.9d in the past, while verbatim UMA rule extends resolution cutoff to 2027-12-31 (+429d / ~14.1 months later). Do NOT treat Gamma endDate as market settlement cutoff.",
      "verbatim_clause": "If no such Prime Minister is sworn in by December 31, 2027, 11:59 PM ET, this market will resolve to “Other”."
    }
  ]
}
```

### Example 2: `get_polyshield_live_snapshot` KPIs (`edition_id: bfe8c8fd01850ccf`)

```json
{
  "feed_generated_at": "2026-12-06T23:15:51.179758+00:00",
  "kpis": {
    "reward_rows_scanned": 9500,
    "positive_pools_total": 8626,
    "silent_assassins_total": 2551,
    "halted_pools_total": 1918,
    "active_pool_cuts_total": 569,
    "min_size_hikes_total": 112,
    "ultra_stable_pools_total": 38,
    "markets_rule_audited": 144,
    "markets_rule_flagged": 93
  }
}
```

---

## Security & Privacy Boundary / 安全与隐私边界

- **Strict HTTPS Host Allowlist (including redirect verification):** Requests are hardcoded to `GET` only against:
  - `https://clob.polymarket.com`
  - `https://gamma-api.polymarket.com`
  - `https://polyshield-radar.mazhouyi0.workers.dev`
- **Zero Wallet / Zero Keys / Zero Execution:** Never imports wallet/signing libraries, never reads private keys or `.env` files, never signs transactions, and never submits orders.
- **Strict MCP Stdio Hygiene:** Emits newline-delimited JSON-RPC 2.0 on `stdout` only; never prints debug logs or warnings to `stdout`.
- **Single-File Auditability:** The entire server lives in `polyshield_mcp.py` using Python 3.10+ standard library only.

## Running Offline Tests / 运行离线单元测试

```bash
python -B -m pytest -v -p no:cacheprovider tests/test_polyshield_mcp.py
```

## Disclaimer / 免责声明

Informational market-microstructure and resolution-wording telemetry only. Not financial, legal, or investment advice. Contact: `@mzhuy71431` / `mazhouyi0-hub`.

## License

MIT License — see [LICENSE](LICENSE).
