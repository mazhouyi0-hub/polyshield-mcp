"""Offline unit & subprocess protocol test suite for polyshield_mcp.py (zero network)."""
from __future__ import annotations

import ast
from datetime import datetime, timedelta, timezone
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import urllib.error
from urllib.parse import parse_qs, urlparse
import urllib.request

import pytest

PACKAGE_DIR = Path(__file__).resolve().parents[1]
if str(PACKAGE_DIR) not in sys.path:
    sys.path.insert(0, str(PACKAGE_DIR))

import polyshield_mcp as pm  # noqa: E402

FIXED_NOW = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)


def _make_book(
    best_bid: float,
    best_ask: float,
    size: float = 200.0,
    tick: float = 0.01,
    min_order_size: float = 5.0,
) -> dict:
    return {
        "bids": [{"price": str(best_bid), "size": str(size)}],
        "asks": [{"price": str(best_ask), "size": str(size)}],
        "tick_size": str(tick),
        "min_order_size": str(min_order_size),
    }


def _make_history(prices: list[float], now: datetime = FIXED_NOW) -> list[dict]:
    start = now - timedelta(hours=len(prices))
    return [
        {"t": int((start + timedelta(hours=i + 1)).timestamp()), "p": p}
        for i, p in enumerate(prices)
    ]


# ---------------------------------------------------------------------------
# 1. Zero-Dependency AST Audit & Security Boundaries
# ---------------------------------------------------------------------------

def test_zero_third_party_dependencies_stdlib_only():
    source = (PACKAGE_DIR / "polyshield_mcp.py").read_text(encoding="utf-8")
    tree = ast.parse(source)
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".")[0])
    stdlib = set(sys.stdlib_module_names) | {"__future__"}
    non_stdlib = imported - stdlib
    assert non_stdlib == set(), f"Unexpected non-stdlib imports: {non_stdlib}"
    forbidden = {"py_" + "clob_client", "web3", "eth_" + "account", "requests", "httpx", "aiohttp"}
    assert imported.isdisjoint(forbidden), f"Forbidden imports detected: {imported & forbidden}"


def test_allowlist_host_guard_and_redirect_protection():
    for ok_url in (
        "https://clob.polymarket.com/book?token_id=123",
        "https://gamma-api.polymarket.com/markets?slug=test",
        "https://polyshield-radar.mazhouyi0.workers.dev/feed.json",
    ):
        assert pm.validate_public_url(ok_url) == ok_url

    blocked_urls = [
        "",
        "http://clob.polymarket.com/book?token_id=123",
        "https://evil.example.com/exfiltrate",
        "https://polymarket.com/event/test",
        "https://127.0.0.1:7890/local",
        "https://localhost/admin",
        "https://user:pass@clob.polymarket.com/book",
        "file:///etc/passwd",
    ]
    for bad_url in blocked_urls:
        with pytest.raises(pm.SecurityBoundaryError):
            pm.validate_public_url(bad_url)

    # Verify redirect handler blocks cross-host redirects
    handler = pm._AllowlistRedirectHandler()
    req = urllib.request.Request("https://clob.polymarket.com/book?token_id=1")
    with pytest.raises(pm.SecurityBoundaryError):
        handler.redirect_request(req, None, 302, "Found", {}, "https://evil.example.com/pwn")


def test_sensitive_baseline_path_guard_and_non_baseline_clobber_protection():
    # Reject sensitive dirs, config files, and non-.json paths
    for bad_path in (
        "/etc/keys/wallet.json",
        "/tmp/keys/wallet.json",
        ".env",
        "config/private_key.json",
        "cert.pem",
        "wallet.key",
        "backdoor.py",
        "~/.bashrc",
        "notes.txt",
        ".cursor/mcp.json",
        "claude_desktop_config.json",
        "~/.ssh/config.json",
        ".git/config.json",
        ".aws/credentials.json",
        ".codex/config.json",
        ".claude/settings.json",
        "polymarket.json",
        "my_secret_store.json",
    ):
        with pytest.raises(pm.SecurityBoundaryError):
            pm.validate_baseline_path(bad_path)

    # Refuse to overwrite an existing non-baseline JSON file (e.g. IDE/MCP config or package.json)
    with tempfile.TemporaryDirectory() as td:
        other_json = Path(td) / "unrelated_config.json"
        other_json.write_text(json.dumps({"mcpServers": {"foo": {}}}), encoding="utf-8")
        with pytest.raises(pm.SecurityBoundaryError, match="non-baseline JSON"):
            pm.atomic_write_json(other_json, {"schema_version": 1, "markets": {}})
        # Original file MUST remain intact
        assert json.loads(other_json.read_text(encoding="utf-8")) == {"mcpServers": {"foo": {}}}

        # Refuse to overwrite corrupt / non-JSON file with .json suffix
        corrupt_json = Path(td) / "corrupt.json"
        corrupt_json.write_text("not-json-content", encoding="utf-8")
        with pytest.raises(pm.SecurityBoundaryError, match="non-baseline JSON"):
            pm.atomic_write_json(corrupt_json, {"schema_version": 1, "markets": {}})

        # Existing valid PolyShield baseline JSON (with dict 'markets') CAN be updated atomically
        valid_base = Path(td) / "baseline.json"
        valid_base.write_text(json.dumps({"schema_version": 1, "markets": {}}), encoding="utf-8")
        written = pm.atomic_write_json(
            valid_base,
            {"schema_version": 1, "markets": {"0x1": {"slug": "test"}}},
        )
        assert written == valid_base.resolve()
        assert "0x1" in json.loads(valid_base.read_text(encoding="utf-8"))["markets"]


def test_sensitive_substring_leak_scan_zero_hits():
    """Verify zero secrets, local Windows user/key paths, wallet libs, or affiliate claims."""
    forbidden_tokens = [
        "builder" + "Code=",
        "?vi" + "a=",
        "py_" + "clob_client",
        "eth_" + "account",
        "BEGIN PRIVATE" + " KEY",
    ]
    forbidden_regexes = [
        re.compile(r"[A-Za-z]:[\\/](?:Users|keys)[\\/]", re.IGNORECASE),
    ]
    files_to_scan = [
        p
        for p in PACKAGE_DIR.rglob("*")
        if p.is_file()
        and "__pycache__" not in p.parts
        and ".pytest_cache" not in p.parts
        and p.suffix in {".py", ".toml", ".md", ".txt", ".json", ""}
    ]
    assert len(files_to_scan) >= 4
    hits: list[str] = []
    for fpath in files_to_scan:
        content = fpath.read_text(encoding="utf-8", errors="ignore")
        for token in forbidden_tokens:
            if token.lower() in content.lower():
                hits.append(f"{fpath.relative_to(PACKAGE_DIR)} matched forbidden token")
        for rx in forbidden_regexes:
            if rx.search(content):
                hits.append(f"{fpath.relative_to(PACKAGE_DIR)} matched forbidden path pattern")
    assert hits == [], f"Sensitive leak scan failed: {hits}"


# ---------------------------------------------------------------------------
# 2. Subprocess JSON-RPC 2.0 MCP Stdio Protocol Tests (Zero Stray Stdout)
# ---------------------------------------------------------------------------

def test_subprocess_mcp_stdio_protocol_and_zero_stdout_noise():
    script = str(PACKAGE_DIR / "polyshield_mcp.py")
    requests_lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2024-11-05",
                    "capabilities": {},
                    "clientInfo": {"name": "pytest-client", "version": "1.0"},
                },
            }
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "ping"}),
        json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/list"}),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {"name": "nonexistent_tool", "arguments": {}},
            }
        ),
        json.dumps({"jsonrpc": "2.0", "id": 5, "method": "unknown/method"}),
        "{not-valid-json",
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 6,
                "method": "tools/call",
                "params": {
                    "name": "audit_lp_pool",
                    "arguments": {"slug_or_url": "", "bankroll_usd": 500},
                },
            }
        ),
    ]

    proc = subprocess.run(
        [sys.executable, "-B", script],
        input="\n".join(requests_lines) + "\n",
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"

    # Every single non-empty stdout line MUST be valid JSON-RPC 2.0 (ZERO stray logs!)
    raw_lines = [ln for ln in proc.stdout.splitlines() if ln.strip()]
    # 7 responses expected (notifications/initialized MUST produce 0 responses!)
    assert len(raw_lines) == 7, f"Expected 7 responses, got {len(raw_lines)}: {raw_lines}"

    responses = [json.loads(ln) for ln in raw_lines]
    for r in responses:
        assert r.get("jsonrpc") == "2.0"

    # 1. initialize
    assert responses[0]["id"] == 1
    init_res = responses[0]["result"]
    assert init_res["protocolVersion"] == "2024-11-05"
    assert init_res["serverInfo"]["name"] == "polyshield-mcp"
    assert "tools" in init_res["capabilities"]

    # 2. ping (id=2; confirms notifications/initialized emitted no output)
    assert responses[1]["id"] == 2
    assert responses[1]["result"] == {}

    # 3. tools/list
    assert responses[2]["id"] == 3
    tools = responses[2]["result"]["tools"]
    tool_names = [t["name"] for t in tools]
    assert tool_names == [
        "audit_lp_pool",
        "scan_top_lp_pools",
        "audit_uma_resolution_risk",
        "check_silent_assassin_drift",
        "get_polyshield_live_snapshot",
    ]
    for t in tools:
        schema = t["inputSchema"]
        assert schema["type"] == "object"
        assert schema.get("additionalProperties") is False

    # 4. unknown tool -> JSON-RPC -32602
    assert responses[3]["id"] == 4
    assert responses[3]["error"]["code"] == -32602

    # 5. unknown method -> JSON-RPC -32601
    assert responses[4]["id"] == 5
    assert responses[4]["error"]["code"] == -32601

    # 6. invalid JSON -> JSON-RPC -32700
    assert responses[5]["id"] is None
    assert responses[5]["error"]["code"] == -32700

    # 7. tool argument validation error -> clean MCP result with isError=True
    assert responses[6]["id"] == 6
    assert responses[6]["result"]["isError"] is True
    err_body = json.loads(responses[6]["result"]["content"][0]["text"])
    assert err_body["error"] == "ValidationError"


def test_subprocess_self_test_flag():
    script = str(PACKAGE_DIR / "polyshield_mcp.py")
    proc = subprocess.run(
        [sys.executable, "-B", script, "--self-test"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=15,
        check=False,
    )
    assert proc.returncode == 0, f"stderr={proc.stderr}"
    payload = json.loads(proc.stdout)
    assert payload["self_test_passed"] is True
    assert all(payload["checks"].values())


# ---------------------------------------------------------------------------
# 3. Tool 1 & Tool 2: audit_lp_pool & scan_top_lp_pools (Mocked HTTP)
# ---------------------------------------------------------------------------

def _build_mock_router() -> pm.JsonGetFn:
    cid_pass = "0x" + "1" * 64
    cid_vol = "0x" + "2" * 64
    cid_forfeit = "0x" + "3" * 64
    cid_minsize = "0x" + "4" * 64

    gamma_by_cid = {
        cid_pass: {
            "conditionId": cid_pass,
            "slug": "stable-h100-pool",
            "question": "Will H100 price stay stable?",
            "outcomes": '["Yes", "No"]',
            "clobTokenIds": '["tok_pass_y", "tok_pass_n"]',
            "endDate": "2027-03-31T00:00:00Z",
            "events": [{"slug": "h100-event", "title": "H100 Event"}],
        },
        cid_vol: {
            "conditionId": cid_vol,
            "slug": "volatile-news-pool",
            "question": "Volatile news market?",
            "outcomes": '["Yes", "No"]',
            "clobTokenIds": '["tok_vol_y", "tok_vol_n"]',
            "endDate": "2027-03-31T00:00:00Z",
            "events": [{"slug": "vol-event"}],
        },
        cid_forfeit: {
            "conditionId": cid_forfeit,
            "slug": "crowded-forfeit-pool",
            "question": "Crowded market?",
            "outcomes": '["Yes", "No"]',
            "clobTokenIds": '["tok_forf_y", "tok_forf_n"]',
            "endDate": "2027-03-31T00:00:00Z",
            "events": [{"slug": "forf-event"}],
        },
        cid_minsize: {
            "conditionId": cid_minsize,
            "slug": "high-minsize-pool",
            "question": "High min size market?",
            "outcomes": '["Yes", "No"]',
            "clobTokenIds": '["tok_min_y", "tok_min_n"]',
            "endDate": "2027-03-31T00:00:00Z",
            "events": [{"slug": "min-event"}],
        },
    }

    reward_rows = [
        {
            "condition_id": cid_pass,
            "market_slug": "stable-h100-pool",
            "event_slug": "h100-event",
            "question": "Will H100 price stay stable?",
            "rewards_min_size": 50,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 100.0}],
        },
        {
            "condition_id": cid_vol,
            "market_slug": "volatile-news-pool",
            "event_slug": "vol-event",
            "question": "Volatile news market?",
            "rewards_min_size": 50,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 100.0}],
        },
        {
            "condition_id": cid_forfeit,
            "market_slug": "crowded-forfeit-pool",
            "event_slug": "forf-event",
            "question": "Crowded market?",
            "rewards_min_size": 50,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 10.0}],
        },
        {
            "condition_id": cid_minsize,
            "market_slug": "high-minsize-pool",
            "event_slug": "min-event",
            "question": "High min size market?",
            "rewards_min_size": 1000,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 500.0}],
        },
    ]

    books = {
        "tok_pass_y": _make_book(0.49, 0.51, size=200.0),
        "tok_pass_n": _make_book(0.49, 0.51, size=200.0),
        "tok_vol_y": _make_book(0.49, 0.51, size=200.0),
        "tok_vol_n": _make_book(0.49, 0.51, size=200.0),
        "tok_forf_y": _make_book(0.49, 0.51, size=6000.0),
        "tok_forf_n": _make_book(0.49, 0.51, size=6000.0),
        "tok_min_y": _make_book(0.49, 0.51, size=200.0),
        "tok_min_n": _make_book(0.49, 0.51, size=200.0),
    }

    histories = {
        "tok_pass_y": _make_history([0.495, 0.50, 0.51, 0.50]),
        "tok_vol_y": _make_history([0.42, 0.50, 0.55, 0.50]),
        "tok_forf_y": _make_history([0.495, 0.50, 0.505, 0.50]),
        "tok_min_y": _make_history([0.495, 0.50, 0.505, 0.50]),
    }

    def _get_json(url: str):
        pm.validate_public_url(url)
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if parsed.hostname == "clob.polymarket.com":
            if parsed.path == "/rewards/markets/multi":
                return {"data": reward_rows, "next_cursor": "LTE="}
            if parsed.path.startswith("/rewards/markets/"):
                cid = parsed.path.split("/")[-1].lower()
                for r in reward_rows:
                    if r["condition_id"] == cid:
                        return {"data": [r]}
                raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
            if parsed.path == "/book":
                return books[qs["token_id"][0]]
            if parsed.path == "/prices-history":
                return {"history": histories[qs["market"][0]]}
        if parsed.hostname == "gamma-api.polymarket.com":
            if parsed.path == "/markets":
                if "slug" in qs:
                    s = qs["slug"][0]
                    return [m for m in gamma_by_cid.values() if m["slug"] == s]
                if "condition_ids" in qs:
                    c = qs["condition_ids"][0].lower()
                    return [gamma_by_cid[c]] if c in gamma_by_cid else []
            if parsed.path == "/events":
                if qs.get("slug") == ["h100-event"]:
                    return [{"slug": "h100-event", "title": "H100 Event", "markets": [gamma_by_cid[cid_pass]]}]
                return []
        raise AssertionError(f"Unexpected mocked URL: {url}")

    return _get_json


def test_tool_audit_lp_pool_and_forfeiture_unlock():
    srv = PolyShieldMCPServer = pm.PolyShieldMCPServer(
        get_json=_build_mock_router(),
        now_fn=lambda: FIXED_NOW,
    )

    # 1. Passing pool via full URL
    resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 10,
            "method": "tools/call",
            "params": {
                "name": "audit_lp_pool",
                "arguments": {
                    "slug_or_url": "https://polymarket.com/event/h100-event?foo=bar",
                    "bankroll_usd": 500.0,
                    "utilization": 0.80,
                },
            },
        }
    )
    assert resp["result"]["isError"] is False
    data = resp["result"]["structuredContent"]
    assert data["resolved_kind"] == "event"
    audit = data["audits"][0]
    assert audit["status"] == "PASS"
    assert audit["scoring_active"] is True
    assert audit["forfeited_midnight_utc"] is False
    assert audit["effective_daily_usd"] >= 1.0
    assert audit["stable_72h_anti007"] is True

    # 2. Forfeited pool -> verify min_bankroll_for_1usd_daily clears cliff
    resp_forf = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 11,
            "method": "tools/call",
            "params": {
                "name": "audit_lp_pool",
                "arguments": {
                    "slug_or_url": "crowded-forfeit-pool",
                    "bankroll_usd": 100.0,
                },
            },
        }
    )
    forf = resp_forf["result"]["structuredContent"]["audits"][0]
    assert forf["status"] == "FORFEITED_LT_1USD"
    assert forf["effective_daily_usd"] == 0.0
    assert forf["forfeited_midnight_utc"] is True
    min_bk = forf["min_bankroll_for_1usd_daily"]
    assert min_bk is not None and min_bk > 100.0

    resp_unlocked = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "audit_lp_pool",
                "arguments": {
                    "slug_or_url": "crowded-forfeit-pool",
                    "bankroll_usd": min_bk,
                },
            },
        }
    )
    unlocked = resp_unlocked["result"]["structuredContent"]["audits"][0]
    assert unlocked["status"] == "PASS"
    assert unlocked["effective_daily_usd"] >= 1.0


def test_tool_scan_top_lp_pools_flags_and_ultra_stable_filter():
    srv = pm.PolyShieldMCPServer(get_json=_build_mock_router(), now_fn=lambda: FIXED_NOW)

    resp_all = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 20,
            "method": "tools/call",
            "params": {
                "name": "scan_top_lp_pools",
                "arguments": {"bankroll_usd": 500.0, "limit": 10, "only_ultra_stable": False},
            },
        }
    )
    assert resp_all["result"]["isError"] is False
    payload = resp_all["result"]["structuredContent"]
    statuses = {p["slug"]: p["status"] for p in payload["pools"]}
    assert statuses == {
        "stable-h100-pool": "PASS",
        "volatile-news-pool": "WARN_VOLATILE",
        "crowded-forfeit-pool": "FORFEITED_LT_1USD",
        "high-minsize-pool": "FAIL_MIN_SIZE",
    }
    assert payload["summary"]["pass_stable"] == 1
    assert payload["summary"]["warn_volatile"] == 1
    assert payload["summary"]["forfeited_lt_1usd"] == 1
    assert payload["summary"]["fail_min_size"] == 1

    resp_stable = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 21,
            "method": "tools/call",
            "params": {
                "name": "scan_top_lp_pools",
                "arguments": {"bankroll_usd": 500.0, "limit": 10, "only_ultra_stable": True},
            },
        }
    )
    stable_pools = resp_stable["result"]["structuredContent"]["pools"]
    assert all(p["stable_72h_anti007"] is True for p in stable_pools)
    assert "volatile-news-pool" not in {p["slug"] for p in stable_pools}


# ---------------------------------------------------------------------------
# 4. Tool 3: audit_uma_resolution_risk (Netanyahu 14-Month Gap & Rule Traps)
# ---------------------------------------------------------------------------

def test_tool_audit_uma_netanyahu_stale_enddate_14_month_gap():
    netanyahu_market = {
        "conditionId": "0x7586a96520578acaaaa4ea84a2582f197f84255da1f3392a7aa300386c187b37",
        "slug": "will-benjamin-netanyahu-be-the-next-prime-minister-of-israel",
        "question": "Will Benjamin Netanyahu be the next Prime Minister of Israel?",
        "endDate": "2026-10-28T03:59:00Z",
        "resolutionSource": "",
        "volume24hr": 493665.61,
        "volumeNum": 39142445.78,
        "active": True,
        "closed": False,
        "outcomes": '["Yes", "No"]',
        "clobTokenIds": '["net_yes", "net_no"]',
        "events": [{"slug": "who-will-be-the-next-prime-minister-of-israel-after-the-next-election"}],
        "description": (
            "This market will resolve based on who is sworn in as the next Prime Minister of Israel "
            "following the next Knesset election. If no such Prime Minister is sworn in by "
            "December 31, 2027, 11:59 PM ET, this market will resolve to “Other”. "
            "The resolution source will be a consensus of credible reporting."
        ),
    }

    def _mock_get(url: str):
        pm.validate_public_url(url)
        parsed = urlparse(url)
        qs = parse_qs(parsed.query)
        if parsed.hostname == "gamma-api.polymarket.com" and parsed.path == "/markets":
            return [netanyahu_market]
        if parsed.hostname == "clob.polymarket.com" and parsed.path == "/book":
            if qs["token_id"][0] == "net_yes":
                return _make_book(0.112, 0.121, size=1000.0)
            return _make_book(0.879, 0.888, size=1000.0)
        raise AssertionError(f"Unexpected URL: {url}")

    srv = pm.PolyShieldMCPServer(get_json=_mock_get, now_fn=lambda: FIXED_NOW)
    resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 30,
            "method": "tools/call",
            "params": {
                "name": "audit_uma_resolution_risk",
                "arguments": {
                    "slug_or_url": "will-benjamin-netanyahu-be-the-next-prime-minister-of-israel",
                },
            },
        }
    )
    assert resp["result"]["isError"] is False
    data = resp["result"]["structuredContent"]
    audit = data["audits"][0]
    assert "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF" in audit["risk_codes"]
    assert "AMBIGUOUS_CONSENSUS_REPORTING" in audit["risk_codes"]
    assert "FORMAL_COMPLETION_VS_ANNOUNCEMENT_TRAP" in audit["risk_codes"]
    assert "MISSING_RESOLUTION_SOURCE" in audit["risk_codes"]
    assert audit["risk_tier"] == "CRITICAL"
    assert audit["metadata"]["latest_rule_cutoff_date"] == "2027-12-31"
    assert audit["metadata"]["metadata_vs_rule_gap_days"] == 429
    assert audit["clob_snapshot"]["yes"]["best_bid"] == pytest.approx(0.112)


def test_uma_clarification_sole_exchange_and_clean_market():
    # Post-hoc clarification + Binance 1m Low sole-source
    risky = pm.evaluate_uma_resolution_risk(
        gamma_market={
            "conditionId": "0x" + "9" * 64,
            "slug": "btc-dip-binance-1m",
            "question": "Will BTC dip to $40,000 by Dec 31, 2026?",
            "endDate": "2026-12-31T23:59:00Z",
            "resolutionSource": "https://www.binance.com/en/trade/BTC_USDT",
            "description": (
                "This market resolves to Yes if any Binance BTC/USDT 1-minute candle Low price "
                "reaches $40,000 or lower by December 31, 2026. "
                "Clarification: Only the spot BTC/USDT pair on Binance.com counts as the sole resolution source."
            ),
        },
        yes_clob={"best_bid": 0.45, "best_ask": 0.46, "mid": 0.455, "spread_cents": 1.0, "top3_bid_depth_usd": 500.0, "top3_ask_depth_usd": 500.0},
        no_clob={"best_bid": 0.54, "best_ask": 0.55, "mid": 0.545, "spread_cents": 1.0, "top3_bid_depth_usd": 500.0, "top3_ask_depth_usd": 500.0},
        now=FIXED_NOW,
    )
    assert "SINGLE_EXCHANGE_SOLE_SOURCE" in risky["risk_codes"]
    assert "POST_HOC_CLARIFICATION_OVERRIDE" in risky["risk_codes"]
    assert "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF" not in risky["risk_codes"]
    assert risky["risk_tier"] == "HIGH"

    # Clean objective market
    clean = pm.evaluate_uma_resolution_risk(
        gamma_market={
            "conditionId": "0x" + "8" * 64,
            "slug": "clean-cpi-release",
            "question": "Will US CPI YoY exceed 3.0% for November 2026?",
            "endDate": "2026-12-15T14:00:00Z",
            "resolutionSource": "https://www.bls.gov/cpi/",
            "description": (
                "Resolves Yes if the official Bureau of Labor Statistics CPI-U 12-month percent change "
                "published on December 15, 2026 is strictly greater than 3.0%."
            ),
        },
        yes_clob={"best_bid": 0.30, "best_ask": 0.31, "mid": 0.305, "spread_cents": 1.0, "top3_bid_depth_usd": 500.0, "top3_ask_depth_usd": 500.0},
        no_clob={"best_bid": 0.69, "best_ask": 0.70, "mid": 0.695, "spread_cents": 1.0, "top3_bid_depth_usd": 500.0, "top3_ask_depth_usd": 500.0},
        now=FIXED_NOW,
    )
    assert clean["risk_codes"] == []
    assert clean["risk_score"] == 0
    assert clean["risk_tier"] == "LOW"


# ---------------------------------------------------------------------------
# 5. Tool 4: check_silent_assassin_drift (Baseline Create + Diff)
# ---------------------------------------------------------------------------

def test_tool_check_silent_assassin_drift_create_and_diff():
    live_rows = [
        {
            "condition_id": "0x" + "a" * 64,
            "market_slug": "hiked-minsize",
            "event_slug": "ev-a",
            "question": "Hiked minSize?",
            "rewards_min_size": 100.0,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 100.0}],
        },
        {
            "condition_id": "0x" + "b" * 64,
            "market_slug": "cut-30pct",
            "event_slug": "ev-b",
            "question": "Cut 30%?",
            "rewards_min_size": 50.0,
            "rewards_max_spread": 4.5,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 70.0}],
        },
        {
            "condition_id": "0x" + "c" * 64,
            "market_slug": "tightened-spread",
            "event_slug": "ev-c",
            "question": "Tightened spread?",
            "rewards_min_size": 20.0,
            "rewards_max_spread": 3.0,
            "rewards_config": [{"start_date": "2026-12-01", "end_date": "2026-12-31", "rate_per_day": 80.0}],
        },
    ]

    def _mock_get(url: str):
        pm.validate_public_url(url)
        parsed = urlparse(url)
        if parsed.path == "/rewards/markets/multi":
            return {"data": live_rows, "next_cursor": "LTE="}
        if parsed.path.startswith("/rewards/markets/"):
            raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)
        raise AssertionError(f"Unexpected URL: {url}")

    srv = pm.PolyShieldMCPServer(get_json=_mock_get, now_fn=lambda: FIXED_NOW)

    with tempfile.TemporaryDirectory() as td:
        base_file = Path(td) / "prev.json"
        curr_file = Path(td) / "curr.json"

        # 1. Create baseline when baseline_path="" and save_current_path provided
        create_resp = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 40,
                "method": "tools/call",
                "params": {
                    "name": "check_silent_assassin_drift",
                    "arguments": {
                        "baseline_path": "",
                        "save_current_path": str(base_file),
                        "limit": 50,
                    },
                },
            }
        )
        assert create_resp["result"]["isError"] is False
        assert create_resp["result"]["structuredContent"]["mode"] == "baseline_created"
        assert base_file.exists()

        # 2. Seed previous baseline with pre-drift values + a halted pool (0xd...)
        base_payload = {
            "schema_version": 1,
            "generated_utc": "2026-12-05T12:00:00+00:00",
            "markets": {
                "0x" + "a" * 64: {
                    "condition_id": "0x" + "a" * 64,
                    "slug": "hiked-minsize",
                    "pool_per_day": 100.0,
                    "min_size": 50.0,
                    "max_spread_cents": 4.5,
                },
                "0x" + "b" * 64: {
                    "condition_id": "0x" + "b" * 64,
                    "slug": "cut-30pct",
                    "pool_per_day": 100.0,
                    "min_size": 50.0,
                    "max_spread_cents": 4.5,
                },
                "0x" + "c" * 64: {
                    "condition_id": "0x" + "c" * 64,
                    "slug": "tightened-spread",
                    "pool_per_day": 80.0,
                    "min_size": 20.0,
                    "max_spread_cents": 4.5,
                },
                "0x" + "d" * 64: {
                    "condition_id": "0x" + "d" * 64,
                    "slug": "halted-pool",
                    "pool_per_day": 200.0,
                    "min_size": 20.0,
                    "max_spread_cents": 4.5,
                },
            },
        }
        base_file.write_text(json.dumps(base_payload), encoding="utf-8")

        diff_resp = srv.handle_message(
            {
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {
                    "name": "check_silent_assassin_drift",
                    "arguments": {
                        "baseline_path": str(base_file),
                        "save_current_path": str(curr_file),
                        "limit": 100,
                    },
                },
            }
        )
        assert diff_resp["result"]["isError"] is False
        diff_data = diff_resp["result"]["structuredContent"]
        assert diff_data["mode"] == "diff"
        assert curr_file.exists()
        assert diff_data["summary"]["silent_assassins_found"] == 4
        assert diff_data["summary"]["min_size_hikes"] == 1
        assert diff_data["summary"]["pools_cut_30pct"] == 1
        assert diff_data["summary"]["pools_halted"] == 1
        assert diff_data["summary"]["max_spread_tightened"] == 1


# ---------------------------------------------------------------------------
# 6. Tool 5: get_polyshield_live_snapshot (Mocked feed.json)
# ---------------------------------------------------------------------------

def test_tool_get_polyshield_live_snapshot():
    mock_feed = {
        "product": "PolyShield Intelligence Hub",
        "edition_id": "test-ed-001",
        "generated_at": "2026-12-06T23:15:51+00:00",
        "kpis": {
            "reward_rows_scanned": 9500,
            "positive_pools_total": 8626,
            "silent_assassins_total": 2551,
            "ultra_stable_pools_total": 38,
        },
        "modules": {
            "calculator_pools": [
                {
                    "slug": "chicago-home-value",
                    "question": "Chicago median home value?",
                    "clean_url": "https://polymarket.com/event/chicago-home",
                    "pool_per_day": 103.0,
                    "estimated_daily_usd": 5.76,
                    "min_size": 20.0,
                    "max_spread_cents": 4.5,
                    "min_bankroll_for_1usd_daily": 83.3,
                    "range_72h_cents": 1.0,
                    "yes_spread_cents": 2.0,
                    "ultra_stable_anti007": True,
                    "resolution_risk_tier": "LOW",
                },
                {
                    "slug": "volatile-skip-me",
                    "question": "Volatile pool?",
                    "ultra_stable_anti007": False,
                },
            ],
            "silent_assassins": [
                {
                    "slug": "minsize-trap-pool",
                    "question": "Min size trap?",
                    "clean_url": "https://polymarket.com/event/minsize-trap",
                    "triggers": ["MIN_SIZE_HIKE"],
                    "is_halted": False,
                    "severity_score": 78.5,
                    "summary_en": "rewardsMinSize 20->100 sh",
                    "baseline": {"pool_per_day": 200.0, "min_size": 20.0},
                    "current": {"pool_per_day": 200.0, "min_size": 100.0},
                }
            ],
            "resolution_traps": [
                {
                    "slug": "subjective-trap",
                    "question": "Subjective wording?",
                    "clean_url": "https://polymarket.com/event/subjective",
                    "risk_score": 65,
                    "risk_tier": "HIGH",
                    "trap_codes": ["MISSING_RESOLUTION_SOURCE"],
                    "volume_24h_usd": 125000.0,
                }
            ],
        },
    }

    def _mock_get(url: str):
        pm.validate_public_url(url)
        assert url == pm.RADAR_FEED_URL
        return mock_feed

    srv = pm.PolyShieldMCPServer(get_json=_mock_get, now_fn=lambda: FIXED_NOW)
    resp = srv.handle_message(
        {
            "jsonrpc": "2.0",
            "id": 50,
            "method": "tools/call",
            "params": {"name": "get_polyshield_live_snapshot", "arguments": {}},
        }
    )
    assert resp["result"]["isError"] is False
    snap = resp["result"]["structuredContent"]
    assert snap["edition_id"] == "test-ed-001"
    assert snap["kpis"]["silent_assassins_total"] == 2551
    assert len(snap["top_ultra_stable_pools"]) == 1
    assert snap["top_ultra_stable_pools"][0]["slug"] == "chicago-home-value"
    assert len(snap["top_silent_assassins"]) == 1
    assert snap["top_silent_assassins"][0]["triggers"] == ["MIN_SIZE_HIKE"]
    assert len(snap["top_resolution_traps"]) == 1
