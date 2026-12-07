#!/usr/bin/env python3
"""PolyShield MCP — Zero-Dependency, Read-Only Polymarket Risk MCP Server (Stdio).

Model Context Protocol (MCP) JSON-RPC 2.0 server over newline-delimited stdin/stdout
for Polymarket AI Agents (Claude Desktop, Cursor, Claude Code, Codex CLI, Antigravity).

Security & Privacy Boundary:
  - 100% Python 3.10+ standard library only (zero third-party pip dependencies).
  - 100% public, unauthenticated, read-only HTTP GET requests strictly allowlisted to:
      * https://clob.polymarket.com
      * https://gamma-api.polymarket.com
      * https://polyshield-radar.mazhouyi0.workers.dev
  - Zero wallet connections. Zero private keys. Zero order signing or submission.
  - Zero debug/log output to stdout (all diagnostics go strictly to stderr).

Tools exposed (5):
  1. audit_lp_pool             — Live Polymarket quadratic LP score, rewardsMinSize,
                                 $1.00/day 00:00 UTC cliff & 72h volatility [ANTI-007].
  2. scan_top_lp_pools         — Live scan of top Polymarket LP reward pools for a bankroll.
  3. audit_uma_resolution_risk — Verbatim UMA rule audit: stale Gamma endDate vs future
                                 rule cutoff gaps, post-hoc Clarifications, sole-source
                                 exchange candles, and ambiguous consensus language.
  4. check_silent_assassin_drift — Local baseline diff for rewardsMinSize hikes, >=30%
                                   pool cuts, -100% halts & rewardsMaxSpread tightening.
  5. get_polyshield_live_snapshot — Zero-latency summary from PolyShield live feed.json.

License: MIT
"""
from __future__ import annotations

import argparse
from collections import Counter
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import date, datetime, timezone
import json
import math
import os
from pathlib import Path
import re
import sys
import time
from typing import Any, Callable
import urllib.error
from urllib.parse import urlencode, urlparse
import urllib.request
import uuid

__version__ = "1.0.0"

SERVER_NAME = "polyshield-mcp"
SUPPORTED_PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")
DEFAULT_PROTOCOL_VERSION = "2024-11-05"

CLOB_BASE = "https://clob.polymarket.com"
GAMMA_BASE = "https://gamma-api.polymarket.com"
RADAR_BASE = "https://polyshield-radar.mazhouyi0.workers.dev"
RADAR_FEED_URL = f"{RADAR_BASE}/feed.json"
REWARD_MULTI_BASE = (
    f"{CLOB_BASE}/rewards/markets/multi?page_size=500&position=DESC&order_by=rate_per_day"
)

ALLOWED_HOSTS = frozenset(
    {
        "clob.polymarket.com",
        "gamma-api.polymarket.com",
        "polyshield-radar.mazhouyi0.workers.dev",
    }
)

WEB_TERMINAL_URL = RADAR_BASE
GITHUB_MCP_URL = "https://github.com/mazhouyi0-hub/polyshield-mcp"
GITHUB_CHECK_URL = "https://github.com/mazhouyi0-hub/polyshield-check"
TG_CHANNEL_URL = "https://t.me/PolyShieldRadar"
TG_PRO_BOT_URL = "https://t.me/PolyShieldRadarAlertBot?start=pro"

PUBLIC_LINKS = {
    "web_terminal": WEB_TERMINAL_URL,
    "github_mcp": GITHUB_MCP_URL,
    "github_cli": GITHUB_CHECK_URL,
    "telegram_free_channel": TG_CHANNEL_URL,
    "telegram_pro_alerts": TG_PRO_BOT_URL,
}

USER_AGENT = f"polyshield-mcp/{__version__} (+{RADAR_BASE})"

FORFEITURE_CLIFF_USD = 1.00
ANTI007_MAX_RANGE_72H_CENTS = 3.0
SILENT_CUT_THRESHOLD = 0.30
SPREAD_TIGHTEN_CENTS = 0.05
DEFAULT_MIN_GAP = 0.005
DAY_SECONDS = 86400.0
STALE_ENDDATE_GAP_DAYS = 14

HttpGetFn = Callable[[str, int, float], tuple[bytes, dict[str, str]]]
JsonGetFn = Callable[[str], Any]

FORBIDDEN_PATH_TOKENS = (
    "\\keys\\",
    "/keys/",
    "\\.ssh\\",
    "\\.git\\",
    "\\.aws\\",
    "\\.codex\\",
    "\\.claude\\",
    "\\.cursor\\",
    "mcp.json",
    "claude_desktop_config.json",
    "polymarket.json",
    "secret",
    ".env",
    "id_rsa",
    "id_ed25519",
    ".pem",
    ".key",
    "private_key",
    "wallet_secret",
    "credentials",
)

MONTH_MAP = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

MONTH_NAME_PATTERN = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|"
    r"Jul(?:y)?|Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)"
)

RE_DATE_MDY = re.compile(
    rf"\b({MONTH_NAME_PATTERN})\.?\s+(\d{{1,2}})(?:st|nd|rd|th)?,\s*(20\d{{2}})\b",
    re.IGNORECASE,
)
RE_DATE_DMY = re.compile(
    rf"\b(\d{{1,2}})(?:st|nd|rd|th)?\s+({MONTH_NAME_PATTERN})\.?\s+(20\d{{2}})\b",
    re.IGNORECASE,
)
RE_DATE_ISO = re.compile(r"\b(20\d{2})-(\d{2})-(\d{2})\b")

RE_CUTOFF_CONTEXT = re.compile(
    r"(?:by|before|until|through|no later than|on or before|ending|expires?|expiration|"
    r"sworn in by|resolve(?:s|d)?\s+(?:to|as|by)|cutoff|deadline|end of)",
    re.IGNORECASE,
)

RE_CLARIFICATION = re.compile(
    r"(?:^|\n|\s)(?:clarification|additional context|resolution update|update|amendment|editor'?s note)\s*[:\-]",
    re.IGNORECASE,
)

RE_SOLE_EXCHANGE = re.compile(
    r"\b(binance|coinbase|kraken|bybit|okx|bitstamp|deribit|hyperliquid|bitfinex)\b",
    re.IGNORECASE,
)
RE_CANDLE_DETAIL = re.compile(
    r"\b(1[\s-]?m(?:in(?:ute)?)?|one[\s-]?minute|candle|kline|low\s+price|high\s+price|"
    r"close\s+price|opening\s+price|sole\s+(?:resolution\s+)?source|exclusively\s+from|"
    r"only\s+the\s+(?:price|candle|spot))\b",
    re.IGNORECASE,
)

RE_AMBIGUOUS_CONSENSUS = re.compile(
    r"(?:consensus\s+of\s+credible\s+(?:reporting|sources)|credible\s+reporting|"
    r"reliable\s+sources|widely\s+reported|generally\s+accepted|sole\s+discretion|"
    r"spirit\s+of\s+the\s+market|good\s+faith|in\s+the\s+opinion\s+of)",
    re.IGNORECASE,
)

RE_FORMAL_VS_ANNOUNCEMENT = re.compile(
    r"(?:announc(?:ing|ement)[^.]{0,60}(?:not|insufficient)|will\s+not\s+(?:be\s+)?(?:sufficient|count)|"
    r"formally\s+signed|legally\s+binding|sworn\s+in|officially\s+inaugurated|"
    r"enters\s+into\s+force|takes\s+effect|ratified)",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Exceptions
# ---------------------------------------------------------------------------

class PolyShieldError(Exception):
    """Base error for PolyShield MCP."""


class SecurityBoundaryError(PolyShieldError):
    """Raised when a URL or local path violates the read-only security boundary."""


class MarketNotFoundError(PolyShieldError):
    """Raised when a requested market or event slug cannot be resolved."""


class BaselineError(PolyShieldError):
    """Raised when a baseline JSON file cannot be loaded or parsed."""


class ValidationError(PolyShieldError):
    """Raised when tool arguments fail validation."""


# ---------------------------------------------------------------------------
# Logging (Strictly stderr — NEVER stdout)
# ---------------------------------------------------------------------------

def log_stderr(message: str) -> None:
    """Write diagnostic text strictly to stderr so stdout remains pure JSON-RPC."""
    try:
        sys.stderr.write(f"[polyshield-mcp] {message}\n")
        sys.stderr.flush()
    except Exception:
        pass


def reconfigure_stdio_utf8() -> None:
    """Ensure UTF-8 stdio streams on Windows without breaking newline-delimited JSON-RPC."""
    for name in ("stdin", "stdout", "stderr"):
        stream = getattr(sys, name, None)
        if stream is not None and hasattr(stream, "reconfigure"):
            try:
                if name == "stdout":
                    stream.reconfigure(encoding="utf-8", errors="replace", newline="\n")
                else:
                    stream.reconfigure(encoding="utf-8", errors="replace")
            except Exception:
                pass


# ---------------------------------------------------------------------------
# Security Guards (Allowlist + Safe Local Path Check)
# ---------------------------------------------------------------------------

def validate_public_url(url: str) -> str:
    """Strictly allow HTTPS GET only to the three public PolyShield/Polymarket hosts."""
    text = str(url or "").strip()
    if not text:
        raise SecurityBoundaryError("Empty URL is not permitted")
    parsed = urlparse(text)
    if parsed.scheme.lower() != "https":
        raise SecurityBoundaryError(f"Only https:// URLs are permitted (got {parsed.scheme!r})")
    if parsed.username or parsed.password:
        raise SecurityBoundaryError("URL userinfo credentials are not permitted")
    host = (parsed.hostname or "").lower()
    if host not in ALLOWED_HOSTS:
        raise SecurityBoundaryError(
            f"Host {host!r} is outside read-only allowlist {sorted(ALLOWED_HOSTS)}"
        )
    return text


def validate_baseline_path(raw_path: str) -> Path:
    """Reject sensitive/config/non-JSON file paths when reading or writing baseline JSON."""
    text = str(raw_path or "").strip()
    if not text:
        raise BaselineError("Baseline path must not be empty")
    lower_norm = text.lower().replace("/", "\\")
    for token in FORBIDDEN_PATH_TOKENS:
        if token.replace("/", "\\") in lower_norm:
            raise SecurityBoundaryError(
                f"Refusing to access sensitive path matching {token!r}"
            )
    resolved = Path(text).expanduser().resolve(strict=False)
    resolved_lower = str(resolved).lower().replace("/", "\\")
    for token in FORBIDDEN_PATH_TOKENS:
        if token.replace("/", "\\") in resolved_lower:
            raise SecurityBoundaryError(
                f"Refusing to access sensitive path matching {token!r}"
            )
    if resolved.suffix.lower() != ".json":
        raise SecurityBoundaryError(
            f"Baseline path must have a .json extension (got {resolved.suffix!r})"
        )
    return resolved


# ---------------------------------------------------------------------------
# Core Utility Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def finite(value: Any) -> float:
    if isinstance(value, bool) or value is None:
        raise ValueError("boolean or None is not a finite number")
    result = float(value)
    if not math.isfinite(result):
        raise ValueError("nonfinite number")
    return result


def parse_iso_utc(value: Any) -> datetime:
    text = str(value or "").strip()
    if not text:
        raise ValueError("empty timestamp")
    parsed = datetime.fromisoformat(text.replace("Z", "+00:00"))
    return parsed.replace(tzinfo=timezone.utc) if parsed.tzinfo is None else parsed


def parse_json_array(raw: Any) -> list[Any]:
    values = json.loads(raw) if isinstance(raw, str) else raw
    if not isinstance(values, list):
        raise ValueError("expected JSON array")
    return values


def atomic_write_json(path: Path | str, payload: dict[str, Any]) -> Path:
    """Atomically write UTF-8 baseline JSON via temp sibling + os.replace.

    If target already exists, refuses to clobber non-baseline JSON files.
    """
    target = validate_baseline_path(str(path))
    if target.exists():
        if not target.is_file():
            raise SecurityBoundaryError("Refusing to overwrite non-baseline JSON file")
        try:
            existing = json.loads(target.read_text(encoding="utf-8-sig"))
        except Exception as exc:
            raise SecurityBoundaryError("Refusing to overwrite non-baseline JSON file") from exc
        if not isinstance(existing, dict) or not isinstance(existing.get("markets"), dict):
            raise SecurityBoundaryError("Refusing to overwrite non-baseline JSON file")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    content = json.dumps(payload, indent=2, ensure_ascii=False, allow_nan=False) + "\n"
    try:
        tmp.write_text(content, encoding="utf-8", newline="\n")
        os.replace(tmp, target)
    finally:
        if tmp.exists():
            try:
                tmp.unlink()
            except OSError:
                pass
    return target


def market_url(event_slug: str | None, market_slug: str | None) -> str:
    ev = str(event_slug or "").strip().strip("/")
    mk = str(market_slug or "").strip().strip("/")
    if ev:
        return f"https://polymarket.com/event/{ev}"
    if mk:
        return f"https://polymarket.com/market/{mk}"
    return "https://polymarket.com"


def normalize_slug(raw: str) -> str:
    """Accept a bare Polymarket slug or full polymarket.com URL and extract the slug."""
    text = str(raw or "").strip()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        parts = [p for p in (parsed.path or "").split("/") if p]
        if len(parts) >= 2 and parts[0].lower() in ("event", "market"):
            slug = parts[-1]
        elif parts:
            slug = parts[-1]
        else:
            slug = ""
    else:
        slug = text.split("?", 1)[0].split("#", 1)[0].strip("/")
    return re.sub(r"[^A-Za-z0-9._-]", "", slug)


# ---------------------------------------------------------------------------
# Allowlisted Read-Only Public HTTP Client (Zero Auth / Zero Keys)
# ---------------------------------------------------------------------------

class _AllowlistRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Ensure HTTP redirects cannot escape the read-only public host allowlist."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        validate_public_url(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def build_http_get(proxy: str | None = None, timeout: float = 15.0) -> HttpGetFn:
    """Create a strictly read-only, allowlisted public HTTP GET callable.

    Honors explicit proxy argument, or standard HTTP_PROXY / HTTPS_PROXY env vars.
    """
    handlers: list[Any] = [_AllowlistRedirectHandler()]
    if proxy:
        handlers.append(urllib.request.ProxyHandler({"http": proxy, "https": proxy}))
    else:
        env_http = os.environ.get("HTTP_PROXY") or os.environ.get("http_proxy")
        env_https = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        proxies: dict[str, str] = {}
        if env_http:
            proxies["http"] = env_http
        if env_https:
            proxies["https"] = env_https
        if proxies:
            handlers.append(urllib.request.ProxyHandler(proxies))

    opener = urllib.request.build_opener(*handlers)

    def _http_get(
        url: str,
        attempts: int = 3,
        req_timeout: float = timeout,
    ) -> tuple[bytes, dict[str, str]]:
        safe_url = validate_public_url(url)
        for attempt in range(max(1, attempts)):
            req = urllib.request.Request(
                safe_url,
                headers={
                    "User-Agent": USER_AGENT,
                    "Accept": "application/json",
                },
                method="GET",
            )
            try:
                with opener.open(req, timeout=req_timeout) as resp:
                    final_url = resp.geturl()
                    if final_url:
                        validate_public_url(final_url)
                    body = resp.read()
                    headers = {k.lower(): v for k, v in resp.headers.items()}
                    return body, headers
            except SecurityBoundaryError:
                raise
            except urllib.error.HTTPError as exc:
                if exc.code not in (408, 429) and exc.code < 500:
                    raise
                if attempt == attempts - 1:
                    raise
            except (urllib.error.URLError, TimeoutError, OSError):
                if attempt == attempts - 1:
                    raise
            time.sleep(0.35 * (2 ** attempt))
        raise RuntimeError("unreachable retry loop")

    return _http_get


def make_get_json(http_get: HttpGetFn, timeout: float = 15.0) -> JsonGetFn:
    def _get_json(url: str) -> Any:
        validate_public_url(url)
        body, _ = http_get(url, 3, timeout)
        return json.loads(body.decode("utf-8"))

    return _get_json


# ---------------------------------------------------------------------------
# Polymarket LP Microstructure & Quadratic Reward Scoring Math
# ---------------------------------------------------------------------------

def pool_per_day(market: dict[str, Any], now: datetime) -> float:
    """Sum currently active daily reward rates (date-only end_date is inclusive)."""
    total = 0.0
    for cfg in market.get("rewards_config") or []:
        if not isinstance(cfg, dict):
            continue
        start, end = cfg.get("start_date"), cfg.get("end_date")
        if start and parse_iso_utc(start) > now:
            continue
        if end:
            finish = parse_iso_utc(end)
            if len(str(end).strip()) == 10:
                if finish.date() < now.date():
                    continue
            elif finish <= now:
                continue
        rate = finite(cfg.get("rate_per_day", 0.0))
        if rate < 0:
            raise ValueError("negative reward rate_per_day")
        total += rate
    return total


def score_multiplier(v: float, gap: float) -> float:
    """Polymarket quadratic spread multiplier S(v, s) = ((v - s) / v)^2 for 0 <= s < v."""
    if v <= 0 or gap < 0 or gap >= v:
        return 0.0
    return ((v - gap) / v) ** 2


def q_min(q_one: float, q_two: float, mid: float) -> float:
    """Polymarket two-sided minimum score rule (single-sided 1/3 fallback in [0.10, 0.90])."""
    both = min(q_one, q_two)
    if 0.10 <= mid <= 0.90:
        return max(both, q_one / 3.0, q_two / 3.0)
    return both


def competitor_q(
    bids_yes: list[tuple[float, float]],
    asks_yes: list[tuple[float, float]],
    bids_no: list[tuple[float, float]],
    asks_no: list[tuple[float, float]],
    mid: float,
    v: float,
) -> tuple[float, float]:
    """Aggregate quadratic orderbook score across both YES and NO books."""
    def _side(levels: list[tuple[float, float]], center: float) -> float:
        return sum(
            score_multiplier(v, abs(center - price)) * size
            for price, size in levels
        )

    q_one = _side(bids_yes, mid) + _side(asks_no, 1.0 - mid)
    q_two = _side(asks_yes, mid) + _side(bids_no, 1.0 - mid)
    return q_one, q_two


def snap_resting_bid(
    center: float,
    min_gap: float,
    best_ask: float,
    tick: float,
) -> float | None:
    """Snap to highest valid on-tick resting bid <= min(center - min_gap, best_ask - tick)."""
    if tick <= 0 or best_ask <= tick:
        return None
    ceiling = min(center - min_gap, best_ask - tick)
    steps = math.floor((ceiling + 1e-12) / tick)
    price = round(steps * tick, 6)
    if not (0.0 < price < best_ask):
        return None
    if not math.isclose(price / tick, round(price / tick), abs_tol=1e-6):
        return None
    return price


def parse_book_levels(
    payload: dict[str, Any],
) -> tuple[list[tuple[float, float]], list[tuple[float, float]]]:
    """Parse CLOB /book bids & asks and validate non-crossed levels."""
    sides: list[list[tuple[float, float]]] = []
    for side in ("bids", "asks"):
        levels = [
            (finite(row["price"]), finite(row["size"]))
            for row in (payload.get(side) or [])
        ]
        if not levels or any(not (0.0 < p < 1.0) or s <= 0.0 for p, s in levels):
            raise ValueError(f"empty or invalid {side}")
        sides.append(levels)
    if max(p for p, _ in sides[0]) >= min(p for p, _ in sides[1]):
        raise ValueError("locked or crossed orderbook")
    return sides[0], sides[1]


def summarize_clob_side(payload: dict[str, Any]) -> dict[str, Any] | None:
    """Build a compact best bid/ask/mid/top-3 depth summary from a CLOB /book response."""
    if not isinstance(payload, dict):
        return None
    try:
        bids = sorted(
            [
                (finite(r["price"]), finite(r["size"]))
                for r in (payload.get("bids") or [])
                if 0.0 < finite(r["price"]) < 1.0 and finite(r["size"]) > 0.0
            ],
            key=lambda x: -x[0],
        )
        asks = sorted(
            [
                (finite(r["price"]), finite(r["size"]))
                for r in (payload.get("asks") or [])
                if 0.0 < finite(r["price"]) < 1.0 and finite(r["size"]) > 0.0
            ],
            key=lambda x: x[0],
        )
    except (KeyError, TypeError, ValueError):
        return None

    best_bid = bids[0][0] if bids else None
    best_ask = asks[0][0] if asks else None
    mid = (
        round(0.5 * (best_bid + best_ask), 4)
        if best_bid is not None and best_ask is not None
        else None
    )
    spread_cents = (
        round((best_ask - best_bid) * 100.0, 2)
        if best_bid is not None and best_ask is not None
        else None
    )
    top3_bid_usd = round(sum(p * s for p, s in bids[:3]), 2)
    top3_ask_usd = round(sum(p * s for p, s in asks[:3]), 2)
    return {
        "best_bid": round(best_bid, 4) if best_bid is not None else None,
        "best_ask": round(best_ask, 4) if best_ask is not None else None,
        "mid": mid,
        "spread_cents": spread_cents,
        "top3_bid_depth_usd": top3_bid_usd,
        "top3_ask_depth_usd": top3_ask_usd,
    }


def compute_history_metrics(
    history: Any,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Compute 72h & 7d price ranges (cents) for [ANTI-007] stability gating."""
    result: dict[str, Any] = {
        "history_status": "unrated",
        "history_reason": "missing_or_insufficient",
        "history_points": 0,
        "range_72h_cents": None,
        "range_7d_cents": None,
        "max_1h_move_cents": None,
    }
    if not isinstance(history, list) or len(history) < 2:
        return result
    try:
        points: dict[float, float] = {}
        for pt in history:
            ts = finite(pt["t"])
            price = finite(pt["p"])
            if ts <= 0 or not (0.0 <= price <= 1.0):
                raise ValueError("invalid history point")
            points[ts] = price
        ordered = sorted(points.items())
    except (KeyError, TypeError, ValueError):
        result["history_reason"] = "invalid_history"
        return result

    if len(ordered) < 2:
        return result
    times = [t for t, _ in ordered]
    prices = [p for _, p in ordered]
    if now is not None:
        now_ts = now.timestamp()
        if times[-1] > now_ts + 300 or now_ts - times[-1] > 180 * 60:
            result["history_reason"] = "stale_or_future"
            return result

    moves = [abs(b - a) for a, b in zip(prices, prices[1:])]
    cutoff_72h = times[-1] - 72.0 * 3600.0
    prices_72h = [p for t, p in ordered if t >= cutoff_72h] or prices
    result.update(
        history_status="rated",
        history_reason=None,
        history_points=len(ordered),
        range_72h_cents=round((max(prices_72h) - min(prices_72h)) * 100.0, 3),
        range_7d_cents=round((max(prices) - min(prices)) * 100.0, 3),
        max_1h_move_cents=round(max(moves) * 100.0, 3),
    )
    return result


def extract_binary_tokens(
    gamma_market: dict[str, Any] | None,
    reward_item: dict[str, Any] | None = None,
) -> tuple[str, str]:
    """Extract ordered (yes_token_id, no_token_id) from Gamma or CLOB reward metadata."""
    if isinstance(gamma_market, dict):
        raw_ids = gamma_market.get("clobTokenIds")
        raw_outcomes = gamma_market.get("outcomes")
        if raw_ids is not None and raw_outcomes is not None:
            ids = parse_json_array(raw_ids)
            outcomes = [str(o).strip().lower() for o in parse_json_array(raw_outcomes)]
            if len(ids) == 2 and len(outcomes) == 2 and set(outcomes) == {"yes", "no"}:
                yes_id = str(ids[outcomes.index("yes")]).strip()
                no_id = str(ids[outcomes.index("no")]).strip()
                if yes_id and no_id and yes_id != no_id:
                    return yes_id, no_id

    if isinstance(reward_item, dict) and isinstance(reward_item.get("tokens"), list):
        tok_map: dict[str, str] = {}
        for tok in reward_item["tokens"]:
            if isinstance(tok, dict):
                out = str(tok.get("outcome") or "").strip().lower()
                tid = str(tok.get("token_id") or "").strip()
                if out in ("yes", "no") and tid:
                    tok_map[out] = tid
        if "yes" in tok_map and "no" in tok_map and tok_map["yes"] != tok_map["no"]:
            return tok_map["yes"], tok_map["no"]

    raise ValueError("requires binary YES/NO token mapping")


def evaluate_pool_audit(
    *,
    condition_id: str,
    slug: str,
    event_slug: str,
    question: str,
    pool_usd: float,
    rewards_min_size: float,
    rewards_max_spread_cents: float,
    yes_book: dict[str, Any],
    no_book: dict[str, Any],
    history: Any,
    bankroll: float,
    utilization: float = 0.80,
    min_gap: float = DEFAULT_MIN_GAP,
    days_to_end: float | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Pure audit of one binary market's LP scoring, $1/day cliff, and 72h stability."""
    bids_yes, asks_yes = parse_book_levels(yes_book)
    bids_no, asks_no = parse_book_levels(no_book)

    yes_best_bid = max(p for p, _ in bids_yes)
    yes_best_ask = min(p for p, _ in asks_yes)
    no_best_bid = max(p for p, _ in bids_no)
    no_best_ask = min(p for p, _ in asks_no)

    yes_spread_cents = round((yes_best_ask - yes_best_bid) * 100.0, 2)
    no_spread_cents = round((no_best_ask - no_best_bid) * 100.0, 2)
    mid_yes = 0.5 * (yes_best_bid + yes_best_ask)

    tick_yes = finite(yes_book.get("tick_size", 0.01))
    tick_no = finite(no_book.get("tick_size", 0.01))
    tick_size = max(tick_yes, tick_no)
    ord_min_yes = finite(yes_book.get("min_order_size", 0.0))
    ord_min_no = finite(no_book.get("min_order_size", 0.0))
    order_min_size = max(ord_min_yes, ord_min_no)

    v = rewards_max_spread_cents / 100.0
    q_bid_yes = snap_resting_bid(mid_yes, min_gap, yes_best_ask, tick_yes)
    q_bid_no = snap_resting_bid(1.0 - mid_yes, min_gap, no_best_ask, tick_no)

    hist = compute_history_metrics(history, now=now)
    range_72h = hist["range_72h_cents"]
    stable_72h = bool(
        range_72h is not None and range_72h <= ANTI007_MAX_RANGE_72H_CENTS + 1e-9
    )

    comp_q1, comp_q2 = competitor_q(bids_yes, asks_yes, bids_no, asks_no, mid_yes, v)
    their_q = q_min(comp_q1, comp_q2, mid_yes)

    required_min_shares = max(rewards_min_size, order_min_size)
    flags: list[str] = []

    if pool_usd <= 0:
        flags.append("POOL_INACTIVE")

    mult_yes = 0.0
    mult_no = 0.0
    unit_collateral = None
    quote_shares = 0
    capital_deployed_usd = 0.0
    our_q = 0.0
    share_pct = 0.0
    raw_daily_usd = 0.0
    effective_daily_usd = 0.0
    min_bankroll_for_1usd = None
    meets_min_size = False
    scoring_active = False
    forfeited_midnight_utc = True

    if q_bid_yes is None or q_bid_no is None:
        flags.append("OUTSIDE_SPREAD_BAND")
    else:
        gap_yes = abs(mid_yes - q_bid_yes)
        gap_no = abs((1.0 - mid_yes) - q_bid_no)
        mult_yes = score_multiplier(v, gap_yes)
        mult_no = score_multiplier(v, gap_no)
        unit_collateral = q_bid_yes + q_bid_no
        budget_usd = max(0.0, bankroll * utilization)
        quote_shares = int(math.floor(budget_usd / unit_collateral)) if unit_collateral > 0 else 0
        capital_deployed_usd = round(quote_shares * unit_collateral, 2)
        meets_min_size = quote_shares >= required_min_shares

        if not meets_min_size:
            flags.append("FAIL_MIN_SIZE")

        if mult_yes <= 0 or mult_no <= 0:
            flags.append("OUTSIDE_SPREAD_BAND")
        else:
            our_q = q_min(quote_shares * mult_yes, quote_shares * mult_no, mid_yes)
            denom = our_q + their_q
            share = (our_q / denom) if denom > 0 else 0.0
            share_pct = share * 100.0
            raw_daily_usd = pool_usd * share if pool_usd > 0 else 0.0

            q_unit = q_min(mult_yes, mult_no, mid_yes)
            if q_unit > 0 and unit_collateral > 0 and pool_usd > FORFEITURE_CLIFF_USD:
                needed_q = their_q * FORFEITURE_CLIFF_USD / (pool_usd - FORFEITURE_CLIFF_USD)
                needed_shares = max(
                    math.ceil(required_min_shares),
                    math.ceil(needed_q / q_unit),
                )
                min_bankroll_for_1usd = round(
                    (needed_shares * unit_collateral) / utilization, 2
                )

            scoring_active = bool(pool_usd > 0 and meets_min_size)
            if scoring_active:
                if raw_daily_usd < FORFEITURE_CLIFF_USD - 1e-12:
                    flags.append("FORFEITED_LT_1USD")
                    forfeited_midnight_utc = True
                    effective_daily_usd = 0.0
                else:
                    forfeited_midnight_utc = False
                    effective_daily_usd = raw_daily_usd
            else:
                forfeited_midnight_utc = True
                effective_daily_usd = 0.0

    if range_72h is None:
        flags.append("UNRATED_72H")
    elif not stable_72h:
        flags.append("UNSTABLE_72H")

    if "POOL_INACTIVE" in flags:
        status = "INACTIVE"
    elif "FAIL_MIN_SIZE" in flags:
        status = "FAIL_MIN_SIZE"
    elif "OUTSIDE_SPREAD_BAND" in flags:
        status = "OUT_OF_BAND"
    elif "FORFEITED_LT_1USD" in flags:
        status = "FORFEITED_LT_1USD"
    elif "UNSTABLE_72H" in flags or "UNRATED_72H" in flags:
        status = "WARN_VOLATILE"
    else:
        status = "PASS"

    return {
        "condition_id": condition_id.lower(),
        "slug": slug,
        "event_slug": event_slug,
        "question": question,
        "url": market_url(event_slug, slug),
        "status": status,
        "flags": flags,
        "bankroll_usd": round(bankroll, 2),
        "utilization": round(utilization, 4),
        "pool_per_day_usd": round(pool_usd, 4),
        "rewards_min_size": rewards_min_size,
        "order_min_size": order_min_size,
        "required_min_shares": round(required_min_shares, 2),
        "rewards_max_spread_cents": round(rewards_max_spread_cents, 4),
        "tick_size": tick_size,
        "days_to_end": round(days_to_end, 2) if days_to_end is not None else None,
        "mid_yes": round(mid_yes, 4),
        "yes_best_bid": round(yes_best_bid, 4),
        "yes_best_ask": round(yes_best_ask, 4),
        "yes_spread_cents": yes_spread_cents,
        "no_best_bid": round(no_best_bid, 4),
        "no_best_ask": round(no_best_ask, 4),
        "no_spread_cents": no_spread_cents,
        "yes_quote_bid": q_bid_yes,
        "no_quote_bid": q_bid_no,
        "quote_shares": quote_shares,
        "capital_deployed_usd": capital_deployed_usd,
        "meets_min_size": meets_min_size,
        "scoring_active": scoring_active,
        "mult_yes": round(mult_yes, 6),
        "mult_no": round(mult_no, 6),
        "our_q": round(our_q, 4),
        "competitor_q": round(their_q, 4),
        "share_pct": round(share_pct, 4),
        "estimated_daily_usd": round(raw_daily_usd, 4),
        "effective_daily_usd": round(effective_daily_usd, 4),
        "forfeited_midnight_utc": forfeited_midnight_utc,
        "min_bankroll_for_1usd_daily": min_bankroll_for_1usd,
        "range_72h_cents": range_72h,
        "range_7d_cents": hist["range_7d_cents"],
        "max_1h_move_cents": hist["max_1h_move_cents"],
        "stable_72h_anti007": stable_72h,
        "history_status": hist["history_status"],
    }


# ---------------------------------------------------------------------------
# Gamma & CLOB Public Read-Only Fetchers
# ---------------------------------------------------------------------------

def resolve_gamma_slug(
    get_json: JsonGetFn,
    slug_or_url: str,
    max_event_markets: int = 10,
) -> tuple[str, str, str, str, list[dict[str, Any]]]:
    """Resolve a market or event slug/URL into Gamma market dicts.

    Returns (clean_slug, resolved_kind, event_title, event_slug, gamma_markets).
    """
    clean_slug = normalize_slug(slug_or_url)
    if not clean_slug:
        raise MarketNotFoundError(f"Invalid or empty slug: {slug_or_url!r}")

    m_payload = get_json(f"{GAMMA_BASE}/markets?" + urlencode({"slug": clean_slug}))
    if isinstance(m_payload, list) and m_payload:
        markets = [m for m in m_payload if isinstance(m, dict)]
        ev_slug = ""
        ev_title = ""
        if markets:
            evs = markets[0].get("events")
            if isinstance(evs, list) and evs and isinstance(evs[0], dict):
                ev_slug = str(evs[0].get("slug") or "")
                ev_title = str(evs[0].get("title") or "")
        return clean_slug, "market", ev_title, ev_slug, markets

    e_payload = get_json(f"{GAMMA_BASE}/events?" + urlencode({"slug": clean_slug}))
    if isinstance(e_payload, list) and e_payload and isinstance(e_payload[0], dict):
        ev = e_payload[0]
        event_title = str(ev.get("title") or clean_slug)
        event_slug = str(ev.get("slug") or clean_slug)
        raw_mkts = ev.get("markets") if isinstance(ev.get("markets"), list) else []
        open_mkts = [
            m for m in raw_mkts
            if isinstance(m, dict)
            and m.get("closed") is not True
            and m.get("active") is not False
        ]
        chosen = (open_mkts or [m for m in raw_mkts if isinstance(m, dict)])[:max_event_markets]
        if chosen:
            return clean_slug, "event", event_title, event_slug, chosen

    raise MarketNotFoundError(f"No Polymarket market or event found for slug {clean_slug!r}")


def discover_reward_markets(
    get_json: JsonGetFn,
    now: datetime,
    max_pages: int = 2,
) -> tuple[dict[str, dict[str, Any]], dict[str, Any]]:
    """Paginate CLOB /rewards/markets/multi (sorted DESC by rate_per_day)."""
    by_cid: dict[str, dict[str, Any]] = {}
    seen_cursors: set[str] = set()
    cursor: str | None = None
    meta: dict[str, Any] = {
        "pages_fetched": 0,
        "rows_seen": 0,
        "positive_pools": 0,
        "complete": False,
        "errors": [],
    }
    while meta["pages_fetched"] < max_pages:
        url = REWARD_MULTI_BASE + (
            "&" + urlencode({"next_cursor": cursor}) if cursor else ""
        )
        try:
            payload = get_json(url)
            if not isinstance(payload, dict) or not isinstance(payload.get("data"), list):
                raise ValueError("invalid reward page payload")
            meta["pages_fetched"] += 1
            positive_in_page = 0
            for item in payload["data"]:
                meta["rows_seen"] += 1
                try:
                    cid = str(item["condition_id"]).strip().lower()
                    if not cid or cid in by_cid:
                        continue
                    pool = pool_per_day(item, now)
                    min_sz = finite(item["rewards_min_size"])
                    v_cents = finite(item["rewards_max_spread"])
                except (KeyError, TypeError, ValueError):
                    continue
                entry = dict(item)
                entry["_pool_per_day"] = pool
                entry["_min_size"] = min_sz
                entry["_max_spread_cents"] = v_cents
                by_cid[cid] = entry
                if pool > 0:
                    meta["positive_pools"] += 1
                    positive_in_page += 1
            if payload["data"] and positive_in_page == 0 and meta["positive_pools"] > 0:
                meta["complete"] = True
                break
            next_cursor = payload.get("next_cursor")
            if not isinstance(next_cursor, str) or not next_cursor:
                break
            if next_cursor == "LTE=":
                meta["complete"] = True
                break
            if next_cursor in seen_cursors or not payload["data"]:
                break
            seen_cursors.add(next_cursor)
            cursor = next_cursor
        except Exception as exc:
            meta["errors"].append(f"{type(exc).__name__}: {exc}")
            break
    return by_cid, meta


def fetch_single_reward(
    get_json: JsonGetFn,
    condition_id: str,
    now: datetime,
) -> dict[str, Any]:
    """Query CLOB /rewards/markets/<cid>?sponsored=true for live reward config."""
    cid = condition_id.strip().lower()
    url = f"{CLOB_BASE}/rewards/markets/{cid}?sponsored=true"
    try:
        payload = get_json(url)
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return {
                "condition_id": cid,
                "rewards_config": [],
                "_pool_per_day": 0.0,
                "_min_size": 0.0,
                "_max_spread_cents": 0.0,
                "_halted_or_unlisted": True,
            }
        raise
    rows = payload.get("data") if isinstance(payload, dict) else None
    if isinstance(rows, list) and rows and isinstance(rows[0], dict):
        item = dict(rows[0])
        item["_pool_per_day"] = pool_per_day(item, now)
        item["_min_size"] = finite(item.get("rewards_min_size", 0.0))
        item["_max_spread_cents"] = finite(item.get("rewards_max_spread", 0.0))
        return item
    return {
        "condition_id": cid,
        "rewards_config": [],
        "_pool_per_day": 0.0,
        "_min_size": 0.0,
        "_max_spread_cents": 0.0,
        "_halted_or_unlisted": True,
    }


def evaluate_live_market(
    reward_item: dict[str, Any],
    *,
    gamma_market: dict[str, Any] | None,
    get_json: JsonGetFn,
    bankroll: float,
    utilization: float,
    now: datetime,
) -> dict[str, Any]:
    """Fetch live Gamma (if needed), YES/NO CLOB /book, and /prices-history, then audit."""
    cid = str(
        reward_item.get("condition_id")
        or (gamma_market or {}).get("conditionId")
        or ""
    ).strip().lower()
    slug = str(
        (gamma_market or {}).get("slug")
        or reward_item.get("market_slug")
        or "unknown"
    )
    event_slug = str(reward_item.get("event_slug") or "")
    question = str(
        (gamma_market or {}).get("question")
        or reward_item.get("question")
        or slug
    )

    try:
        if gamma_market is None and cid:
            g_url = f"{GAMMA_BASE}/markets?" + urlencode({"condition_ids": cid})
            g_payload = get_json(g_url)
            if isinstance(g_payload, list):
                matches = [
                    m for m in g_payload
                    if isinstance(m, dict)
                    and str(m.get("conditionId") or "").strip().lower() == cid
                ]
                if matches:
                    gamma_market = matches[0]

        if isinstance(gamma_market, dict):
            ev_list = gamma_market.get("events")
            if isinstance(ev_list, list) and ev_list and isinstance(ev_list[0], dict):
                if ev_list[0].get("slug"):
                    event_slug = str(ev_list[0]["slug"])
            slug = str(gamma_market.get("slug") or slug)
            question = str(gamma_market.get("question") or question)

        yes_tok, no_tok = extract_binary_tokens(gamma_market, reward_item)

        days_to_end = None
        if isinstance(gamma_market, dict) and gamma_market.get("endDate"):
            try:
                days_to_end = (
                    parse_iso_utc(gamma_market["endDate"]) - now
                ).total_seconds() / DAY_SECONDS
            except ValueError:
                days_to_end = None

        yes_book = get_json(f"{CLOB_BASE}/book?" + urlencode({"token_id": yes_tok}))
        no_book = get_json(f"{CLOB_BASE}/book?" + urlencode({"token_id": no_tok}))

        hist_data = None
        try:
            hist_payload = get_json(
                f"{CLOB_BASE}/prices-history?"
                + urlencode({"market": yes_tok, "interval": "1w", "fidelity": 60})
            )
            if isinstance(hist_payload, dict):
                hist_data = hist_payload.get("history")
        except Exception:
            hist_data = None

        pool_usd = float(
            reward_item["_pool_per_day"]
            if "_pool_per_day" in reward_item
            else pool_per_day(reward_item, now)
        )
        min_sz = float(
            reward_item["_min_size"]
            if "_min_size" in reward_item
            else finite(
                reward_item.get("rewards_min_size")
                or (gamma_market or {}).get("rewardsMinSize")
                or 0.0
            )
        )
        max_sp = float(
            reward_item["_max_spread_cents"]
            if "_max_spread_cents" in reward_item
            else finite(
                reward_item.get("rewards_max_spread")
                or (gamma_market or {}).get("rewardsMaxSpread")
                or 0.0
            )
        )

        return evaluate_pool_audit(
            condition_id=cid,
            slug=slug,
            event_slug=event_slug,
            question=question,
            pool_usd=pool_usd,
            rewards_min_size=min_sz,
            rewards_max_spread_cents=max_sp,
            yes_book=yes_book,
            no_book=no_book,
            history=hist_data,
            bankroll=bankroll,
            utilization=utilization,
            days_to_end=days_to_end,
            now=now,
        )
    except Exception as exc:
        return {
            "condition_id": cid,
            "slug": slug,
            "event_slug": event_slug,
            "question": question,
            "url": market_url(event_slug, slug),
            "status": "ERROR",
            "flags": ["EVALUATION_ERROR"],
            "error": f"{type(exc).__name__}: {exc}",
            "bankroll_usd": round(bankroll, 2),
            "pool_per_day_usd": round(float(reward_item.get("_pool_per_day", 0.0)), 4),
            "rewards_min_size": reward_item.get("_min_size"),
            "rewards_max_spread_cents": reward_item.get("_max_spread_cents"),
            "estimated_daily_usd": 0.0,
            "effective_daily_usd": 0.0,
            "forfeited_midnight_utc": True,
            "stable_72h_anti007": False,
        }


# ---------------------------------------------------------------------------
# UMA Resolution Rule Risk Engine (Tool 3)
# ---------------------------------------------------------------------------

def _split_sentences(text: str) -> list[str]:
    cleaned = re.sub(r"\r\n?", "\n", str(text or "")).strip()
    if not cleaned:
        return []
    parts: list[str] = []
    for block in cleaned.split("\n"):
        block = block.strip()
        if not block:
            continue
        for sent in re.split(r"(?<=[.!?])\s+(?=[A-Z0-9\"“])", block):
            s = sent.strip()
            if s:
                parts.append(s)
    return parts


def extract_rule_cutoff_dates(description: str) -> list[tuple[date, str]]:
    """Extract explicit calendar dates from verbatim UMA rule text with surrounding clauses."""
    found: list[tuple[date, str]] = []
    sentences = _split_sentences(description)
    for sent in sentences:
        # Prefer sentences that describe resolution / cutoff deadlines, or keep all valid dates
        is_cutoff_sent = bool(RE_CUTOFF_CONTEXT.search(sent))
        candidates: list[date] = []

        for m in RE_DATE_MDY.finditer(sent):
            month_num = MONTH_MAP.get(m.group(1).lower().rstrip("."))
            day_num = int(m.group(2))
            year_num = int(m.group(3))
            if month_num:
                try:
                    candidates.append(date(year_num, month_num, day_num))
                except ValueError:
                    pass

        for m in RE_DATE_DMY.finditer(sent):
            day_num = int(m.group(1))
            month_num = MONTH_MAP.get(m.group(2).lower().rstrip("."))
            year_num = int(m.group(3))
            if month_num:
                try:
                    candidates.append(date(year_num, month_num, day_num))
                except ValueError:
                    pass

        for m in RE_DATE_ISO.finditer(sent):
            try:
                candidates.append(date(int(m.group(1)), int(m.group(2)), int(m.group(3))))
            except ValueError:
                pass

        for dt in candidates:
            if is_cutoff_sent or len(sentences) <= 2:
                found.append((dt, sent))

    # Fallback: if no sentence matched RE_CUTOFF_CONTEXT, still inspect all dates in text
    if not found:
        for sent in sentences:
            for m in RE_DATE_MDY.finditer(sent):
                month_num = MONTH_MAP.get(m.group(1).lower().rstrip("."))
                if month_num:
                    try:
                        found.append((date(int(m.group(3)), month_num, int(m.group(2))), sent))
                    except ValueError:
                        pass
            for m in RE_DATE_DMY.finditer(sent):
                month_num = MONTH_MAP.get(m.group(2).lower().rstrip("."))
                if month_num:
                    try:
                        found.append((date(int(m.group(3)), month_num, int(m.group(1))), sent))
                    except ValueError:
                        pass
            for m in RE_DATE_ISO.finditer(sent):
                try:
                    found.append((date(int(m.group(1)), int(m.group(2)), int(m.group(3))), sent))
                except ValueError:
                    pass

    return found


def evaluate_uma_resolution_risk(
    *,
    gamma_market: dict[str, Any],
    yes_clob: dict[str, Any] | None,
    no_clob: dict[str, Any] | None,
    event_slug: str = "",
    now: datetime | None = None,
) -> dict[str, Any]:
    """Pure deterministic UMA resolution wording & metadata discrepancy audit."""
    now = now or utc_now()
    cid = str(gamma_market.get("conditionId") or "").strip().lower()
    slug = str(gamma_market.get("slug") or "unknown")
    question = str(gamma_market.get("question") or slug)
    description = str(gamma_market.get("description") or "").strip()
    resolution_source = str(gamma_market.get("resolutionSource") or "").strip()
    uma_status = str(gamma_market.get("umaResolutionStatus") or "").strip()

    if not event_slug:
        evs = gamma_market.get("events")
        if isinstance(evs, list) and evs and isinstance(evs[0], dict):
            event_slug = str(evs[0].get("slug") or "")

    end_date_raw = str(gamma_market.get("endDate") or "").strip()
    end_dt: datetime | None = None
    days_to_gamma_end: float | None = None
    if end_date_raw:
        try:
            end_dt = parse_iso_utc(end_date_raw)
            days_to_gamma_end = round((end_dt - now).total_seconds() / DAY_SECONDS, 2)
        except ValueError:
            end_dt = None

    vol_24h = None
    vol_total = None
    for key, target in (("volume24hr", "24h"), ("volumeNum", "total"), ("volume", "total")):
        val = gamma_market.get(key)
        if val is not None:
            try:
                num = round(finite(val), 2)
                if target == "24h" and vol_24h is None:
                    vol_24h = num
                elif target == "total" and vol_total is None:
                    vol_total = num
            except ValueError:
                pass

    findings: list[dict[str, Any]] = []
    risk_codes: list[str] = []
    score = 0

    def _add(code: str, severity: str, points: int, summary: str, clause: str = "") -> None:
        nonlocal score
        if code not in risk_codes:
            risk_codes.append(code)
            score = min(100, score + points)
        findings.append(
            {
                "code": code,
                "severity": severity,
                "summary": summary,
                "verbatim_clause": clause[:420] if clause else "",
            }
        )

    # 1. Gamma endDate vs future verbatim UMA rule cutoff discrepancy
    rule_dates = extract_rule_cutoff_dates(description)
    latest_rule_date: date | None = None
    latest_rule_clause = ""
    if rule_dates:
        latest_rule_date, latest_rule_clause = max(rule_dates, key=lambda pair: pair[0])

    metadata_vs_rule_gap_days: int | None = None
    if end_dt is not None and latest_rule_date is not None:
        metadata_vs_rule_gap_days = (latest_rule_date - end_dt.date()).days
        rule_is_future = latest_rule_date > now.date()
        gamma_is_past = end_dt < now
        if rule_is_future and metadata_vs_rule_gap_days >= STALE_ENDDATE_GAP_DAYS:
            approx_months = round(metadata_vs_rule_gap_days / 30.4375, 1)
            past_note = (
                f"Gamma endDate ({end_dt.date().isoformat()}) is already {abs(days_to_gamma_end or 0):.1f}d in the past, "
                if gamma_is_past
                else f"Gamma endDate ({end_dt.date().isoformat()}) ends "
            )
            _add(
                "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF",
                "CRITICAL",
                45,
                (
                    f"{past_note}while verbatim UMA rule extends resolution cutoff to "
                    f"{latest_rule_date.isoformat()} (+{metadata_vs_rule_gap_days}d / ~{approx_months} months later). "
                    "Do NOT treat Gamma endDate as market settlement cutoff."
                ),
                latest_rule_clause,
            )

    # 2. Past Gamma endDate while CLOB orderbook still actively trades
    if (
        end_dt is not None
        and end_dt < now
        and yes_clob is not None
        and yes_clob.get("mid") is not None
        and 0.02 <= float(yes_clob["mid"]) <= 0.98
        and "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF" not in risk_codes
    ):
        _add(
            "PAST_METADATA_ENDDATE_ACTIVE_TRADING",
            "HIGH",
            30,
            (
                f"Gamma endDate ({end_dt.date().isoformat()}) is in the past ({days_to_gamma_end}d) "
                f"while live CLOB YES mid={yes_clob['mid']} remains actively traded "
                f"(top3 bid depth=${yes_clob.get('top3_bid_depth_usd', 0):.2f})."
            ),
            latest_rule_clause,
        )

    # 3. Post-hoc Clarification / Additional context / Update overrides
    sentences = _split_sentences(description)
    clarification_clauses = [s for s in sentences if RE_CLARIFICATION.search(s)]
    if clarification_clauses:
        _add(
            "POST_HOC_CLARIFICATION_OVERRIDE",
            "HIGH",
            25,
            (
                f"Detected {len(clarification_clauses)} post-hoc Clarification/Additional context "
                "clause(s) in verbatim UMA description that can override headline assumptions."
            ),
            clarification_clauses[0],
        )

    # 4. Single-exchange sole-source candle/wick rules (e.g., Binance 1m Low)
    sole_clauses = [
        s for s in sentences if RE_SOLE_EXCHANGE.search(s) and RE_CANDLE_DETAIL.search(s)
    ]
    if not sole_clauses and RE_SOLE_EXCHANGE.search(description) and RE_CANDLE_DETAIL.search(description):
        sole_clauses = [s for s in sentences if RE_SOLE_EXCHANGE.search(s)][:1]
    if sole_clauses:
        ex_match = RE_SOLE_EXCHANGE.search(sole_clauses[0])
        ex_name = ex_match.group(1) if ex_match else "single exchange"
        _add(
            "SINGLE_EXCHANGE_SOLE_SOURCE",
            "HIGH",
            20,
            (
                f"Resolution relies on a single-exchange candle/price feed ({ex_name}) — "
                "exposed to 1-minute flash wicks, pair delisting, or exchange-specific anomalies."
            ),
            sole_clauses[0],
        )

    # 5. Ambiguous consensus-of-credible-reporting / subjective wording
    ambig_clauses = [s for s in sentences if RE_AMBIGUOUS_CONSENSUS.search(s)]
    if ambig_clauses:
        _add(
            "AMBIGUOUS_CONSENSUS_REPORTING",
            "HIGH",
            25,
            (
                "Verbatim rule relies on subjective 'consensus of credible reporting' / discretionary "
                "wording — elevated UMA OO dispute and multi-day settlement lock risk."
            ),
            ambig_clauses[0],
        )

    # 6. Announcement vs formal/sworn-in/legally-binding completion trap
    formal_clauses = [s for s in sentences if RE_FORMAL_VS_ANNOUNCEMENT.search(s)]
    if formal_clauses:
        _add(
            "FORMAL_COMPLETION_VS_ANNOUNCEMENT_TRAP",
            "MEDIUM",
            15,
            (
                "Rule requires formal execution/swearing-in/binding action rather than mere media "
                "announcement — headline spikes can violently revert."
            ),
            formal_clauses[0],
        )

    # 7. Missing or blank primary resolutionSource
    if not resolution_source:
        _add(
            "MISSING_RESOLUTION_SOURCE",
            "MEDIUM",
            15,
            "Gamma resolutionSource field is empty (''); traders must verify primary source inside description.",
            "",
        )

    if score >= 60 or any(f["severity"] == "CRITICAL" for f in findings):
        risk_tier = "CRITICAL"
    elif score >= 40:
        risk_tier = "HIGH"
    elif score >= 15:
        risk_tier = "MEDIUM"
    else:
        risk_tier = "LOW"

    return {
        "condition_id": cid,
        "slug": slug,
        "event_slug": event_slug,
        "question": question,
        "url": market_url(event_slug, slug),
        "risk_score": score,
        "risk_tier": risk_tier,
        "risk_codes": risk_codes,
        "findings": findings,
        "metadata": {
            "gamma_end_date": end_date_raw or None,
            "days_to_gamma_end": days_to_gamma_end,
            "latest_rule_cutoff_date": latest_rule_date.isoformat() if latest_rule_date else None,
            "metadata_vs_rule_gap_days": metadata_vs_rule_gap_days,
            "resolution_source": resolution_source,
            "uma_resolution_status": uma_status or None,
            "volume_24h_usd": vol_24h,
            "volume_total_usd": vol_total,
            "closed": bool(gamma_market.get("closed")) if gamma_market.get("closed") is not None else None,
            "active": bool(gamma_market.get("active")) if gamma_market.get("active") is not None else None,
        },
        "clob_snapshot": {
            "yes": yes_clob,
            "no": no_clob,
        },
        "verbatim_description": description,
    }


# ---------------------------------------------------------------------------
# Baseline Snapshot & Silent Assassin Diff Engine (Tool 4)
# ---------------------------------------------------------------------------

def build_baseline_snapshot(
    current_by_cid: dict[str, dict[str, Any]],
    now: datetime,
) -> dict[str, Any]:
    """Serialize live positive-reward catalog to a compact baseline JSON file."""
    markets: dict[str, dict[str, Any]] = {}
    for cid, item in sorted(current_by_cid.items()):
        pool = float(item.get("_pool_per_day", 0.0))
        if pool <= 0:
            continue
        markets[cid] = {
            "condition_id": cid,
            "slug": str(item.get("market_slug") or "unknown"),
            "event_slug": str(item.get("event_slug") or ""),
            "question": str(item.get("question") or item.get("market_slug") or ""),
            "pool_per_day": round(pool, 4),
            "min_size": float(item.get("_min_size", 0.0)),
            "max_spread_cents": round(float(item.get("_max_spread_cents", 0.0)), 4),
            "observed_at": now.isoformat(),
        }
    return {
        "schema_version": 1,
        "tool": SERVER_NAME,
        "generated_utc": now.isoformat(),
        "market_count": len(markets),
        "markets": markets,
    }


def load_baseline_snapshot(path: Path | str) -> dict[str, dict[str, Any]]:
    """Load a previously saved baseline JSON file (compatible with polyshield-check)."""
    p = validate_baseline_path(str(path))
    if not p.exists() or not p.is_file():
        raise BaselineError(f"Baseline file does not exist: {p}")
    try:
        payload = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception as exc:
        raise BaselineError(f"Failed to parse baseline JSON {p}: {exc}") from exc
    if not isinstance(payload, dict) or not isinstance(payload.get("markets"), dict):
        raise BaselineError(f"Invalid baseline schema in {p}: expected object with 'markets' dict")

    records: dict[str, dict[str, Any]] = {}
    for raw_cid, row in payload["markets"].items():
        if not isinstance(row, dict):
            continue
        cid = str(raw_cid or row.get("condition_id") or "").strip().lower()
        if not cid:
            continue
        try:
            records[cid] = {
                "condition_id": cid,
                "slug": str(row.get("slug") or "unknown"),
                "event_slug": str(row.get("event_slug") or ""),
                "question": str(row.get("question") or row.get("slug") or ""),
                "pool_per_day": finite(row["pool_per_day"]),
                "min_size": finite(row["min_size"]),
                "max_spread_cents": round(finite(row["max_spread_cents"]), 4),
                "observed_at": str(row.get("observed_at") or payload.get("generated_utc") or ""),
            }
        except (KeyError, TypeError, ValueError):
            continue
    return records


def diff_baselines(
    current_by_cid: dict[str, dict[str, Any]],
    baseline_by_cid: dict[str, dict[str, Any]],
    *,
    now: datetime,
    catalog_complete: bool = False,
    pool_cut_threshold: float = SILENT_CUT_THRESHOLD,
    spread_tighten_cents: float = SPREAD_TIGHTEN_CENTS,
) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Detect Silent Assassins: minSize hikes, >=30% cuts, -100% halts, spread tightening."""
    detections: list[dict[str, Any]] = []
    compared = 0
    unseen = 0
    trigger_counts: Counter[str] = Counter()

    for cid, base in baseline_by_cid.items():
        curr = current_by_cid.get(cid)
        if curr is None:
            if catalog_complete and float(base["pool_per_day"]) > 0:
                curr = {
                    "condition_id": cid,
                    "market_slug": base.get("slug"),
                    "event_slug": base.get("event_slug"),
                    "question": base.get("question"),
                    "_pool_per_day": 0.0,
                    "_min_size": 0.0,
                    "_max_spread_cents": 0.0,
                }
            else:
                unseen += 1
                continue

        compared += 1
        base_pool = float(base["pool_per_day"])
        base_min = float(base["min_size"])
        base_spread = float(base["max_spread_cents"])

        curr_pool = float(curr.get("_pool_per_day", 0.0))
        curr_min = float(curr.get("_min_size", 0.0))
        curr_spread = float(curr.get("_max_spread_cents", 0.0))

        triggers: list[str] = []
        notes: list[str] = []

        if curr_min > base_min + 1e-9:
            triggers.append("MIN_SIZE_HIKE")
            notes.append(
                f"rewardsMinSize {base_min:g}->{curr_min:g} sh (smaller resting bids silently drop to scoring=false)"
            )

        pool_pct_change = ((curr_pool - base_pool) / base_pool * 100.0) if base_pool > 0 else 0.0
        if base_pool > 0 and curr_pool <= 0:
            triggers.append("POOL_HALTED")
            notes.append(f"Daily reward pool halted ${base_pool:.2f}->$0.00 (-100%)")
        elif base_pool > 0 and (base_pool - curr_pool) / base_pool >= pool_cut_threshold - 1e-9:
            triggers.append("POOL_CUT_30PCT")
            cut_pct = (base_pool - curr_pool) / base_pool * 100.0
            notes.append(
                f"Daily reward pool cut -{cut_pct:.1f}% (${base_pool:.2f}->${curr_pool:.2f}/day)"
            )

        if (
            curr_pool > 0
            and curr_spread > 0
            and (base_spread - curr_spread) >= spread_tighten_cents - 1e-9
        ):
            triggers.append("MAX_SPREAD_TIGHTENED")
            notes.append(
                f"rewardsMaxSpread tightened {base_spread:.2f}c->{curr_spread:.2f}c"
            )

        if not triggers:
            continue

        for t in triggers:
            trigger_counts[t] += 1

        slug = str(curr.get("market_slug") or base.get("slug") or "unknown")
        event_slug = str(curr.get("event_slug") or base.get("event_slug") or "")
        question = str(curr.get("question") or base.get("question") or slug)

        severity = (
            (50.0 if "MIN_SIZE_HIKE" in triggers else 0.0)
            + (35.0 if "POOL_HALTED" in triggers else 0.0)
            + (30.0 if "POOL_CUT_30PCT" in triggers else 0.0)
            + (20.0 if "MAX_SPREAD_TIGHTENED" in triggers else 0.0)
            + min(25.0, math.log1p(max(0.0, base_pool)) * 4.0)
        )

        detections.append(
            {
                "condition_id": cid,
                "slug": slug,
                "event_slug": event_slug,
                "question": question,
                "url": market_url(event_slug, slug),
                "triggers": triggers,
                "severity_score": round(severity, 2),
                "summary": "; ".join(notes),
                "baseline": {
                    "pool_per_day": round(base_pool, 4),
                    "min_size": base_min,
                    "max_spread_cents": round(base_spread, 4),
                    "observed_at": base.get("observed_at"),
                },
                "current": {
                    "pool_per_day": round(curr_pool, 4),
                    "min_size": curr_min,
                    "max_spread_cents": round(curr_spread, 4),
                    "observed_at": now.isoformat(),
                },
                "deltas": {
                    "pool_usd_delta": round(curr_pool - base_pool, 4),
                    "pool_pct_change": round(pool_pct_change, 2),
                    "min_size_delta": round(curr_min - base_min, 4),
                    "max_spread_cents_delta": round(curr_spread - base_spread, 4),
                },
            }
        )

    detections.sort(
        key=lambda r: (-r["severity_score"], -r["baseline"]["pool_per_day"], r["slug"])
    )
    stats = {
        "baseline_markets": len(baseline_by_cid),
        "compared": compared,
        "unseen_not_probed": unseen,
        "silent_assassins_found": len(detections),
        "min_size_hikes": trigger_counts["MIN_SIZE_HIKE"],
        "pools_halted": trigger_counts["POOL_HALTED"],
        "pools_cut_30pct": trigger_counts["POOL_CUT_30PCT"],
        "max_spread_tightened": trigger_counts["MAX_SPREAD_TIGHTENED"],
    }
    return detections, stats


# ---------------------------------------------------------------------------
# The 5 MCP Tool Implementations
# ---------------------------------------------------------------------------

def _validate_positive_float(name: str, value: Any, *, min_val: float, max_val: float) -> float:
    try:
        num = finite(value)
    except ValueError as exc:
        raise ValidationError(f"{name} must be a finite number") from exc
    if not (min_val <= num <= max_val):
        raise ValidationError(f"{name} must be between {min_val} and {max_val} (got {num})")
    return num


def _validate_int(name: str, value: Any, *, min_val: int, max_val: int) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValidationError(f"{name} must be an integer")
    num = int(value)
    if num != value or not (min_val <= num <= max_val):
        raise ValidationError(f"{name} must be an integer between {min_val} and {max_val}")
    return num


def tool_audit_lp_pool(
    *,
    slug_or_url: str,
    bankroll_usd: float = 500.0,
    utilization: float = 0.80,
    get_json: JsonGetFn,
    now: datetime | None = None,
    workers: int = 4,
) -> dict[str, Any]:
    """Tool 1: Deep LP audit of a single Polymarket market or multi-market event."""
    now = now or utc_now()
    if not isinstance(slug_or_url, str) or not slug_or_url.strip():
        raise ValidationError("slug_or_url must be a non-empty string")
    bankroll = _validate_positive_float("bankroll_usd", bankroll_usd, min_val=1.0, max_val=10_000_000.0)
    util = _validate_positive_float("utilization", utilization, min_val=0.05, max_val=1.0)

    clean_slug, kind, event_title, event_slug, gamma_markets = resolve_gamma_slug(
        get_json, slug_or_url, max_event_markets=10
    )

    def _audit_one(gm: dict[str, Any]) -> dict[str, Any]:
        cid = str(gm.get("conditionId") or "").strip().lower()
        rew = fetch_single_reward(get_json, cid, now) if cid else {}
        if event_slug and not rew.get("event_slug"):
            rew["event_slug"] = event_slug
        return evaluate_live_market(
            rew,
            gamma_market=gm,
            get_json=get_json,
            bankroll=bankroll,
            utilization=util,
            now=now,
        )

    audits: list[dict[str, Any]] = []
    if len(gamma_markets) == 1:
        audits.append(_audit_one(gamma_markets[0]))
    else:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(gamma_markets)))) as ex:
            futs = [ex.submit(_audit_one, gm) for gm in gamma_markets]
            for fut in as_completed(futs):
                audits.append(fut.result())

    audits.sort(
        key=lambda r: (
            -float(r.get("effective_daily_usd") or 0.0),
            -float(r.get("pool_per_day_usd") or 0.0),
            r.get("slug") or "",
        )
    )

    return {
        "tool": "audit_lp_pool",
        "server": SERVER_NAME,
        "version": __version__,
        "generated_utc": now.isoformat(),
        "requested_slug": clean_slug,
        "resolved_kind": kind,
        "event_title": event_title,
        "event_slug": event_slug,
        "bankroll_usd": round(bankroll, 2),
        "utilization": round(util, 4),
        "forfeiture_cliff_usd": FORFEITURE_CLIFF_USD,
        "anti007_max_72h_range_cents": ANTI007_MAX_RANGE_72H_CENTS,
        "markets_audited": len(audits),
        "audits": audits,
        "links": PUBLIC_LINKS,
    }


def tool_scan_top_lp_pools(
    *,
    bankroll_usd: float = 500.0,
    limit: int = 20,
    only_ultra_stable: bool = False,
    get_json: JsonGetFn,
    now: datetime | None = None,
    workers: int = 6,
) -> dict[str, Any]:
    """Tool 2: Scan top live Polymarket LP reward pools for a given bankroll."""
    now = now or utc_now()
    bankroll = _validate_positive_float("bankroll_usd", bankroll_usd, min_val=1.0, max_val=10_000_000.0)
    lim = _validate_int("limit", limit, min_val=1, max_val=60)
    if not isinstance(only_ultra_stable, bool):
        raise ValidationError("only_ultra_stable must be a boolean")

    current_by_cid, discovery = discover_reward_markets(get_json, now=now, max_pages=2)
    if not current_by_cid and discovery["errors"]:
        raise PolyShieldError(
            "Failed to fetch Polymarket rewards catalog: " + "; ".join(discovery["errors"])
        )

    ranked = sorted(
        (m for m in current_by_cid.values() if float(m.get("_pool_per_day", 0.0)) > 0),
        key=lambda m: (-float(m.get("_pool_per_day", 0.0)), str(m.get("market_slug") or "")),
    )[:lim]

    results: list[dict[str, Any]] = []
    if ranked:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(ranked)))) as ex:
            futs = [
                ex.submit(
                    evaluate_live_market,
                    item,
                    gamma_market=None,
                    get_json=get_json,
                    bankroll=bankroll,
                    utilization=0.80,
                    now=now,
                )
                for item in ranked
            ]
            for fut in as_completed(futs):
                results.append(fut.result())

    status_rank = {
        "PASS": 0,
        "WARN_VOLATILE": 1,
        "FORFEITED_LT_1USD": 2,
        "FAIL_MIN_SIZE": 3,
        "OUT_OF_BAND": 4,
        "INACTIVE": 5,
        "ERROR": 6,
    }
    results.sort(
        key=lambda r: (
            status_rank.get(r["status"], 9),
            -float(r.get("effective_daily_usd") or 0.0),
            -float(r.get("estimated_daily_usd") or 0.0),
            -float(r.get("pool_per_day_usd") or 0.0),
            r.get("slug") or "",
        )
    )

    counts = Counter(r["status"] for r in results)
    filtered = [r for r in results if r.get("stable_72h_anti007") is True] if only_ultra_stable else results

    summary = {
        "evaluated": len(results),
        "returned": len(filtered),
        "only_ultra_stable": only_ultra_stable,
        "pass_stable": counts["PASS"],
        "warn_volatile": counts["WARN_VOLATILE"],
        "forfeited_lt_1usd": counts["FORFEITED_LT_1USD"],
        "fail_min_size": counts["FAIL_MIN_SIZE"],
        "out_of_band_or_inactive": counts["OUT_OF_BAND"] + counts["INACTIVE"],
        "errors": counts["ERROR"],
        "total_forfeiting_to_zero": sum(
            1 for r in results if r.get("forfeited_midnight_utc") is True
        ),
        "failed_anti007_72h": sum(
            1 for r in results if r.get("stable_72h_anti007") is False and r["status"] != "ERROR"
        ),
    }

    return {
        "tool": "scan_top_lp_pools",
        "server": SERVER_NAME,
        "version": __version__,
        "generated_utc": now.isoformat(),
        "bankroll_usd": round(bankroll, 2),
        "utilization": 0.80,
        "forfeiture_cliff_usd": FORFEITURE_CLIFF_USD,
        "anti007_max_72h_range_cents": ANTI007_MAX_RANGE_72H_CENTS,
        "discovery": discovery,
        "summary": summary,
        "pools": filtered,
        "links": PUBLIC_LINKS,
    }


def tool_audit_uma_resolution_risk(
    *,
    slug_or_url: str,
    get_json: JsonGetFn,
    now: datetime | None = None,
    workers: int = 4,
) -> dict[str, Any]:
    """Tool 3: Verbatim UMA resolution rule & Gamma endDate discrepancy audit."""
    now = now or utc_now()
    if not isinstance(slug_or_url, str) or not slug_or_url.strip():
        raise ValidationError("slug_or_url must be a non-empty string")

    clean_slug, kind, event_title, event_slug, gamma_markets = resolve_gamma_slug(
        get_json, slug_or_url, max_event_markets=10
    )

    def _audit_uma_one(gm: dict[str, Any]) -> dict[str, Any]:
        yes_clob = None
        no_clob = None
        try:
            yes_tok, no_tok = extract_binary_tokens(gm, None)
            try:
                yes_raw = get_json(f"{CLOB_BASE}/book?" + urlencode({"token_id": yes_tok}))
                yes_clob = summarize_clob_side(yes_raw)
            except Exception:
                yes_clob = None
            try:
                no_raw = get_json(f"{CLOB_BASE}/book?" + urlencode({"token_id": no_tok}))
                no_clob = summarize_clob_side(no_raw)
            except Exception:
                no_clob = None
        except Exception:
            pass
        return evaluate_uma_resolution_risk(
            gamma_market=gm,
            yes_clob=yes_clob,
            no_clob=no_clob,
            event_slug=event_slug,
            now=now,
        )

    audits: list[dict[str, Any]] = []
    if len(gamma_markets) == 1:
        audits.append(_audit_uma_one(gamma_markets[0]))
    else:
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(gamma_markets)))) as ex:
            futs = [ex.submit(_audit_uma_one, gm) for gm in gamma_markets]
            for fut in as_completed(futs):
                audits.append(fut.result())

    audits.sort(key=lambda r: (-int(r.get("risk_score") or 0), r.get("slug") or ""))
    highest_score = max((int(a.get("risk_score") or 0) for a in audits), default=0)
    all_codes = sorted({c for a in audits for c in (a.get("risk_codes") or [])})

    return {
        "tool": "audit_uma_resolution_risk",
        "server": SERVER_NAME,
        "version": __version__,
        "generated_utc": now.isoformat(),
        "requested_slug": clean_slug,
        "resolved_kind": kind,
        "event_title": event_title,
        "event_slug": event_slug,
        "markets_audited": len(audits),
        "highest_risk_score": highest_score,
        "all_risk_codes": all_codes,
        "audits": audits,
        "links": PUBLIC_LINKS,
    }


def tool_check_silent_assassin_drift(
    *,
    baseline_path: str,
    save_current_path: str = "",
    limit: int = 200,
    get_json: JsonGetFn,
    now: datetime | None = None,
    workers: int = 6,
    max_missing_probes: int = 25,
) -> dict[str, Any]:
    """Tool 4: Compare live reward catalog vs saved baseline JSON (and/or save current)."""
    now = now or utc_now()
    if not isinstance(baseline_path, str):
        raise ValidationError("baseline_path must be a string")
    if not isinstance(save_current_path, str):
        raise ValidationError("save_current_path must be a string")
    lim = _validate_int("limit", limit, min_val=1, max_val=2000)

    clean_base = baseline_path.strip()
    clean_save = save_current_path.strip()
    if not clean_base and not clean_save:
        raise ValidationError("Provide baseline_path to diff against or save_current_path to create a baseline")

    # Validate paths BEFORE making any network calls
    base_p = validate_baseline_path(clean_base) if clean_base else None
    save_p = validate_baseline_path(clean_save) if clean_save else None

    max_pages = max(1, min(6, math.ceil(lim / 500) + 1))
    current_by_cid, discovery = discover_reward_markets(get_json, now=now, max_pages=max_pages)
    if not current_by_cid and discovery["errors"]:
        raise PolyShieldError(
            "Failed to fetch Polymarket rewards catalog: " + "; ".join(discovery["errors"])
        )

    # Cap catalog size to top `limit` positive pools if saving/comparing a bounded slice
    top_items = sorted(
        current_by_cid.values(),
        key=lambda m: (-float(m.get("_pool_per_day", 0.0)), str(m.get("market_slug") or "")),
    )[:lim]
    bounded_by_cid = {str(m["condition_id"]).strip().lower(): m for m in top_items}

    saved_file: str | None = None
    saved_count = 0

    if base_p is None or (not base_p.exists() and save_p is not None):
        target = save_p if save_p is not None else base_p
        assert target is not None
        snap = build_baseline_snapshot(bounded_by_cid, now)
        written = atomic_write_json(target, snap)
        saved_file = str(written)
        saved_count = snap["market_count"]
        return {
            "tool": "check_silent_assassin_drift",
            "server": SERVER_NAME,
            "version": __version__,
            "mode": "baseline_created",
            "generated_utc": now.isoformat(),
            "saved_baseline_path": saved_file,
            "saved_market_count": saved_count,
            "discovery": discovery,
            "silent_assassins": [],
            "note": (
                "Baseline snapshot saved. Re-run check_silent_assassin_drift later with this "
                "baseline_path to detect rewardsMinSize hikes, >=30% pool cuts, -100% halts, "
                "and rewardsMaxSpread tightenings."
            ),
            "links": PUBLIC_LINKS,
        }

    baseline_by_cid = load_baseline_snapshot(base_p)

    # Probe missing baseline pools to distinguish -100% halts from pagination boundaries
    missing_cids = sorted(cid for cid in baseline_by_cid if cid not in current_by_cid)
    probed = 0
    if missing_cids and max_missing_probes > 0:
        targets = missing_cids[:max_missing_probes]
        with ThreadPoolExecutor(max_workers=max(1, min(workers, len(targets)))) as ex:
            futs = {ex.submit(fetch_single_reward, get_json, cid, now): cid for cid in targets}
            for fut in as_completed(futs):
                cid = futs[fut]
                try:
                    current_by_cid[cid] = fut.result()
                    probed += 1
                except Exception:
                    pass

    detections, stats = diff_baselines(
        current_by_cid,
        baseline_by_cid,
        now=now,
        catalog_complete=bool(discovery.get("complete")),
    )
    stats["missing_baseline_probed"] = probed

    if save_p is not None:
        snap = build_baseline_snapshot(bounded_by_cid, now)
        written = atomic_write_json(save_p, snap)
        saved_file = str(written)
        saved_count = snap["market_count"]

    return {
        "tool": "check_silent_assassin_drift",
        "server": SERVER_NAME,
        "version": __version__,
        "mode": "diff",
        "generated_utc": now.isoformat(),
        "baseline_file": base_p.name,
        "saved_current_path": saved_file,
        "saved_market_count": saved_count if saved_file else None,
        "discovery": discovery,
        "summary": stats,
        "silent_assassins": detections[:lim],
        "links": PUBLIC_LINKS,
    }


def tool_get_polyshield_live_snapshot(
    *,
    get_json: JsonGetFn,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Tool 5: Fetch live PolyShield Radar feed.json and return compact KPI + top tables."""
    now = now or utc_now()
    feed = get_json(RADAR_FEED_URL)
    if not isinstance(feed, dict):
        raise PolyShieldError("Unexpected response format from PolyShield live feed")

    kpis = feed.get("kpis") if isinstance(feed.get("kpis"), dict) else {}
    modules = feed.get("modules") if isinstance(feed.get("modules"), dict) else {}

    raw_calc = modules.get("calculator_pools") if isinstance(modules.get("calculator_pools"), list) else []
    ultra_stable: list[dict[str, Any]] = []
    for row in raw_calc:
        if not isinstance(row, dict):
            continue
        if row.get("ultra_stable_anti007") is not True:
            continue
        ultra_stable.append(
            {
                "slug": row.get("slug"),
                "question": row.get("question"),
                "url": row.get("clean_url") or market_url("", row.get("slug")),
                "pool_per_day_usd": row.get("pool_per_day"),
                "estimated_daily_at_500_usd": row.get("estimated_daily_usd"),
                "min_size": row.get("min_size"),
                "max_spread_cents": row.get("max_spread_cents"),
                "min_bankroll_for_1usd_daily": row.get("min_bankroll_for_1usd_daily"),
                "range_72h_cents": row.get("range_72h_cents"),
                "yes_spread_cents": row.get("yes_spread_cents"),
                "resolution_risk_tier": row.get("resolution_risk_tier"),
            }
        )
        if len(ultra_stable) >= 10:
            break

    raw_sa = modules.get("silent_assassins") if isinstance(modules.get("silent_assassins"), list) else []
    top_sa: list[dict[str, Any]] = []
    for row in raw_sa[:10]:
        if not isinstance(row, dict):
            continue
        top_sa.append(
            {
                "slug": row.get("slug"),
                "question": row.get("question"),
                "url": row.get("clean_url") or market_url("", row.get("slug")),
                "triggers": row.get("triggers") or [],
                "is_halted": bool(row.get("is_halted")),
                "severity_score": row.get("severity_score"),
                "summary": row.get("summary_en") or row.get("summary") or "",
                "baseline": row.get("baseline"),
                "current": row.get("current"),
            }
        )

    raw_traps = modules.get("resolution_traps") if isinstance(modules.get("resolution_traps"), list) else []
    top_traps: list[dict[str, Any]] = []
    for row in raw_traps[:5]:
        if not isinstance(row, dict):
            continue
        top_traps.append(
            {
                "slug": row.get("slug"),
                "question": row.get("question"),
                "url": row.get("clean_url") or market_url("", row.get("slug")),
                "risk_score": row.get("risk_score"),
                "risk_tier": row.get("risk_tier"),
                "trap_codes": row.get("trap_codes") or [],
                "volume_24h_usd": row.get("volume_24h_usd"),
            }
        )

    return {
        "tool": "get_polyshield_live_snapshot",
        "server": SERVER_NAME,
        "version": __version__,
        "fetched_utc": now.isoformat(),
        "feed_source": RADAR_FEED_URL,
        "feed_generated_at": feed.get("generated_at"),
        "edition_id": feed.get("edition_id"),
        "kpis": kpis,
        "top_ultra_stable_pools": ultra_stable,
        "top_silent_assassins": top_sa,
        "top_resolution_traps": top_traps,
        "links": PUBLIC_LINKS,
    }


# ---------------------------------------------------------------------------
# MCP Tool Definitions (Strict JSON Schemas)
# ---------------------------------------------------------------------------

TOOL_DEFINITIONS: list[dict[str, Any]] = [
    {
        "name": "audit_lp_pool",
        "description": (
            "Deep live Polymarket LP audit for a market or event slug/URL. Fetches live Gamma "
            "metadata + CLOB YES/NO orderbooks + 72h price history, computing exact quadratic "
            "LP score S(v,s)=((v-s)/v)^2, two-sided Q_min, rewardsMinSize (scoring=true/false), "
            "00:00 UTC <$1.00/day forfeiture cliff, exact min_bankroll_for_1usd_daily, and "
            "[ANTI-007] 72h stability (<=3.0c). Strictly read-only public GET."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug_or_url": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "Polymarket market slug, event slug, or full polymarket.com URL "
                        "(e.g. 'h100-average-rental-price-in-march-2027')."
                    ),
                },
                "bankroll_usd": {
                    "type": "number",
                    "minimum": 1.0,
                    "maximum": 10000000.0,
                    "default": 500.0,
                    "description": "LP bankroll in USD (default: 500.0).",
                },
                "utilization": {
                    "type": "number",
                    "minimum": 0.05,
                    "maximum": 1.0,
                    "default": 0.80,
                    "description": "Fraction of bankroll deployed into resting bids (default: 0.80).",
                },
            },
            "required": ["slug_or_url"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "scan_top_lp_pools",
        "description": (
            "Scan live top Polymarket LP reward pools for a given USD bankroll. Flags PASS "
            "(stable <=3.0c 72h range & >=$1/day), WARN_VOLATILE, FORFEITED_LT_1USD (forfeits "
            "to $0.00 at 00:00 UTC), and FAIL_MIN_SIZE (scoring=false). Strictly read-only."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "bankroll_usd": {
                    "type": "number",
                    "minimum": 1.0,
                    "maximum": 10000000.0,
                    "default": 500.0,
                    "description": "LP bankroll in USD (default: 500.0).",
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 60,
                    "default": 20,
                    "description": "Number of top reward pools to evaluate (1-60, default: 20).",
                },
                "only_ultra_stable": {
                    "type": "boolean",
                    "default": False,
                    "description": (
                        "If true, return only [ANTI-007] ultra-stable pools with 72h range <= 3.0c."
                    ),
                },
            },
            "required": [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "audit_uma_resolution_risk",
        "description": (
            "Audit Polymarket UMA resolution rules and metadata for hidden settlement traps: "
            "Gamma endDate vs future verbatim rule cutoff discrepancies "
            "(STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF), post-hoc Clarification/Additional "
            "context overrides, single-exchange sole-source candle rules (e.g. Binance 1m Low), "
            "missing resolutionSource, and ambiguous consensus-of-credible-reporting clauses."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "slug_or_url": {
                    "type": "string",
                    "minLength": 1,
                    "description": (
                        "Polymarket market slug, event slug, or full polymarket.com URL "
                        "(e.g. 'will-benjamin-netanyahu-be-the-next-prime-minister-of-israel')."
                    ),
                },
            },
            "required": ["slug_or_url"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
    {
        "name": "check_silent_assassin_drift",
        "description": (
            "Compare live Polymarket LP reward parameters against a local saved baseline JSON "
            "file (or create a fresh baseline when save_current_path is provided) to detect "
            "Silent Assassins: rewardsMinSize hikes (scoring=false), >=30% daily pool cuts, "
            "-100% pool halts, and rewardsMaxSpread tightenings."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "baseline_path": {
                    "type": "string",
                    "description": (
                        "Local path to a previously saved baseline JSON file to diff against "
                        "(leave empty if only creating a new baseline via save_current_path)."
                    ),
                },
                "save_current_path": {
                    "type": "string",
                    "default": "",
                    "description": (
                        "Optional local JSON file path to atomically save the current live "
                        "reward catalog snapshot for future diffing."
                    ),
                },
                "limit": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": 2000,
                    "default": 200,
                    "description": "Max pools to store/return in snapshot or diff (1-2000, default: 200).",
                },
            },
            "required": ["baseline_path"],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": False,
            "destructiveHint": False,
            "idempotentHint": False,
            "openWorldHint": True,
        },
    },
    {
        "name": "get_polyshield_live_snapshot",
        "description": (
            "Zero-latency overview fetched from PolyShield Radar's public live feed.json: "
            "returns global Polymarket LP KPIs, top 10 ultra-stable pools ([ANTI-007]), "
            "top 10 Silent Assassins (minSize hikes/cuts/halts), and top UMA wording traps."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {},
            "required": [],
            "additionalProperties": False,
        },
        "annotations": {
            "readOnlyHint": True,
            "destructiveHint": False,
            "idempotentHint": True,
            "openWorldHint": True,
        },
    },
]


# ---------------------------------------------------------------------------
# MCP JSON-RPC 2.0 Server Core
# ---------------------------------------------------------------------------

class PolyShieldMCPServer:
    """Stateless, newline-delimited JSON-RPC 2.0 MCP server."""

    def __init__(
        self,
        get_json: JsonGetFn | None = None,
        now_fn: Callable[[], datetime] = utc_now,
    ) -> None:
        self.get_json = get_json or make_get_json(build_http_get())
        self.now_fn = now_fn
        self.initialized = False

    def _call_tool(self, name: str, arguments: dict[str, Any]) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            raise ValidationError("Tool arguments must be a JSON object")

        now = self.now_fn()
        if name == "audit_lp_pool":
            allowed_keys = {"slug_or_url", "bankroll_usd", "utilization"}
            extra = set(arguments) - allowed_keys
            if extra:
                raise ValidationError(f"Unexpected argument(s): {sorted(extra)}")
            return tool_audit_lp_pool(
                slug_or_url=arguments.get("slug_or_url", ""),
                bankroll_usd=arguments.get("bankroll_usd", 500.0),
                utilization=arguments.get("utilization", 0.80),
                get_json=self.get_json,
                now=now,
            )

        if name == "scan_top_lp_pools":
            allowed_keys = {"bankroll_usd", "limit", "only_ultra_stable"}
            extra = set(arguments) - allowed_keys
            if extra:
                raise ValidationError(f"Unexpected argument(s): {sorted(extra)}")
            return tool_scan_top_lp_pools(
                bankroll_usd=arguments.get("bankroll_usd", 500.0),
                limit=arguments.get("limit", 20),
                only_ultra_stable=arguments.get("only_ultra_stable", False),
                get_json=self.get_json,
                now=now,
            )

        if name == "audit_uma_resolution_risk":
            allowed_keys = {"slug_or_url"}
            extra = set(arguments) - allowed_keys
            if extra:
                raise ValidationError(f"Unexpected argument(s): {sorted(extra)}")
            return tool_audit_uma_resolution_risk(
                slug_or_url=arguments.get("slug_or_url", ""),
                get_json=self.get_json,
                now=now,
            )

        if name == "check_silent_assassin_drift":
            allowed_keys = {"baseline_path", "save_current_path", "limit"}
            extra = set(arguments) - allowed_keys
            if extra:
                raise ValidationError(f"Unexpected argument(s): {sorted(extra)}")
            if "baseline_path" not in arguments:
                raise ValidationError("Missing required argument: baseline_path")
            return tool_check_silent_assassin_drift(
                baseline_path=arguments["baseline_path"],
                save_current_path=arguments.get("save_current_path", ""),
                limit=arguments.get("limit", 200),
                get_json=self.get_json,
                now=now,
            )

        if name == "get_polyshield_live_snapshot":
            if arguments:
                raise ValidationError(f"Unexpected argument(s): {sorted(arguments)}")
            return tool_get_polyshield_live_snapshot(
                get_json=self.get_json,
                now=now,
            )

        raise KeyError(f"Unknown tool: {name!r}")

    def handle_message(self, msg: Any) -> dict[str, Any] | None:
        """Process one parsed JSON-RPC 2.0 message; return response dict or None for notifications."""
        if not isinstance(msg, dict) or msg.get("jsonrpc") != "2.0":
            req_id = msg.get("id") if isinstance(msg, dict) else None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: expected jsonrpc '2.0' object"},
            }

        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}

        if not isinstance(method, str) or not method:
            if not has_id:
                return None
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "Invalid Request: missing string 'method'"},
            }

        # Notifications (no id) NEVER receive a response on stdout
        if method == "notifications/initialized":
            self.initialized = True
            return None
        if method.startswith("notifications/") and not has_id:
            return None

        if method == "initialize":
            client_version = str(params.get("protocolVersion") or "").strip()
            chosen_version = (
                client_version
                if client_version in SUPPORTED_PROTOCOL_VERSIONS
                else DEFAULT_PROTOCOL_VERSION
            )
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "protocolVersion": chosen_version,
                    "capabilities": {
                        "tools": {"listChanged": False},
                    },
                    "serverInfo": {
                        "name": SERVER_NAME,
                        "version": __version__,
                    },
                    "instructions": (
                        "PolyShield MCP provides 100% read-only Polymarket LP reward auditing, "
                        "Silent Assassin drift detection, and UMA resolution rule trap checks "
                        "using public GET endpoints only (zero wallet, zero keys, zero orders)."
                    ),
                },
            }

        if method == "ping":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {},
            }

        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "tools": TOOL_DEFINITIONS,
                },
            }

        if method == "tools/call":
            tool_name = params.get("name")
            arguments = params.get("arguments")
            if arguments is None:
                arguments = {}
            if not isinstance(tool_name, str) or not tool_name:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": "Invalid params: missing tool 'name'"},
                }
            known_names = {t["name"] for t in TOOL_DEFINITIONS}
            if tool_name not in known_names:
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32602, "message": f"Unknown tool: {tool_name}"},
                }
            try:
                payload = self._call_tool(tool_name, arguments)
                text = json.dumps(payload, ensure_ascii=False, indent=2, allow_nan=False)
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [{"type": "text", "text": text}],
                        "structuredContent": payload,
                        "isError": False,
                    },
                }
            except Exception as exc:
                err_payload = {
                    "error": type(exc).__name__,
                    "message": str(exc),
                    "tool": tool_name,
                }
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps(err_payload, ensure_ascii=False, indent=2),
                            }
                        ],
                        "structuredContent": err_payload,
                        "isError": True,
                    },
                }

        if not has_id:
            return None

        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {"code": -32601, "message": f"Method not found: {method}"},
        }

    def serve_stdio(self, stdin=None, stdout=None) -> int:
        """Run the newline-delimited JSON-RPC 2.0 loop over stdin/stdout."""
        in_stream = stdin if stdin is not None else sys.stdin
        out_stream = stdout if stdout is not None else sys.stdout

        for raw_line in in_stream:
            line = raw_line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError as exc:
                resp = {
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32700, "message": f"Parse error: {exc.msg}"},
                }
                out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                out_stream.flush()
                continue

            resp = self.handle_message(msg)
            if resp is not None:
                out_stream.write(json.dumps(resp, ensure_ascii=False, separators=(",", ":")) + "\n")
                out_stream.flush()

        return 0


# ---------------------------------------------------------------------------
# Offline Self-Test (--self-test CLI mode)
# ---------------------------------------------------------------------------

def run_self_test() -> dict[str, Any]:
    """Run deterministic offline checks of MCP protocol, security allowlist, LP & UMA math."""
    checks: dict[str, bool] = {}

    # 1. Allowlist boundary check
    for good in (
        f"{CLOB_BASE}/book?token_id=1",
        f"{GAMMA_BASE}/markets?slug=test",
        RADAR_FEED_URL,
    ):
        validate_public_url(good)
    blocked = 0
    for bad in (
        "http://clob.polymarket.com/book",
        "https://evil.example.com/steal",
        "https://127.0.0.1:8080/internal",
        "https://user:pass@clob.polymarket.com/book",
    ):
        try:
            validate_public_url(bad)
        except SecurityBoundaryError:
            blocked += 1
    checks["allowlist_guard"] = blocked == 4

    # 2. Quadratic LP math + $1/day cliff check
    fixed_now = datetime(2026, 12, 6, 12, 0, 0, tzinfo=timezone.utc)
    lp = evaluate_pool_audit(
        condition_id="0x" + "1" * 64,
        slug="self-test-pool",
        event_slug="self-test-ev",
        question="Self test?",
        pool_usd=10.0,
        rewards_min_size=50.0,
        rewards_max_spread_cents=4.5,
        yes_book={"bids": [{"price": "0.49", "size": "2500"}], "asks": [{"price": "0.51", "size": "2500"}], "tick_size": "0.01", "min_order_size": "5"},
        no_book={"bids": [{"price": "0.49", "size": "2500"}], "asks": [{"price": "0.51", "size": "2500"}], "tick_size": "0.01", "min_order_size": "5"},
        history=[{"t": int(fixed_now.timestamp()) - 3600, "p": 0.50}, {"t": int(fixed_now.timestamp()), "p": 0.505}],
        bankroll=100.0,
        utilization=0.80,
        now=fixed_now,
    )
    checks["lp_forfeiture_cliff"] = (
        lp["status"] == "FORFEITED_LT_1USD"
        and lp["effective_daily_usd"] == 0.0
        and lp["min_bankroll_for_1usd_daily"] is not None
    )

    # 3. UMA stale endDate vs future rule cutoff check
    uma = evaluate_uma_resolution_risk(
        gamma_market={
            "conditionId": "0x" + "2" * 64,
            "slug": "self-test-uma",
            "question": "Will X happen?",
            "endDate": "2026-10-28T03:59:00Z",
            "resolutionSource": "",
            "description": (
                "If no candidate is sworn in by December 31, 2027, 11:59 PM ET, "
                "this market resolves to Other. Clarification: interim holders do not count."
            ),
        },
        yes_clob={"best_bid": 0.11, "best_ask": 0.12, "mid": 0.115, "spread_cents": 1.0, "top3_bid_depth_usd": 110.0, "top3_ask_depth_usd": 70.0},
        no_clob={"best_bid": 0.88, "best_ask": 0.89, "mid": 0.885, "spread_cents": 1.0, "top3_bid_depth_usd": 600.0, "top3_ask_depth_usd": 900.0},
        now=fixed_now,
    )
    checks["uma_stale_enddate_detector"] = (
        "STALE_METADATA_ENDDATE_VS_FUTURE_RULE_CUTOFF" in uma["risk_codes"]
        and "POST_HOC_CLARIFICATION_OVERRIDE" in uma["risk_codes"]
        and uma["risk_tier"] == "CRITICAL"
    )

    # 4. MCP protocol handshake & tools/list
    srv = PolyShieldMCPServer(get_json=lambda _u: {})
    init_resp = srv.handle_message({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05"}})
    notif_resp = srv.handle_message({"jsonrpc": "2.0", "method": "notifications/initialized"})
    ping_resp = srv.handle_message({"jsonrpc": "2.0", "id": 2, "method": "ping"})
    list_resp = srv.handle_message({"jsonrpc": "2.0", "id": 3, "method": "tools/list"})
    checks["mcp_protocol"] = (
        init_resp is not None
        and init_resp["result"]["protocolVersion"] == "2024-11-05"
        and notif_resp is None
        and ping_resp is not None
        and ping_resp["result"] == {}
        and list_resp is not None
        and len(list_resp["result"]["tools"]) == 5
    )

    return {
        "server": SERVER_NAME,
        "version": __version__,
        "self_test_passed": all(checks.values()),
        "checks": checks,
    }


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=SERVER_NAME,
        description=(
            "PolyShield MCP — Zero-dependency, read-only Polymarket LP & UMA risk "
            "Model Context Protocol (MCP) stdio server."
        ),
    )
    parser.add_argument(
        "--proxy",
        default=None,
        help="Optional HTTP/HTTPS proxy URL (otherwise auto-honors HTTP_PROXY/HTTPS_PROXY).",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=15.0,
        help="HTTP GET timeout in seconds (default: 15.0).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Run deterministic offline self-test and exit (0 on pass, 1 on fail).",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"{SERVER_NAME} {__version__}",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    reconfigure_stdio_utf8()
    args = build_arg_parser().parse_args(argv)

    if args.self_test:
        report = run_self_test()
        sys.stdout.write(json.dumps(report, indent=2, ensure_ascii=False) + "\n")
        sys.stdout.flush()
        return 0 if report["self_test_passed"] else 1

    http_get = build_http_get(proxy=args.proxy, timeout=max(2.0, float(args.timeout)))
    server = PolyShieldMCPServer(get_json=make_get_json(http_get, timeout=max(2.0, float(args.timeout))))
    return server.serve_stdio()


if __name__ == "__main__":
    raise SystemExit(main())
