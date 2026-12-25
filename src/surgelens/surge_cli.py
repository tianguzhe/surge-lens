"""Official Surge 6.13.1+ `surge-cli --raw` read-only adapter.

Strictly read-only; never mutates Surge configuration.
Supports `--remote host:port` and `--password-stdin` passthrough for auditing
remote Mac or Surge iOS instances.
"""

from __future__ import annotations

import csv
import json
import math
import subprocess
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

DEFAULT_SURGE_CLI_PATH = "/Applications/Surge.app/Contents/Applications/surge-cli"


class InvalidSurgeResponse(ValueError):
    """A successful CLI invocation returned unusable data."""


@dataclass(frozen=True, slots=True)
class SurgeStatus:
    profile: str = ""
    profile_path: str = ""
    version: str = ""
    device_name: str = ""
    device_id: str = ""
    mode: str = ""
    start_time: float = 0.0
    uptime: float = 0.0

    @property
    def device_key(self) -> str:
        """Stable per-device identifier for multi-device SQLite isolation."""
        return self.device_id or self.device_name or "local"


@dataclass(frozen=True, slots=True)
class TrafficStatRecord:
    host: str
    policy: str
    interface: str
    request_count: int
    up_bytes: int
    down_bytes: int


@dataclass(frozen=True, slots=True)
class RuleMatchResult:
    rule: str
    policy: str
    source_file: str = ""
    source_line: int = 0
    matched_sub_rules: tuple[str, ...] = ()

    @property
    def is_final(self) -> bool:
        return self.rule.strip().upper().startswith("FINAL")


@dataclass(frozen=True, slots=True)
class RequestEvent:
    request_id: int
    remote_host: str
    rule: str
    policy_name: str
    original_policy_name: str
    process_name: str
    up_bytes: int
    down_bytes: int
    failed: bool
    rejected: bool
    status: str = ""
    remark: str = ""
    start_date: float = 0.0
    engine_id: str = ""
    completed: bool | None = None

    @property
    def is_final(self) -> bool:
        return self.rule.strip().upper().startswith("FINAL")

    @property
    def is_unexpected_failure(self) -> bool:
        """True for genuine connection/timeout failures, excluding intentional REJECT rules."""
        return self.failed and not self.rejected and "REJECT" not in self.policy_name.upper()


def _logical_condition(text: str) -> str:
    # Stop where the condition block closes: policy names may contain parentheses too.
    depth = 0
    for idx, char in enumerate(text):
        if char == "(":
            depth += 1
        elif char == ")":
            depth -= 1
            if depth == 0:
                return text[: idx + 1]
    return text


def canonical_rule_key(rule_line: str) -> str:
    """Normalize a Surge rule line or `dump rule-usage` key to a comparable canonical key.

    Surge 6.13.1 `dump rule` returns full lines like:
        `RULE-SET,https://.../AI.list,AI,extended-matching`
        `DEST-PORT,123,DIRECT`
        `FINAL,Final`
    While `dump rule-usage` returns keys like:
        `RULE-SET,https://.../AI.list`
        `DEST-PORT,123`
        `FINAL,(null)`
    """
    text = rule_line.strip()
    if not text or text.startswith(("#", "//", ";")):
        return ""

    upper = text.upper()
    if upper.startswith("FINAL"):
        return "FINAL"

    # Handle compound logic rules (AND/OR/NOT) by keeping the full condition block
    if upper.startswith(("AND,", "OR,", "NOT,")):
        return _logical_condition(text)

    try:
        row = next(csv.reader([text]))
    except csv.Error:
        row = text.split(",")

    if len(row) >= 2:
        rule_type = row[0].strip().upper()
        rule_val = row[1].strip()
        if rule_type == "FINAL":
            return "FINAL"
        return f"{rule_type},{rule_val}"
    return text


def is_comment_or_empty_rule(rule_line: str) -> bool:
    text = rule_line.strip()
    return not text or text.startswith(("#", "//", ";"))


@dataclass(slots=True)
class SurgeCommand:
    """Common transport for local and remote surge-cli commands."""

    cli_path: str = DEFAULT_SURGE_CLI_PATH
    remote: str | None = None
    password: str | None = field(default=None, repr=False)
    timeout_seconds: float = 15.0

    def _build_cmd(self, *args: str) -> list[str]:
        cmd = [self.cli_path, "--raw"]
        if self.remote:
            cmd.extend(["--remote", self.remote])
        if self.password is not None:
            cmd.append("--password-stdin")
        cmd.extend(args)
        return cmd

    def _run_json(self, *args: str, timeout: float | None = None) -> Any:
        cmd = self._build_cmd(*args)
        stdin_data = (self.password + "\n") if self.password is not None else None
        proc = subprocess.run(
            cmd,
            input=stdin_data,
            capture_output=True,
            text=True,
            timeout=timeout or self.timeout_seconds,
            check=False,
        )
        if proc.returncode != 0:
            err = proc.stderr.strip() or proc.stdout.strip()
            raise RuntimeError(f"surge-cli {' '.join(args)} failed (code {proc.returncode}): {err}")
        output = proc.stdout.strip()
        if not output:
            return {}
        return json.loads(output)


class SurgeClient(SurgeCommand):
    """Read-only routing and request data from Surge."""

    def get_status(self) -> SurgeStatus:
        data = self._run_json("status")
        if not isinstance(data, dict) or not data or data.get("error"):
            raise InvalidSurgeResponse("Invalid Surge status, cannot identify the current session")
        return SurgeStatus(
            profile=str(data.get("profile") or ""),
            profile_path=str(data.get("profile-path") or ""),
            version=str(data.get("version") or ""),
            device_name=str(data.get("device-name") or ""),
            device_id=str(data.get("device-identifier") or ""),
            mode=str(data.get("mode") or ""),
            start_time=float(data.get("start-time") or 0.0),
            uptime=float(data.get("uptime") or 0.0),
        )

    def benchmark_rule_matching(self) -> int:
        """Return average worst-case rule matching latency in nanoseconds."""
        data = self._run_json("benchmark", "rule-matching", timeout=30.0)
        if isinstance(data, dict):
            val = data.get("average-ns")
            if isinstance(val, (int, float)):
                return int(val)
        return 0

    def dump_rules(self) -> list[str]:
        """Return active non-comment rule lines in evaluation order."""
        data = self._run_json("dump", "rule")
        raw_rules = data.get("rules") if isinstance(data, dict) and not data.get("error") else None
        if not isinstance(raw_rules, list) or any(not isinstance(r, str) for r in raw_rules):
            raise InvalidSurgeResponse("Invalid dump rule response, refusing to replace inventory")
        rules = [r.strip() for r in raw_rules if not is_comment_or_empty_rule(r)]
        if raw_rules and not rules:
            raise InvalidSurgeResponse("No usable rules in dump rule response")
        return rules

    def dump_rule_usage(self) -> dict[str, int]:
        """Return raw rule-usage counter map `{raw_key: hit_count}`."""
        data = self._run_json("dump", "rule-usage")
        rules = data.get("rules") if isinstance(data, dict) and not data.get("error") else None
        if not isinstance(rules, dict):
            raise InvalidSurgeResponse("Invalid dump rule-usage response")
        return {str(k): _counter(v, "rule-usage") for k, v in rules.items()}

    def dump_traffic_stat_records(self, period: str = "today") -> list[TrafficStatRecord]:
        """Return aggregated host x policy x interface records for `today|this-month|last-month`."""
        data = self._run_json("dump", "traffic-stat-records", period, timeout=30.0)
        rows = data.get("result") if isinstance(data, dict) and not data.get("error") else None
        records: list[TrafficStatRecord] = []
        if not isinstance(rows, list):
            raise InvalidSurgeResponse("Invalid traffic-stat-records response, refusing to replace snapshot")
        for row in rows:
            if not isinstance(row, dict) or not isinstance(row.get("host"), str):
                raise InvalidSurgeResponse("Invalid traffic-stat-records row")
            host = row["host"].strip()
            if not host:
                continue
            records.append(
                TrafficStatRecord(
                    host=host,
                    policy=str(row.get("policy") or ""),
                    interface=str(row.get("interface") or ""),
                    request_count=_counter(row.get("requestCount"), "requestCount"),
                    up_bytes=_counter(row.get("up", 0), "up"),
                    down_bytes=_counter(row.get("down", 0), "down"),
                )
            )
        if rows and not records:
            raise InvalidSurgeResponse("No usable hosts in traffic-stat-records response")
        return records

    def dump_host_process_breakdown(self, period: str = "today") -> dict[str, dict[str, int]]:
        """Return `{host: {process_path: total_bytes_weight}}` from offline `traffic-stat-breakdown`.

        Surge returns `{"result": {host: {process: {"today": [up, down], "thisMonth": [up, down]}}}}`.
        We convert traffic presence per process into integer weights so snapshot mode also benefits
        from L2 process affinity without needing `watch` running!
        """
        period_key = "thisMonth" if period == "this-month" else ("lastMonth" if period == "last-month" else "today")
        data = self._run_json("dump", "traffic-stat-breakdown", "host", "process", timeout=30.0)
        result = data.get("result", {}) if isinstance(data, dict) else {}
        mapping: dict[str, dict[str, int]] = {}
        if not isinstance(result, dict):
            return mapping

        for host, proc_map in result.items():
            if not isinstance(proc_map, dict):
                continue
            cleaned_host = str(host).strip().lower().rstrip(".")
            if not cleaned_host:
                continue
            procs: dict[str, int] = {}
            for proc_path, stats in proc_map.items():
                if not isinstance(stats, dict):
                    continue
                pair = stats.get(period_key)
                if isinstance(pair, list) and len(pair) >= 2:
                    total_bytes = int(pair[0] or 0) + int(pair[1] or 0)
                    if total_bytes > 0:
                        procs[str(proc_path)] = total_bytes
            if procs:
                mapping[cleaned_host] = procs
        return mapping

    def rule_match(self, host: str, port: int = 443) -> RuleMatchResult:
        """Pure offline rule simulation (zero DNS queries, zero network connections)."""
        data = self._run_json("rule", "match", host, str(port))
        if not isinstance(data, dict):
            return RuleMatchResult(rule="", policy="")
        rule = data.get("rule")
        if data.get("error") or not isinstance(rule, str) or not rule.strip():
            raise InvalidSurgeResponse("Missing or invalid rule match")
        src = data.get("rule-source")
        if not isinstance(src, dict):
            src = {}
        sub = data.get("matched-sub-rules")
        sub_tuple = tuple(str(x) for x in sub) if isinstance(sub, list) else ()
        return RuleMatchResult(
            rule=rule.strip(),
            policy=str(data.get("policy") or ""),
            source_file=str(src.get("file") or ""),
            source_line=int(src.get("line") or 0),
            matched_sub_rules=sub_tuple,
        )

    def dump_recent_requests(self) -> list[RequestEvent]:
        """Return recent request records from Surge's in-memory buffer (100% offline)."""
        data = self._run_json("dump", "recent", timeout=20.0)
        return _request_batch(data, "requests")

    def dump_request_updates(self) -> list[RequestEvent]:
        """Read active and recent records in one call, including the evaluated rule."""
        data = self._run_json("dump", "request", timeout=5.0)
        return _request_batch(data, "active-requests", "recent-requests")

    def open_watch_request_process(self) -> subprocess.Popen[str]:
        """Spawn streaming `surge-cli --raw watch request` subprocess."""
        cmd = self._build_cmd("watch", "request")
        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.PIPE if self.password is not None else subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            bufsize=1,
        )
        if self.password is not None and proc.stdin is not None:
            proc.stdin.write(self.password + "\n")
            proc.stdin.flush()
            proc.stdin.close()
        return proc


def _counter(value: Any, field_name: str) -> int:
    """Reject corrupt counters before they can replace a known-good snapshot."""
    if isinstance(value, str) and value.isdecimal():
        value = int(value)
    if type(value) is not int or not 0 <= value < 2**63:
        raise InvalidSurgeResponse(f"Invalid {field_name} counter")
    return value


def _request_batch(data: Any, *keys: str) -> list[RequestEvent]:
    if not isinstance(data, dict) or data.get("error"):
        raise InvalidSurgeResponse("Invalid request dump")
    events = []
    for key in keys:
        rows = data.get(key, []) if key == "active-requests" else data.get(key)
        if not isinstance(rows, list):
            raise InvalidSurgeResponse(f"Invalid {key} array")
        for item in rows:
            try:
                event = parse_request_event(item)
            except (TypeError, ValueError, OverflowError):
                continue  # One damaged row should not discard the rest of the buffer.
            if event is not None:
                events.append(event)
    return events


def _request_timestamp(raw: Any) -> float:
    stamp = float(raw or 0)
    if not math.isfinite(stamp) or stamp < 0:
        raise InvalidSurgeResponse("Invalid request timestamp")
    try:
        datetime.fromtimestamp(stamp)
    except (OSError, OverflowError, ValueError) as exc:
        raise InvalidSurgeResponse("Request timestamp out of range") from exc
    return stamp


def parse_request_event(item: Any) -> RequestEvent | None:
    """Parse one request JSON object from `dump recent` or `watch request`."""
    if not isinstance(item, dict):
        return None
    # Some streaming payloads wrap the record under {"request": {...}}
    if "request" in item and isinstance(item["request"], dict):
        item = item["request"]

    remote_host = str(item.get("remoteHost") or item.get("URL") or item.get("hostname") or "").strip()
    if not remote_host:
        return None

    process_name = str(
        item.get("pathForStatistics")
        or item.get("processPath")
        or item.get("process")
        or "SYSTEM"
    ).strip()

    return RequestEvent(
        request_id=int(item.get("id") or 0),
        remote_host=remote_host,
        rule=str(item.get("rule") or "").strip(),
        policy_name=str(item.get("policyName") or item.get("policy") or ""),
        original_policy_name=str(item.get("originalPolicyName") or ""),
        process_name=process_name,
        up_bytes=int(item.get("outBytes") or 0),
        down_bytes=int(item.get("inBytes") or 0),
        failed=bool(item.get("failed", False)),
        rejected=bool(item.get("rejected", False)),
        status=str(item.get("status") or ""),
        remark=str(item.get("remark") or ""),
        start_date=_request_timestamp(item.get("startDate")),
        engine_id=str(item.get("engineIdentifier") or ""),
        completed=item.get("completed"),
    )


def iter_json_stream(
    lines: Iterator[str], *, on_discard: Callable[[str], None] | None = None
) -> Iterator[Any]:
    """Incrementally parse NDJSON or multi-line JSON objects from a text stream.

    Text that cannot belong to an object is passed to `on_discard` and dropped: keeping it
    buffered would make every later event unparseable for the rest of the session.
    """
    buf = ""

    def _discard(text: str) -> None:
        if on_discard is not None:
            on_discard(text.strip())

    decoder = json.JSONDecoder()
    for raw_line in lines:
        line = raw_line.strip()
        if not line:
            continue
        # Nested braces of a pretty-printed object are indented, so "{" in the first column
        # always starts a new record and whatever is still buffered was truncated.
        if buf and raw_line.startswith("{"):
            _discard(buf)
            buf = ""
        joined = (buf + raw_line).lstrip()
        while joined:
            try:
                obj, idx = decoder.raw_decode(joined)
                yield obj
                joined = joined[idx:].lstrip()
            except json.JSONDecodeError:
                break
        if joined and not joined.startswith("{"):
            _discard(joined)
            joined = ""
        buf = joined
    if buf:
        _discard(buf)
