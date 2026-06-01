from __future__ import annotations

import ipaddress
import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

SEVERITY_ORDER = {"none": 0, "low": 1, "medium": 2, "high": 3}
DANGEROUS_ARG_FRAGMENTS = (
    "--allow-private-hosts",
    "--allow-localhost",
    "--inherit-home",
    "--unsafe",
    "--no-sandbox",
    "--disable-sandbox",
    "--allow-all",
    "--dangerously",
)
SENSITIVE_NAME_RE = re.compile(
    r"(token|secret|password|passwd|api[_-]?key|authorization|cookie)", re.I
)
GENERIC_SECRET_RE = re.compile(
    r"(?i)\b(token|secret|password|passwd|api[_-]?key|authorization|cookie)\b"
    r"\s*[:=]\s*([\"']?)[^\s,;\"']+"
)
SECRET_VALUE_RE = re.compile(
    r"(sk-[A-Za-z0-9_-]{20,}|ghp_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|"
    r"xox[baprs]-[A-Za-z0-9-]{20,}|AKIA[0-9A-Z]{16}|Bearer\s+[A-Za-z0-9._-]{20,})"
)
LOCAL_PATH_RE = re.compile(r"(?<![A-Za-z0-9_])(/Users|/home)/[^\s`'\"]+")


@dataclass(frozen=True)
class Server:
    name: str
    command: str | None = None
    args: tuple[str, ...] = ()
    env: dict[str, str] | None = None
    cwd: str | None = None
    url: str | None = None
    transport: str | None = None
    headers: dict[str, str] | None = None
    raw: dict[str, Any] | None = None


@dataclass(frozen=True)
class Config:
    path: str
    servers: dict[str, Server]


@dataclass(frozen=True)
class Issue:
    severity: str
    code: str
    subject: str
    detail: str
    evidence: str = ""


@dataclass(frozen=True)
class PermissionReport:
    summary: dict[str, Any]
    items: list[Issue]


def redact(value: object) -> str:
    text = "" if value is None else str(value)
    text = GENERIC_SECRET_RE.sub(lambda match: f"{match.group(1)}=[REDACTED]", text)
    text = SECRET_VALUE_RE.sub("[REDACTED]", text)
    text = LOCAL_PATH_RE.sub("[LOCAL-PATH]", text)
    if text.startswith("${") and text.endswith("}"):
        return "[env-ref]"
    if SENSITIVE_NAME_RE.search(text) and "=" in text:
        key = text.split("=", 1)[0]
        return f"{key}=[REDACTED]"
    if len(text) > 160:
        text = text[:157] + "..."
    return text


def _as_list(value: object) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, list):
        return tuple(str(v) for v in value)
    return (str(value),)


def _as_dict(value: object) -> dict[str, str]:
    if not isinstance(value, dict):
        return {}
    return {str(k): str(v) for k, v in value.items()}


def _server_from_obj(name: str, data: object) -> Server:
    if not isinstance(data, dict):
        data = {}
    return Server(
        name=name,
        command=str(data["command"]) if data.get("command") is not None else None,
        args=_as_list(data.get("args")),
        env=_as_dict(data.get("env")),
        cwd=str(data["cwd"]) if data.get("cwd") is not None else None,
        url=str(data.get("url") or data.get("endpoint"))
        if (data.get("url") or data.get("endpoint"))
        else None,
        transport=str(data["transport"]) if data.get("transport") is not None else None,
        headers=_as_dict(data.get("headers")),
        raw=dict(data),
    )


def _extract_server_map(data: object) -> dict[str, object]:
    if not isinstance(data, dict):
        raise ValueError("MCP config must be a JSON object")
    for key in ("mcpServers", "servers"):
        if isinstance(data.get(key), dict):
            return dict(data[key])
    if all(isinstance(v, dict) for v in data.values()):
        return dict(data)
    raise ValueError(
        "Could not find an MCP server map. Expected mcpServers, servers, or a top-level server map."
    )


def load_config(path: str | Path) -> Config:
    p = Path(path)
    data = json.loads(p.read_text())
    server_map = _extract_server_map(data)
    return Config(
        path=str(p), servers={name: _server_from_obj(name, obj) for name, obj in server_map.items()}
    )


def _host_is_private(url: str) -> bool:
    try:
        parsed = urlparse(url)
    except ValueError:
        return False
    host = parsed.hostname or ""
    if host in {"localhost", "ip6-localhost"}:
        return True
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False
    return ip.is_private or ip.is_loopback or ip.is_link_local


def _broad_path(path: str | None) -> bool:
    if not path:
        return False
    expanded = path.replace("~", "HOME", 1)
    return expanded in {
        "/",
        ".",
        "HOME",
        "/Users",
        "/Users/",
        "/home",
        "/tmp",
    } or expanded.startswith("/Users/")


def _highest(items: list[Issue]) -> str:
    if not items:
        return "none"
    return max((item.severity for item in items), key=lambda sev: SEVERITY_ORDER[sev])


def _add(
    items: list[Issue], severity: str, code: str, subject: str, detail: str, evidence: object = ""
) -> None:
    items.append(Issue(severity, code, subject, detail, redact(evidence)))


def _inspect_server_fields(server: Server, items: list[Issue], prefix: str = "") -> None:
    subject = server.name
    for arg in server.args:
        lowered = arg.lower()
        if any(fragment in lowered for fragment in DANGEROUS_ARG_FRAGMENTS):
            _add(
                items,
                "high",
                "dangerous_arg_added",
                subject,
                f"{prefix}adds a high-risk process flag",
                arg,
            )
    if server.url:
        if _host_is_private(server.url):
            _add(
                items,
                "high",
                "private_url_added",
                subject,
                f"{prefix}points at a private or local URL",
                server.url,
            )
        else:
            _add(
                items,
                "medium",
                "remote_url_added",
                subject,
                f"{prefix}adds a remote MCP URL",
                server.url,
            )
    for name, value in (server.env or {}).items():
        if SENSITIVE_NAME_RE.search(name):
            _add(
                items,
                "medium",
                "sensitive_env_added",
                subject,
                f"{prefix}adds an environment variable named {name}",
                f"{name}={value}",
            )
        if name in {"HOME", "PATH", "PYTHONPATH", "NODE_OPTIONS"}:
            _add(
                items,
                "medium",
                "broad_env_added",
                subject,
                f"{prefix}sets broad runtime environment variable {name}",
                value,
            )
    if _broad_path(server.cwd):
        _add(
            items,
            "medium",
            "broad_cwd_added",
            subject,
            f"{prefix}sets a broad working directory",
            server.cwd,
        )
    for name, value in (server.headers or {}).items():
        if SENSITIVE_NAME_RE.search(name):
            _add(
                items,
                "high",
                "sensitive_header_added",
                subject,
                f"{prefix}adds a sensitive header named {name}",
                f"{name}={value}",
            )


def diff_configs(old: dict[str, Any] | Config, new: dict[str, Any] | Config) -> PermissionReport:
    old_cfg = (
        old
        if isinstance(old, Config)
        else Config(
            "<old>", {k: _server_from_obj(k, v) for k, v in _extract_server_map(old).items()}
        )
    )
    new_cfg = (
        new
        if isinstance(new, Config)
        else Config(
            "<new>", {k: _server_from_obj(k, v) for k, v in _extract_server_map(new).items()}
        )
    )
    items: list[Issue] = []
    old_names = set(old_cfg.servers)
    new_names = set(new_cfg.servers)

    for name in sorted(new_names - old_names):
        server = new_cfg.servers[name]
        _add(
            items,
            "medium",
            "server_added",
            name,
            "adds a new MCP server",
            server.command or server.url or "",
        )
        _inspect_server_fields(server, items, prefix="new server ")
    for name in sorted(old_names - new_names):
        _add(items, "low", "server_removed", name, "removes an MCP server")
    for name in sorted(old_names & new_names):
        before = old_cfg.servers[name]
        after = new_cfg.servers[name]
        if before.command != after.command:
            _add(
                items,
                "high",
                "command_changed",
                name,
                "changes the server executable",
                f"{before.command} -> {after.command}",
            )
        added_args = [arg for arg in after.args if arg not in before.args]
        for arg in added_args:
            sev = (
                "high"
                if any(fragment in arg.lower() for fragment in DANGEROUS_ARG_FRAGMENTS)
                else "low"
            )
            code = "dangerous_arg_added" if sev == "high" else "arg_added"
            _add(items, sev, code, name, "adds a process argument", arg)
        before_env = before.env or {}
        after_env = after.env or {}
        for env_name in sorted(set(after_env) - set(before_env)):
            sev = "medium"
            code = "sensitive_env_added" if SENSITIVE_NAME_RE.search(env_name) else "env_added"
            evidence = (
                f"{env_name}={after_env[env_name]}"
                if SENSITIVE_NAME_RE.search(env_name)
                else after_env[env_name]
            )
            _add(items, sev, code, name, f"adds environment variable {env_name}", evidence)
        if before.url != after.url and after.url:
            if _host_is_private(after.url):
                _add(
                    items,
                    "high",
                    "private_url_added",
                    name,
                    "changes URL to a private or local host",
                    after.url,
                )
            else:
                _add(
                    items,
                    "medium",
                    "remote_url_added",
                    name,
                    "changes URL to a remote host",
                    after.url,
                )
        if before.cwd != after.cwd and _broad_path(after.cwd):
            _add(
                items,
                "medium",
                "broad_cwd_added",
                name,
                "changes working directory to a broad path",
                after.cwd,
            )
        before_headers = before.headers or {}
        after_headers = after.headers or {}
        for header_name in sorted(set(after_headers) - set(before_headers)):
            sev = "high" if SENSITIVE_NAME_RE.search(header_name) else "medium"
            evidence = (
                f"{header_name}={after_headers[header_name]}"
                if SENSITIVE_NAME_RE.search(header_name)
                else after_headers[header_name]
            )
            _add(items, sev, "header_added", name, f"adds header {header_name}", evidence)

    summary = {
        "servers_before": len(old_cfg.servers),
        "servers_after": len(new_cfg.servers),
        "issues": len(items),
        "highest_severity": _highest(items),
    }
    return PermissionReport(summary=summary, items=items)


def report_to_dict(report: PermissionReport) -> dict[str, Any]:
    return {
        "summary": report.summary,
        "items": [item.__dict__ for item in report.items],
    }


def render_markdown(report: PermissionReport) -> str:
    lines = ["# MCP permission diff", ""]
    lines.append(f"Highest severity: {report.summary['highest_severity']}")
    lines.append(
        f"Servers: {report.summary['servers_before']} -> {report.summary['servers_after']}"
    )
    lines.append(f"Issues: {report.summary['issues']}")
    if not report.items:
        lines.extend(["", "No permission changes found."])
        return "\n".join(lines) + "\n"
    lines.append("")
    for item in report.items:
        evidence = f" Evidence: `{item.evidence}`" if item.evidence else ""
        lines.append(
            f"- {item.severity.upper()} [{item.code}] {item.subject}: {item.detail}.{evidence}"
        )
    return "\n".join(lines) + "\n"
