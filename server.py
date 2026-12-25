"""
Homelab MCP Server
------------------
An MCP server that exposes homelab management tools over Streamable HTTP transport.
Connects to remote hosts via SSH using paramiko.
"""

from __future__ import annotations

import base64
import functools
import inspect
import io
import json
import logging
import os
import posixpath as _posixpath
import re as _re
import shlex
import stat as _stat
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional
from urllib.parse import parse_qsl as _parse_qsl
from urllib.parse import quote as _url_quote
from urllib.parse import unquote as _url_unquote
from urllib.parse import urlparse as _urlparse

import paramiko
import requests as _requests
import urllib3
import yaml
from mcp.server.fastmcp import FastMCP
from mcp.server.fastmcp import Image as MCPImage
from PIL import Image as PILImage

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ---------------------------------------------------------------------------
# Config loading
# ---------------------------------------------------------------------------

CONFIG_PATH = os.environ.get("CONFIG_PATH", "config.yaml")


CONFIG: dict = {}
_config_mtime: float = 0.0


def _load_config() -> dict:
    """Return the parsed config, reloading from disk only when its mtime changes.

    This lets config.yaml edits take effect on the next tool call without a
    container restart. Tokens are still read from os.environ and require a
    restart to pick up changes — that is expected.
    """
    global CONFIG, _config_mtime
    path = Path(CONFIG_PATH)
    if not path.exists():
        if not CONFIG:
            print(f"ERROR: config file not found at {path.resolve()}", file=sys.stderr)
            sys.exit(1)
        return CONFIG  # transient disappearance mid-edit — keep last good config
    mtime = path.stat().st_mtime
    if mtime != _config_mtime:
        with open(path) as f:
            CONFIG = yaml.safe_load(f) or {}
        _config_mtime = mtime
    return CONFIG


CONFIG = _load_config()

_server_cfg = CONFIG.get("server", {})
HOST: str = _server_cfg.get("host", "0.0.0.0")
PORT: int = int(_server_cfg.get("port", 8080))
# default_host and ssh_command_allowlist are re-read live from CONFIG at call
# time (see _resolve_host / _check_allowlist) so config.yaml edits hot-reload.
DEFAULT_HOST: str | None = CONFIG.get("default_host")
ALLOWLIST: list[str] | None = CONFIG.get("ssh_command_allowlist")  # None = unrestricted

# ---------------------------------------------------------------------------
# Logging — JSON lines for Loki/Promtail
# ---------------------------------------------------------------------------

_LOG_RECORD_ATTRS = frozenset({
    "args", "asctime", "created", "exc_info", "exc_text", "filename",
    "funcName", "levelname", "levelno", "lineno", "message", "module",
    "msecs", "msg", "name", "pathname", "process", "processName",
    "relativeCreated", "stack_info", "taskName", "thread", "threadName",
})


class _JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        record.message = record.getMessage()
        obj: dict[str, Any] = {
            "ts": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname.lower(),
            "msg": record.message,
        }
        for key, val in record.__dict__.items():
            if key not in _LOG_RECORD_ATTRS:
                obj[key] = val
        if record.exc_info:
            obj["exc"] = self.formatException(record.exc_info)
        return json.dumps(obj, default=str)


def _setup_logging() -> logging.Logger:
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(_JsonFormatter())
    logger = logging.getLogger("homelab_mcp")
    logger.setLevel(logging.DEBUG)
    logger.addHandler(handler)
    logger.propagate = False
    return logger


log = _setup_logging()

# ---------------------------------------------------------------------------
# FastMCP initialisation
# ---------------------------------------------------------------------------

# stateless_http=True drops the Mcp-Session-Id handshake. Claude Code's
# Streamable HTTP client works fine without it, and dropping it fixes the
# "session not found" interop failure with mark3labs/mcp-go clients
# (e.g. the Mattermost Agents plugin).
mcp = FastMCP("Homelab MCP", host=HOST, port=PORT, auth=None, stateless_http=True)

# ---------------------------------------------------------------------------
# Tool registration filter — MCP_ENABLED_TOOLS
# ---------------------------------------------------------------------------

_raw_enabled = os.environ.get("MCP_ENABLED_TOOLS")
_ENABLED_TOOLS: frozenset[str] | None = (
    frozenset(t.strip() for t in _raw_enabled.split(",") if t.strip())
    if _raw_enabled else None
)


# Tools whose output is NOT passed through _redact_output: the API proxy
# tools already redact (_api_parse_response); screenshots return images.
_OUTPUT_REDACT_EXEMPT = frozenset({
    "homelab_api_get", "homelab_api_post", "homelab_api_mutate",
    "get_screenshot", "list_screenshots",
})
# Writer tools: arguments that must not carry a redaction marker. Writing
# back redacted output (read_file -> write_file) would replace the real
# credential on disk with the marker text.
_WRITER_ARGS = {
    "write_file": ("content",),
    "patch_file": ("new_string",),
    "regex_patch_file": ("replacement",),
}


def _with_output_redaction(fn):
    """Wrap a tool: refuse redaction markers in writer args, redact output.

    2026-11-24: tool output (ssh_exec, docker logs, loki, http_get, ha_*,
    read_file, ...) was returned verbatim -- only the API proxy redacted.
    Every registered tool now gets the _redact_json rules plus
    _redact_output_text, with the count in `output_secrets_redacted`.
    Wrapping in _tool means a newly added tool is covered by default.
    """
    name = fn.__name__
    writer_args = _WRITER_ARGS.get(name, ())

    @functools.wraps(fn)
    def wrapper(*args, **kwargs):
        if writer_args:
            bound = inspect.signature(fn).bind_partial(*args, **kwargs)
            for arg in writer_args:
                try:
                    _check_no_redaction_markers(bound.arguments.get(arg), f"Argument '{arg}'")
                except ValueError as exc:
                    return {"ok": False, "error": str(exc)}
        result = fn(*args, **kwargs)
        if name in _OUTPUT_REDACT_EXEMPT:
            return result
        if isinstance(result, (dict, list, str)):
            result, n = _redact_output(result)
            if n and isinstance(result, dict):
                result["output_secrets_redacted"] = n
        return result

    return wrapper


def _forbid_extra_args(name: str) -> None:
    """Make the registered tool reject unknown arguments instead of dropping them.

    FastMCP builds each tool's argument model with pydantic's default
    extra="ignore", so a misspelled or nonexistent parameter (e.g. loki_query's
    nonexistent `start`) was silently discarded and the call ran with defaults
    (found 2026-12-04: `start: "7d"` quietly searched 1 h). Swap in a subclass
    with extra="forbid" so the caller gets "Extra inputs are not permitted"
    naming the bad field, and advertise additionalProperties: false.
    """
    tool = mcp._tool_manager.get_tool(name)
    if tool is None:  # pragma: no cover - registration failed upstream
        return
    base = tool.fn_metadata.arg_model
    strict = type(
        base.__name__,
        (base,),
        {"model_config": {**base.model_config, "extra": "forbid"}, "__module__": base.__module__},
    )
    tool.fn_metadata.arg_model = strict
    tool.parameters = strict.model_json_schema(by_alias=True)


def _tool(fn):
    if _ENABLED_TOOLS is None or fn.__name__ in _ENABLED_TOOLS:
        registered = mcp.tool()(_with_output_redaction(fn))
        _forbid_extra_args(fn.__name__)
        return registered
    return fn


# ---------------------------------------------------------------------------
# SSH helpers
# ---------------------------------------------------------------------------


def _resolve_host(host: str | None) -> tuple[str, dict]:
    """Return (host_name, host_config_dict), falling back to default_host."""
    cfg = _load_config()
    name = host or cfg.get("default_host")
    if name is None:
        raise ValueError("No host specified and no default_host configured.")
    hosts: dict = cfg.get("hosts", {})
    if name not in hosts:
        available = list(hosts.keys())
        raise ValueError(f"Host '{name}' not found in config. Available: {available}")
    return name, hosts[name]


_CHAIN_OPERATORS = {";", "&&", "||", "&", "|", "|&"}


def _command_segments(command: str) -> list[list[str]]:
    """Split a shell command into its chained/piped sub-command token lists.

    Splits on `;`, `&&`, `||`, `&`, `|` and newlines (all valid shell command
    separators) so every chained sub-command can be validated individually,
    not just the leading token of the whole string. Quoting is respected via
    shlex, so separators inside quotes are not treated as boundaries.
    """
    segments: list[list[str]] = []
    for line in command.split("\n"):
        if not line.strip():
            continue
        try:
            lex = shlex.shlex(line, posix=True, punctuation_chars=True)
            lex.whitespace_split = True
            tokens = list(lex)
        except ValueError:
            # Unbalanced quotes etc. — fall back to a naive split so the
            # command still gets checked rather than silently passing.
            tokens = line.split()
        current: list[str] = []
        for tok in tokens:
            if tok in _CHAIN_OPERATORS:
                if current:
                    segments.append(current)
                    current = []
            else:
                current.append(tok)
        if current:
            segments.append(current)
    return segments


def _check_shell_constructs(command: str) -> None:
    """Reject command/process substitution, which runs commands the allowlist never sees.

    The allowlist only inspects the first word of each chained segment, so
    `echo $(anything)`, `echo `anything`` and `cat <(anything)` all passed with
    just `echo`/`cat` listed (found 2026-09-26). These are refused anywhere
    outside single quotes -- they execute inside double quotes too.

    Output redirection is deliberately NOT blocked: allowlisted verbs already
    write files (`sed -i`, `mv`, `curl -o`), and real work on hosts only
    ssh_exec can reach (Home Assistant config edits, Proxmox ISO downloads)
    relies on it. Note this does not make the allowlist a security boundary --
    `ssh`, `docker` and `find -exec` are allowlisted and can each run anything.
    It is a guard against mistakes; see homelab-mcp.md TODO0.
    """
    unquoted = _re.sub(r"'[^']*'", "''", command)
    for construct in ("$(", "`", "<(", ">("):
        if construct in unquoted:
            raise ValueError(
                f"Shell construct '{construct}' is not allowed in ssh_exec commands: "
                "it would run a command the allowlist never checks."
            )


def _check_allowlist(command: str, host_cfg: dict | None = None) -> None:
    """Raise ValueError if any chained sub-command's base is not allowlisted.

    Merges the global ssh_command_allowlist with any host-level
    ssh_command_allowlist defined in the host's config block. The command is
    split on `;`, `&&`, `||`, `&`, `|`, and newlines first, so `allowed_cmd;
    anything` can no longer smuggle an unlisted command past validation of
    just the leading token.
    """
    global_allow: list[str] | None = _load_config().get("ssh_command_allowlist")
    host_extra: list[str] = (host_cfg or {}).get("ssh_command_allowlist", [])
    if global_allow is None and not host_extra:
        return
    _check_shell_constructs(command)
    effective: list[str] = (global_allow or []) + host_extra
    for segment in _command_segments(command):
        if not segment:
            continue
        base = segment[0].split("/")[-1]
        if base not in effective:
            raise ValueError(
                f"Command '{base}' is not on the ssh_command_allowlist. "
                f"Allowed: {effective}"
            )


# Sensitive file patterns — these must never be read or written through MCP tools.
#
# Two kinds of entries live here:
#   1. Paths specific to this host/repo (this server's own .env, keys/, etc.)
#   2. Generic credential-shaped paths that should be caught no matter which
#      service owns them. New services should fall under (2) automatically —
#      add a new hardcoded entry only for something that doesn't match any
#      existing generic pattern.
_SECRET_PATH_PATTERNS: list[_re.Pattern] = [
    _re.compile(r"/etc/homelab/"),
    _re.compile(r"/srv/local-mcp-server/\.env"),
    _re.compile(r"/srv/local-mcp-server/keys/"),
    _re.compile(r"(^|/)\.env(\.[^/]*)?$"),
    _re.compile(r"\.openclaw/"),
    _re.compile(r"\.ssh/(?!.*\.pub$)"),
    _re.compile(r"/proc/\d+/environ"),
    # Generic: any directory literally named "secrets" (this repo's own
    # convention — see skill-add-service-credentials.md / per-service
    # READMEs — is that secrets/ holds OAuth credentials.json/token.json
    # and is gitignored; other services on the host follow the same pattern).
    _re.compile(r"(^|/)secrets/"),
    # Generic: common credential filenames, regardless of directory.
    _re.compile(r"(^|/)(credentials|token)\.json$"),
    _re.compile(r"\.pem$"),
    _re.compile(r"\.key$"),
    # Claude Code's own settings files, on ANY host — these carry live
    # service tokens in their documented "env" block (see homelab CLAUDE.md's
    # MCP Setup section), the same class of exposure /etc/homelab guards
    # against, just living on the client machine instead of the server.
    # [/\\] matches both path styles so this catches Windows
    # (C:\Users\<user>\.claude\...), Linux (/home/<user>/.claude/...), and
    # WSL (/mnt/c/Users/<user>/.claude/...) without hardcoding a username.
    _re.compile(r"[/\\]\.claude[/\\]settings(\.local)?\.json$"),
    _re.compile(r"(^|[/\\])\.claude\.json$"),
]


def _check_secret_path(path: str) -> None:
    """Raise ValueError if path matches a sensitive file pattern."""
    for pattern in _SECRET_PATH_PATTERNS:
        if pattern.search(path):
            raise ValueError(
                f"blocked: '{path}' matches the secret-path guard. "
                "Credential files must not be read or written through MCP tools. "
                "To CALL a homelab service API, use the homelab_api_get / "
                "homelab_api_post / homelab_api_mutate proxy tools — they inject "
                "the credential server-side from the container env, so the key "
                "never enters context. If a proxy call returns 'credential env var "
                "not set', the key is missing from the container's env_file "
                "(/etc/homelab/homelab-mcp.env) and must be added there, not read here."
            )


def _ssh_connect(host_cfg: dict, timeout: int = 30) -> paramiko.SSHClient:
    """Open an SSH connection, falling back to fallback_hostname if the primary fails.

    host_cfg['hostname'] is tried first, then host_cfg['fallback_hostname']
    if configured and distinct — e.g. a roaming laptop lists its usual-LAN
    address as hostname (fast, common case) and its Tailscale address as
    fallback_hostname (works wherever it physically is). Which address goes
    in which field is per-host, not tied to a technology — order them by
    which is actually more often true for that specific device. Raises the
    primary connection's exception if both fail, since that's the more
    expected path and the more informative error when neither works.
    """
    def _connect_to(hostname: str) -> paramiko.SSHClient:
        client = paramiko.SSHClient()
        client.set_missing_host_key_policy(paramiko.AutoAddPolicy())
        connect_kwargs: dict[str, Any] = {
            "hostname": hostname,
            "username": host_cfg.get("user", "root"),
            "timeout": timeout,
        }
        key_path = host_cfg.get("key_path")
        if key_path:
            connect_kwargs["key_filename"] = str(key_path)
        port = host_cfg.get("port", 22)
        if port != 22:
            connect_kwargs["port"] = int(port)
        client.connect(**connect_kwargs)
        return client

    primary = host_cfg["hostname"]
    fallback = host_cfg.get("fallback_hostname")
    try:
        return _connect_to(primary)
    except Exception as primary_exc:
        if fallback and fallback != primary:
            try:
                return _connect_to(fallback)
            except Exception:
                pass
        raise primary_exc


def _ssh_exec(host_cfg: dict, command: str, timeout: int = 60, wrap: bool = True) -> dict[str, Any]:
    """Open a fresh SSH connection, run command, return stdout/stderr/exit_code.

    Wraps the remote command in `timeout --kill-after=5 <N>` so the remote
    process tree is killed if it runs too long, preventing runaway processes
    from blocking the SSH session pool after the MCP call returns.

    wrap=False skips the POSIX wrapper entirely and sends the command as-is.
    Required for Windows hosts (e.g. ganymede) — their SSH server's default
    shell is cmd.exe, which cannot parse `sh -c` / `timeout -k`. Only pass
    wrap=False for known-Windows hosts; there is no server-side kill-after
    guarantee on that path, just the paramiko channel timeout below.
    """
    client = None
    try:
        client = _ssh_connect(host_cfg)
        # Wrap with remote timeout so the process tree is killed server-side.
        # The paramiko channel timeout is set slightly higher so recv_exit_status
        # sees the normal timeout exit rather than raising a socket timeout.
        wrapped = f"timeout -k 5 {timeout} sh -c {shlex.quote(command)}" if wrap else command
        t0 = time.monotonic()
        _, stdout, stderr = client.exec_command(wrapped, timeout=timeout + 15)
        exit_code = stdout.channel.recv_exit_status()
        duration = round(time.monotonic() - t0, 2)
        out = stdout.read().decode("utf-8", errors="replace").strip()
        err = stderr.read().decode("utf-8", errors="replace").strip()
        result: dict[str, Any] = {"stdout": out, "stderr": err, "exit_code": exit_code}
        timed_out = exit_code in (124, 137)
        if exit_code == 124:
            result["error"] = f"Command timed out after {timeout}s and was terminated."
        elif exit_code == 137:
            result["error"] = f"Command was force-killed after {timeout}s (SIGKILL)."
        elif not wrap and exit_code == 255 and not out and not err:
            # Known cmd.exe quirk: `cmd 2>&1 | other` wires 2>&1 to the
            # pre-pipe stdout handle before the pipe is connected, so if
            # `cmd` doesn't exist its error text goes nowhere — both streams
            # come back empty and Windows OpenSSH reports exit 255. This is
            # not the tool swallowing output; cmd.exe sent zero bytes.
            result["error"] = (
                "Empty output with exit_code 255 on a Windows host usually means "
                "a cmd.exe redirection/pipe ordering issue, not a real command "
                "result — most commonly `cmd 2>&1 | other`, where cmd.exe binds "
                "2>&1 to the handle that existed before the pipe was set up, "
                "silently discarding the error text if the left-hand command "
                "isn't found. Retry without `2>&1` right before a pipe (drop "
                "the pipe, or move 2>&1 to the very end of the whole line)."
            )
        log.log(
            logging.WARNING if timed_out else logging.INFO,
            "ssh_exec timed out" if timed_out else "ssh_exec complete",
            extra={
                "event": "ssh_exec",
                "host": host_cfg.get("hostname"),
                "command_preview": command[:200],
                "duration_s": duration,
                "exit_code": exit_code,
                "timed_out": timed_out,
            },
        )
        return result
    except Exception as exc:  # noqa: BLE001
        log.error("ssh_exec error", extra={
            "event": "ssh_exec",
            "host": host_cfg.get("hostname"),
            "command_preview": command[:200],
            "error": str(exc),
        })
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}
    finally:
        if client is not None:
            client.close()


_OS_DETECTION_CACHE: dict[str, tuple[bool, float]] = {}  # host_name -> (is_windows, checked_at)
_OS_DETECTION_TTL = 600  # seconds


def _detect_is_windows(host_name: str, host_cfg: dict) -> bool:
    """Probe a host over SSH to determine if it's Windows or POSIX right now.

    Only reached for hosts configured with `os: auto` in config.yaml —
    currently just ganymede, a dual-boot workstation (normally Debian,
    occasionally booted to Windows for work) where a static windows: true/
    false is wrong about half the time. Every other host keeps its static
    flag and never calls this.

    Runs a bare `uname -s` with no shell wrapper — the wrapper itself
    depends on knowing the OS (see _ssh_exec's wrap param), so this can't go
    through _ssh_exec. Clean, non-empty stdout with exit 0 means POSIX;
    cmd.exe/PowerShell don't recognize `uname` and return a non-zero exit
    with empty stdout, which is treated as Windows.

    Cached for _OS_DETECTION_TTL seconds, not for the life of the container
    process — ganymede flips between Debian and Windows multiple times a
    week (see CLAUDE.md shell notes), while the container itself can stay up
    for days, so a process-lifetime cache goes stale far more often than a
    "rare mid-session boot switch" would suggest. Re-probing every 10 minutes
    costs one cheap extra `uname -s` round-trip on a cache miss, only for
    this one host.
    """
    cached = _OS_DETECTION_CACHE.get(host_name)
    if cached is not None and (time.monotonic() - cached[1]) < _OS_DETECTION_TTL:
        return cached[0]
    client = None
    try:
        client = _ssh_connect(host_cfg)
        _, stdout, _stderr = client.exec_command("uname -s", timeout=15)
        exit_code = stdout.channel.recv_exit_status()
        out = stdout.read().decode("utf-8", errors="replace").strip()
    finally:
        if client is not None:
            client.close()
    is_windows = not (exit_code == 0 and out)
    _OS_DETECTION_CACHE[host_name] = (is_windows, time.monotonic())
    log.info("OS auto-detected", extra={
        "event": "os_detect", "host": host_name, "windows": is_windows,
    })
    return is_windows


def _is_windows_host(host_name: str, host_cfg: dict) -> bool:
    """True if this host should be treated as Windows for command-wrapping
    and path-separator purposes. `os: auto` hosts (see _detect_is_windows)
    are probed live and cached; every other host uses its static
    windows: true/false as before."""
    if host_cfg.get("os") == "auto":
        return _detect_is_windows(host_name, host_cfg)
    return bool(host_cfg.get("windows", False))


def _run(host: str | None, command: str, timeout: int = 60) -> dict[str, Any]:
    """Resolve host, run command, return result dict.

    Host is resolved before the secret-path check so every return path
    (blocked or not) carries the "host" key — callers uniformly read
    result["host"], and a blocked-command dict missing it crashes the
    caller with a bare KeyError('host') instead of a clean ok:false.
    """
    host_name, host_cfg = _resolve_host(host)
    for pattern in _SECRET_PATH_PATTERNS:
        if pattern.search(command):
            # stderr is duplicated from error: most _run callers build their
            # own "error" field from result["stderr"] (not result["error"]),
            # so leaving stderr empty here would silently drop this message
            # for those callers even though the crash itself is fixed.
            msg = ("blocked: command targets a secret path. "
                   "Credential files must not be accessed via ssh_exec.")
            return {
                "stdout": "",
                "stderr": msg,
                "exit_code": 1,
                "host": host_name,
                "error": msg,
            }
    try:
        is_windows = _is_windows_host(host_name, host_cfg)
    except Exception as exc:  # noqa: BLE001 — same contract as _ssh_exec's own connect failure
        return {"stdout": "", "stderr": str(exc), "exit_code": -1, "host": host_name}
    result = _ssh_exec(host_cfg, command, timeout=timeout, wrap=not is_windows)
    result["host"] = host_name
    return result


# ---------------------------------------------------------------------------
# Proxmox API helpers
# ---------------------------------------------------------------------------


def _resolve_proxmox_node(host: str) -> dict:
    """Return node config dict for a given name or IP address."""
    nodes = _load_config().get("proxmox_nodes", [])
    if not nodes:
        raise ValueError("proxmox_nodes not configured in config.yaml")
    for node in nodes:
        if node.get("name") == host or node.get("host") == host:
            return node
    available = [f"{n.get('name')} ({n.get('host')})" for n in nodes]
    raise ValueError(f"Proxmox node '{host}' not found in config. Available: {available}")


def _proxmox_api(node_cfg: dict, method: str, path: str, **kwargs) -> dict:
    """Make an authenticated Proxmox API request. Returns parsed JSON response."""
    base_url = f"https://{node_cfg['host']}:8006/api2/json"
    env_key = f"{node_cfg['name'].upper()}_API_TOKEN"  # e.g. PROXMOX1_API_TOKEN
    api_token = os.environ.get(env_key, node_cfg.get("api_token", ""))
    if not api_token:
        raise ValueError(
            f"Proxmox token missing — set {env_key} in .env"
        )
    headers = {"Authorization": f"PVEAPIToken={api_token}"}
    resp = _requests.request(
        method,
        f"{base_url}{path}",
        headers=headers,
        verify=False,
        timeout=30,
        **kwargs,
    )
    resp.raise_for_status()
    return resp.json()


def _proxmox_wait_task(node_cfg: dict, upid: str, timeout: int = 60) -> dict:
    """Poll a Proxmox task UPID until it stops or timeout expires."""
    node = node_cfg["node"]
    encoded_upid = _url_quote(upid, safe="")
    deadline = time.time() + timeout
    while time.time() < deadline:
        resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/tasks/{encoded_upid}/status")
        data = resp.get("data", {})
        if data.get("status") == "stopped":
            exitstatus = data.get("exitstatus", "")
            return {
                "finished": True,
                "exitstatus": exitstatus,
                "ok": exitstatus == "OK",
            }
        time.sleep(1)
    return {"finished": False, "ok": False, "error": f"Task did not complete within {timeout}s"}


def _proxmox_guest_type(node_cfg: dict, vmid: int) -> str:
    """Return 'qemu' or 'lxc' for a guest on this node, or raise ValueError.

    Ask first, don't guess: Proxmox *accepts* POST /qemu/{vmid}/status/... for a
    container and returns a UPID, and only the task fails ("unable to find
    configuration file for VM 101", 2026-10-30), so a try-qemu-then-lxc
    fallback keyed on the POST raising never fires.
    """
    node = node_cfg["node"]
    for vm_type in ("qemu", "lxc"):
        resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/{vm_type}")
        if any(int(g.get("vmid", -1)) == int(vmid) for g in resp.get("data", [])):
            return vm_type
    raise ValueError(f"VMID {vmid} not found on node {node} (neither a VM nor a container)")


# ---------------------------------------------------------------------------
# Tools — Host discovery
# ---------------------------------------------------------------------------


@_tool
def list_hosts() -> dict:
    """Return all configured hosts so the model knows what targets are available."""
    cfg = _load_config()
    hosts = cfg.get("hosts", {})
    return {
        "default_host": cfg.get("default_host"),
        "hosts": {
            name: {
                "hostname": cfg.get("hostname"),
                "user": cfg.get("user"),
                "port": cfg.get("port", 22),
            }
            for name, cfg in hosts.items()
        },
    }


# ---------------------------------------------------------------------------
# Tools — Generic SSH
# ---------------------------------------------------------------------------


@_tool
def ssh_exec(command: str, host: Optional[str] = None, max_lines: int = 200,
             cwd: Optional[str] = None, timeout: int = 60) -> dict:
    """
    Run an arbitrary shell command on a named host via SSH.

    Use this for hosts your own session can't reach directly (typically proxmox1,
    proxmox2, homeassistant, ganymede, phobos -- this server holds their SSH keys).
    If you are running on docker-server, use your own shell there and plain
    `ssh smavm` for Mimas instead. Some instances disable the docker_*/file tools
    (MCP_ENABLED_TOOLS), so don't assume a dedicated tool exists -- check the
    tool list rather than going looking for one.

    Command and process substitution (`$(...)`, backticks, `<(...)`) are refused
    outside single quotes: they would run commands the allowlist never checks.

    Returns stdout, stderr, exit_code, host, and command. The remote command is
    wrapped in `timeout --kill-after=5 <timeout>` so runaway processes are
    guaranteed to be killed server-side when the deadline is reached. If the
    command is killed by timeout, exit_code will be 124 (SIGTERM) or 137 (SIGKILL)
    and an "error" key will be present in the result.

    If ssh_command_allowlist is set in config.yaml, only listed base commands
    are permitted.

    Args:
        command: Shell command to run.
        host: Named host from config (defaults to default_host).
        max_lines: Truncate stdout to this many lines (default 200). Use 0 for unlimited.
        cwd: If provided, cd into this directory before running the command.
        timeout: Remote execution timeout in seconds (default 60). The remote
            process tree is killed after this many seconds. Use a larger value
            for known slow operations (e.g. package installs). Max recommended: 90.
    """
    try:
        _, host_cfg = _resolve_host(host)
        _check_allowlist(command, host_cfg)
        if cwd:
            command = f"cd {cwd} && {command}"
        result = _run(host, command, timeout=timeout)
        result["command"] = command
        if max_lines and result["stdout"]:
            lines = result["stdout"].splitlines()
            if len(lines) > max_lines:
                result["stdout"] = "\n".join(lines[-max_lines:])
                result["truncated"] = True
        return result
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1, "host": host, "command": command}


# ---------------------------------------------------------------------------
# Tools — Docker
# ---------------------------------------------------------------------------


@_tool
def docker_ps(host: Optional[str] = None, filter: Optional[str] = None) -> dict:
    """
    List running Docker containers on a host.

    Returns a list of containers with name, image, status, and ports.

    Args:
        host: Named host from config (defaults to default_host).
        filter: Optional filter string passed to docker ps --filter (e.g. "name=loki").
    """
    fmt = '{"Name":"{{.Names}}","Image":"{{.Image}}","Status":"{{.Status}}","Ports":"{{.Ports}}"}'
    try:
        filter_flag = f" --filter {filter}" if filter else ""
        result = _run(host, f"docker ps{filter_flag} --format '{fmt}'")
        if result["exit_code"] != 0:
            return {"error": result["stderr"], "exit_code": result["exit_code"]}
        containers = []
        for line in result["stdout"].splitlines():
            line = line.strip()
            if line:
                try:
                    containers.append(json.loads(line))
                except json.JSONDecodeError:
                    containers.append({"raw": line})
        return {"containers": containers, "count": len(containers), "exit_code": 0}
    except ValueError as exc:
        return {"error": str(exc), "exit_code": -1}


@_tool
def docker_logs(container: str, host: Optional[str] = None, tail: int = 100) -> dict:
    """
    Fetch recent logs from a Docker container.

    Args:
        container: Container name or ID.
        host: Named host from config (defaults to default_host).
        tail: Number of log lines to return (default 100, max 500).
    """
    try:
        capped_tail = min(int(tail), 500)
        return _run(host, f"docker logs --tail {capped_tail} {container} 2>&1")
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}


@_tool
def docker_restart(container: str, host: Optional[str] = None) -> dict:
    """Restart a Docker container by name or ID."""
    try:
        result = _run(host, f"docker restart {container}")
        ok = result["exit_code"] == 0
        return {"ok": ok, "container": container, "host": result["host"],
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_stop(container: str, host: Optional[str] = None) -> dict:
    """Stop a running Docker container."""
    try:
        result = _run(host, f"docker stop {container}")
        ok = result["exit_code"] == 0
        return {"ok": ok, "container": container, "host": result["host"],
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_start(container: str, host: Optional[str] = None) -> dict:
    """Start a stopped Docker container."""
    try:
        result = _run(host, f"docker start {container}")
        ok = result["exit_code"] == 0
        return {"ok": ok, "container": container, "host": result["host"],
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_pull(image: str, host: Optional[str] = None) -> dict:
    """
    Pull a Docker image on a host.

    Args:
        image: Image name, e.g. 'nginx:latest' or 'ghcr.io/linuxserver/plex'.
        host: Named host from config (defaults to default_host).
    """
    try:
        result = _run(host, f"docker pull {image}")
        ok = result["exit_code"] == 0
        # Extract just the final status line — skip the noisy per-layer progress lines
        status = ""
        if result["stdout"]:
            for line in reversed(result["stdout"].splitlines()):
                line = line.strip()
                if line:
                    status = line
                    break
        return {"ok": ok, "image": image, "host": result["host"],
                "status": status,
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "image": image, "error": str(exc)}


@_tool
def docker_inspect(container: str, format: Optional[str] = None, host: Optional[str] = None) -> dict:
    """
    Inspect a Docker container's configuration and runtime state.

    Returns the full JSON inspection data, or a specific field when format is
    provided. Use this to check security options, resource limits, mounts,
    environment variables, and network settings.

    Args:
        container: Container name or ID.
        format: Optional Go template format string, e.g.
                '{{.HostConfig.SecurityOpt}}' or '{{.State.Status}}'.
        host: Named host from config (defaults to default_host).
    """
    try:
        # Block format strings that reference .Env — they bypass JSON-path redaction
        # and return raw env arrays for any container, including those with secrets.
        if format and _re.search(r'\.Env\b', format):
            return {"ok": False, "container": container,
                    "error": "format strings referencing .Env are blocked to prevent secret exposure; "
                             "use docker_inspect without a format string instead"}
        fmt_flag = f" --format '{format}'" if format else ""
        result = _run(host, f"docker inspect{fmt_flag} {container}")
        ok = result["exit_code"] == 0
        if not ok:
            return {"ok": False, "container": container, "host": result["host"],
                    "error": result["stderr"]}
        output = result["stdout"].strip()
        if not format:
            try:
                data = json.loads(output)
                item = data[0] if isinstance(data, list) and len(data) == 1 else data
                # Redact Config.Env from all containers — any container may carry secrets.
                if isinstance(item, dict) and isinstance(item.get("Config"), dict):
                    if item["Config"].pop("Env", None) is not None:
                        item["_note"] = "Config.Env redacted (may contain secrets)"
                return {"ok": True, "container": container, "host": result["host"], "data": item}
            except json.JSONDecodeError:
                pass
        return {"ok": True, "container": container, "host": result["host"], "output": output}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_exec(container: str, command: str, host: Optional[str] = None,
                 max_lines: int = 200) -> dict:
    """
    Run a command inside a running Docker container.

    Equivalent to 'docker exec <container> <command>'. Use for in-container
    diagnostics such as checking /proc/1/status for capabilities, inspecting
    running processes, or verifying installed packages.

    Args:
        container: Container name or ID.
        command: Command to run inside the container (passed to sh -c).
        host: Named host from config (defaults to default_host).
        max_lines: Truncate output to this many lines, keeping the tail
                   (default 200). Use 0 for unlimited.
    """
    try:
        result = _run(host, f"docker exec {container} sh -c {shlex.quote(command)}")
        ok = result["exit_code"] == 0
        output = result["stdout"]
        out: dict[str, Any] = {"ok": ok, "container": container, "host": result["host"],
                                "output": output}
        if max_lines and output:
            lines = output.splitlines()
            if len(lines) > max_lines:
                out["output"] = "\n".join(lines[-max_lines:])
                out["truncated"] = True
        if not ok:
            out["error"] = result["stderr"]
        return out
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_capabilities(container: str, host: Optional[str] = None) -> dict:
    """
    Return decoded Linux capabilities for a running container.

    Reads /proc/1/status inside the container to get raw hex capability masks,
    then decodes them via capsh on the host. Requires capsh (libcap2-bin) on the
    target host. Falls back to raw hex values if capsh is unavailable.

    Args:
        container: Container name or ID.
        host: Named host from config (defaults to default_host).
    """
    try:
        result = _run(host, f"docker exec {container} sh -c 'grep -E \"^Cap\" /proc/1/status'")
        if result["exit_code"] != 0:
            return {"ok": False, "container": container, "host": result["host"],
                    "error": result["stderr"] or "Failed to read /proc/1/status"}

        masks: dict[str, str] = {}
        for line in result["stdout"].splitlines():
            line = line.strip()
            if ":" in line:
                key, _, val = line.partition(":")
                masks[key.strip()] = val.strip()

        key_map = {
            "CapInh": "inheritable",
            "CapPrm": "permitted",
            "CapEff": "effective",
            "CapBnd": "bounding",
            "CapAmb": "ambient",
        }
        capabilities: dict[str, list[str]] = {}
        for cap_key, cap_name in key_map.items():
            hex_val = masks.get(cap_key, "0000000000000000")
            decode_result = _run(host, f"capsh --decode={hex_val}")
            if decode_result["exit_code"] != 0:
                capabilities[cap_name] = [f"raw:{hex_val}"]
                continue
            output = decode_result["stdout"].strip()
            if "=" in output:
                _, _, caps_str = output.partition("=")
                cap_list = [c.strip() for c in caps_str.split(",") if c.strip()]
            else:
                cap_list = []
            capabilities[cap_name] = cap_list

        return {"ok": True, "container": container, "host": result["host"],
                "capabilities": capabilities}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_stats(container: str, host: Optional[str] = None) -> dict:
    """
    Get a one-shot resource usage snapshot for a Docker container.

    Returns CPU%, memory usage/limit, memory%, network I/O, and PID count.

    Args:
        container: Container name or ID.
        host: Named host from config (defaults to default_host).
    """
    fmt = '{"Name":"{{.Name}}","CPU":"{{.CPUPerc}}","MemUsage":"{{.MemUsage}}","MemPerc":"{{.MemPerc}}","NetIO":"{{.NetIO}}","BlockIO":"{{.BlockIO}}","PIDs":"{{.PIDs}}"}'
    try:
        result = _run(host, f"docker stats --no-stream --format '{fmt}' {container}")
        ok = result["exit_code"] == 0
        if not ok:
            return {"ok": False, "container": container, "host": result["host"],
                    "error": result["stderr"]}
        output = result["stdout"].strip()
        try:
            data = json.loads(output)
            return {"ok": True, "container": container, "host": result["host"], "stats": data}
        except json.JSONDecodeError:
            return {"ok": True, "container": container, "host": result["host"], "raw": output}
    except ValueError as exc:
        return {"ok": False, "container": container, "error": str(exc)}


@_tool
def docker_compose_up(path: str, host: Optional[str] = None) -> dict:
    """
    Run 'docker compose up -d' in the given directory on a host.

    Args:
        path: Absolute path to the directory containing docker-compose.yml.
        host: Named host from config (defaults to default_host).
    """
    try:
        result = _run(host, f"cd {path} && docker compose up -d 2>&1")
        ok = result["exit_code"] == 0
        lines = result["stdout"].splitlines()
        return {"ok": ok, "host": result["host"], "path": path,
                "stdout": "\n".join(lines[-50:]) if lines else "",
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}


@_tool
def docker_compose_down(path: str, host: Optional[str] = None) -> dict:
    """
    Run 'docker compose down' in the given directory on a host.

    Args:
        path: Absolute path to the directory containing docker-compose.yml.
        host: Named host from config (defaults to default_host).
    """
    try:
        result = _run(host, f"cd {path} && docker compose down 2>&1")
        ok = result["exit_code"] == 0
        lines = result["stdout"].splitlines()
        return {"ok": ok, "host": result["host"], "path": path,
                "stdout": "\n".join(lines[-50:]) if lines else "",
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}


@_tool
def docker_compose_logs(path: str, tail: int = 100, host: Optional[str] = None) -> dict:
    """
    Fetch recent logs from all services in a Docker Compose stack.

    Args:
        path: Absolute path to the directory containing compose.yml or docker-compose.yml.
        tail: Number of recent log lines to return per service. Default 100.
        host: Named host from config (defaults to default_host).
    """
    try:
        result = _run(host, f"cd {path} && docker compose logs --tail={tail} 2>&1")
        ok = result["exit_code"] == 0
        lines = result["stdout"].splitlines()
        return {"ok": ok, "host": result["host"], "path": path,
                "stdout": "\n".join(lines[-500:]) if lines else "",
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}


@_tool
def docker_network_list(host: Optional[str] = None) -> dict:
    """
    List Docker networks on a host.

    Returns a list of networks with ID, name, driver, and scope.
    """
    fmt = '{"ID":"{{.ID}}","Name":"{{.Name}}","Driver":"{{.Driver}}","Scope":"{{.Scope}}"}'
    try:
        result = _run(host, f"docker network ls --format '{fmt}'")
        if result["exit_code"] != 0:
            return {"ok": False, "error": result["stderr"]}
        networks = []
        for line in result["stdout"].splitlines():
            line = line.strip()
            if line:
                try:
                    networks.append(json.loads(line))
                except json.JSONDecodeError:
                    networks.append({"raw": line})
        return {"ok": True, "host": result["host"], "networks": networks, "count": len(networks)}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def http_get(url: str, expected_status: Optional[int] = None, host: Optional[str] = None,
             headers: Optional[dict] = None) -> dict:
    """
    Make an HTTP GET request and return the status code and response body.

    By default the request is made from the MCP server itself — useful for
    reaching local-network services (e.g. Loki, Grafana, Prometheus).
    If host is specified, the request is made from that host via SSH using curl.

    Args:
        url: URL to fetch.
        expected_status: If provided, ok=False when the response status doesn't match.
        host: Named host from config. If specified, curl runs on that host via SSH.
        headers: Optional dict of HTTP headers (e.g. {"Authorization": "Bearer tk_..."}).
    """
    try:
        if host:
            header_flags = "".join(f" -H {shlex.quote(k + ': ' + v)}" for k, v in (headers or {}).items())
            # shlex.quote, matching header_flags above — {!r} is Python repr, not a
            # shell quoter, and emits DOUBLE quotes for anything containing a single
            # quote, which would let the shell expand $... and backticks in the URL.
            result = _run(host, f"curl -s -o /dev/null -w '%{{http_code}}' --max-time 10{header_flags} {shlex.quote(url)}")
            if result["exit_code"] != 0:
                return {"ok": False, "url": url, "host": result["host"],
                        "error": result["stderr"] or result["stdout"]}
            status_code = int(result["stdout"].strip())
            matched = expected_status is None or status_code == expected_status
            return {"ok": matched, "url": url, "host": result["host"],
                    "status_code": status_code,
                    **({"expected_status": expected_status,
                        "error": f"Expected {expected_status}, got {status_code}"} if not matched else {})}
        else:
            resp = _requests.get(url, timeout=10, verify=False, headers=headers or {})
            status_code = resp.status_code
            matched = expected_status is None or status_code == expected_status
            return {"ok": matched, "url": url, "status_code": status_code,
                    "body": resp.text[:2000],
                    **({"expected_status": expected_status,
                        "error": f"Expected {expected_status}, got {status_code}"} if not matched else {})}
    except ValueError as exc:
        return {"ok": False, "url": url, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "url": url, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — systemctl
# ---------------------------------------------------------------------------


@_tool
def systemctl_status(service: str, host: Optional[str] = None) -> dict:
    """Return the systemctl status of a service on the named host."""
    try:
        return _run(host, f"systemctl status {service} --no-pager")
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}


@_tool
def systemctl_restart(service: str, host: Optional[str] = None) -> dict:
    """Restart a systemd service on the named host."""
    try:
        result = _run(host, f"systemctl restart {service}")
        ok = result["exit_code"] == 0
        return {"ok": ok, "service": service, "host": result["host"],
                **({"error": result["stderr"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "service": service, "error": str(exc)}


@_tool
def systemctl_list(host: Optional[str] = None, state: Optional[str] = None) -> dict:
    """
    List systemd service units on a host, with optional state filter.

    Useful for discovering what is running, failed, or inactive without
    needing to know service names in advance.

    Args:
        host: Named host from config (defaults to default_host).
        state: Filter by unit state — e.g. "failed", "active", "inactive",
               "running". Omit to list all loaded service units.
    """
    try:
        cmd = "systemctl list-units --type=service --no-pager --plain --no-legend"
        if state:
            cmd += f" --state={state}"
        result = _run(host, cmd)
        if result["exit_code"] != 0:
            return {"ok": False, "error": result["stderr"], "host": result["host"]}
        units = []
        for line in result["stdout"].splitlines():
            parts = line.split(None, 4)
            if len(parts) < 4:
                continue
            units.append({
                "unit": parts[0],
                "load": parts[1],
                "active": parts[2],
                "sub": parts[3],
                "description": parts[4] if len(parts) > 4 else "",
            })
        return {"units": units, "count": len(units), "host": result["host"]}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def kill_pid(pid: int, signal: str = "TERM", host: Optional[str] = None) -> dict:
    """
    Send a signal to a single process by numeric PID.

    Deliberately narrower than adding `kill` to the raw ssh_command_allowlist:
    pid is a validated int (no shell metacharacters, no `$(...)` substitution
    possible) and must be a real, positive PID — not 0, 1, or negative, which
    `kill` treats as a broadcast to whole process groups / every process the
    SSH user owns. There is no pattern-matching form (pkill/killall) — those
    can silently match nothing (a "safe-looking" pattern giving false
    confidence, e.g. `pkill -f 'tsx watch src'` when the real command line
    never contains that literal string) or match more than intended. Identify
    the exact PID with `ssh_exec` + `ps` first, then kill it here.

    SSH connects as the configured host user, so this can only signal
    processes that user owns — same blast radius as `docker stop` on an
    arbitrary container, not a new trust tier.

    Args:
        pid: Numeric process ID to signal (must already be known — this tool
             does not search for processes).
        signal: Signal name, default "TERM". Common: TERM, KILL, HUP, INT.
        host: Named host from config (defaults to default_host).
    """
    try:
        pid = int(pid)
        if pid < 2:
            return {"ok": False, "pid": pid,
                     "error": "Refusing to signal PID < 2 — 0/1/negative PIDs are "
                              "broadcast targets (process group / 'every process "
                              "you own'), not a single process."}
        sig = signal.strip().upper().removeprefix("SIG")
        if not _re.fullmatch(r"[A-Z0-9]+", sig):
            return {"ok": False, "pid": pid, "error": f"Invalid signal name: {signal!r}"}
        result = _run(host, f"kill -{sig} {pid}")
        ok = result["exit_code"] == 0
        return {"ok": ok, "pid": pid, "signal": sig, "host": result["host"],
                **({"error": result["stderr"] or f"kill exited {result['exit_code']}"} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "pid": pid, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — File I/O
# ---------------------------------------------------------------------------


@_tool
def read_file(path: str, host: Optional[str] = None, max_bytes: int = 51200,
              use_sudo: bool = False, offset_bytes: int = 0) -> dict:
    """
    Read the contents of a file on a remote host over SSH (SFTP).

    Returns the file content as a string, or an error message.

    Args:
        path: Absolute path to the file on the remote host.
        host: Named host from config (defaults to default_host).
        max_bytes: Maximum bytes to read (default 50 KB). Use 0 for unlimited.
        use_sudo: If True, read via 'sudo cat' instead of SFTP. Use for root-owned
                  files that the SSH user cannot access directly. Requires passwordless
                  sudo on the target host.
        offset_bytes: Byte offset to seek to before reading (default 0 = start of file).
                      Use stat_file to get file size, then compute offset from grep line
                      numbers to reach content near the end of large files.
    """
    try:
        _check_secret_path(path)
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"content": None, "error": str(exc), "host": host, "path": path}

    if use_sudo:
        try:
            result = _run(host, f"sudo cat {path}")
            if result["exit_code"] != 0:
                return {"content": None, "error": result["stderr"],
                        "host": host_name, "path": path}
            content = result["stdout"]
            out: dict[str, Any] = {"content": content, "host": host_name, "path": path}
            if max_bytes and len(content.encode()) > max_bytes:
                out["content"] = content.encode()[:max_bytes].decode("utf-8", errors="replace")
                out["truncated"] = True
            return out
        except ValueError as exc:
            return {"content": None, "error": str(exc), "host": host_name, "path": path}

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()
        with sftp.file(path, "r") as f:
            if offset_bytes:
                f.seek(offset_bytes)
            raw = f.read(max_bytes if max_bytes else -1)
        sftp.close()
        content = raw.decode("utf-8", errors="replace")
        result: dict[str, Any] = {"content": content, "host": host_name, "path": path}
        if offset_bytes:
            result["offset_bytes"] = offset_bytes
        if max_bytes and len(raw) == max_bytes:
            result["truncated"] = True
        return result
    except Exception as exc:  # noqa: BLE001
        return {"content": None, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


@_tool
def write_file(path: str, content: str, host: Optional[str] = None,
               use_sudo: bool = False) -> dict:
    """
    Write (overwrite) a file on a remote host over SSH (SFTP).

    WARNING: This replaces the file entirely. Make sure to read it first if you
    only intend to make partial changes.

    Args:
        path: Absolute path to the file on the remote host.
        content: File content to write (UTF-8).
        host: Named host from config (defaults to default_host).
        use_sudo: If True, write via 'sudo tee' instead of SFTP. Use for root-owned
                  files that the SSH user cannot write directly. Requires passwordless
                  sudo on the target host.
    """
    try:
        _check_secret_path(path)
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"success": False, "error": str(exc), "host": host, "path": path}

    if use_sudo:
        client = None
        try:
            client = _ssh_connect(host_cfg)
            stdin, stdout, stderr = client.exec_command(f"sudo tee {path} > /dev/null", timeout=30)
            stdin.write(content.encode("utf-8"))
            stdin.channel.shutdown_write()
            exit_code = stdout.channel.recv_exit_status()
            err = stderr.read().decode("utf-8", errors="replace").strip()
            client.close()
            if exit_code != 0:
                return {"success": False, "error": err, "host": host_name, "path": path}
            return {"success": True, "host": host_name, "path": path}
        except Exception as exc:  # noqa: BLE001
            return {"success": False, "error": str(exc), "host": host_name, "path": path}

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()
        with sftp.file(path, "w") as f:
            f.write(content.encode("utf-8"))
        sftp.close()
        return {"success": True, "host": host_name, "path": path}
    except Exception as exc:  # noqa: BLE001
        return {"success": False, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


@_tool
def patch_file(
    path: str,
    old_string: str,
    new_string: str,
    host: Optional[str] = None,
    replace_all: bool = False,
    use_sudo: bool = False,
) -> dict:
    """
    Make a targeted string replacement in a remote file over SSH (SFTP).

    Reads the file, replaces old_string with new_string, and writes it back —
    without loading the full content into the conversation. Prefer this over
    read_file + write_file for small edits to large config files.

    If old_string appears more than once and replace_all is False, the tool
    refuses and returns the match count so you can widen the context to make
    old_string unique.

    Args:
        path: Absolute path to the file on the remote host.
        old_string: Exact string to find (not a regex). Must be unique unless
                    replace_all is True.
        new_string: String to replace it with.
        host: Named host from config (defaults to default_host).
        replace_all: If True, replace every occurrence. Default False.
        use_sudo: If True, read via 'sudo cat' and write via 'sudo tee'. Use for
                  root-owned files the SSH user cannot access directly. Requires
                  passwordless sudo on the target host.
    """
    try:
        _check_secret_path(path)
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host, "path": path}

    if use_sudo:
        client = None
        try:
            client = _ssh_connect(host_cfg)
            _, stdout_r, stderr_r = client.exec_command(f"sudo cat {path}", timeout=30)
            content = stdout_r.read().decode("utf-8", errors="replace")
            if stdout_r.channel.recv_exit_status() != 0:
                err = stderr_r.read().decode("utf-8", errors="replace").strip()
                return {"ok": False, "error": err, "host": host_name, "path": path}
            count = content.count(old_string)
            if count == 0:
                return {"ok": False, "error": "old_string not found in file.", "host": host_name, "path": path}
            if count > 1 and not replace_all:
                return {
                    "ok": False,
                    "error": (
                        f"old_string found {count} times — refusing to replace ambiguously. "
                        "Expand old_string to include more context to make it unique, "
                        "or set replace_all=True to replace all occurrences."
                    ),
                    "match_count": count,
                    "host": host_name,
                    "path": path,
                }
            new_content = content.replace(old_string, new_string) if replace_all else content.replace(old_string, new_string, 1)
            stdin_w, stdout_w, stderr_w = client.exec_command(f"sudo tee {path} > /dev/null", timeout=30)
            stdin_w.write(new_content.encode("utf-8"))
            stdin_w.channel.shutdown_write()
            exit_code = stdout_w.channel.recv_exit_status()
            err = stderr_w.read().decode("utf-8", errors="replace").strip()
            if exit_code != 0:
                return {"ok": False, "error": err, "host": host_name, "path": path}
            return {"ok": True, "host": host_name, "path": path, "replacements": count if replace_all else 1}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "host": host_name, "path": path}
        finally:
            if client is not None:
                client.close()

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()

        with sftp.file(path, "r") as f:
            content = f.read().decode("utf-8", errors="replace")

        count = content.count(old_string)
        if count == 0:
            return {"ok": False, "error": "old_string not found in file.", "host": host_name, "path": path}
        if count > 1 and not replace_all:
            return {
                "ok": False,
                "error": (
                    f"old_string found {count} times — refusing to replace ambiguously. "
                    "Expand old_string to include more context to make it unique, "
                    "or set replace_all=True to replace all occurrences."
                ),
                "match_count": count,
                "host": host_name,
                "path": path,
            }

        new_content = content.replace(old_string, new_string) if replace_all else content.replace(old_string, new_string, 1)
        with sftp.file(path, "w") as f:
            f.write(new_content.encode("utf-8"))
        sftp.close()

        return {
            "ok": True,
            "host": host_name,
            "path": path,
            "replacements": count if replace_all else 1,
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


@_tool
def regex_patch_file(
    path: str,
    pattern: str,
    replacement: str,
    host: Optional[str] = None,
    flags: str = "",
    use_sudo: bool = False,
) -> dict:
    """
    Make a targeted regex replacement in a remote file over SSH (SFTP).

    Reads the file, applies re.sub(pattern, replacement, content, flags=...) and
    writes it back. Use this over patch_file when the match spans many lines or
    requires pattern syntax (e.g. removing an entire function block with DOTALL).

    If the pattern matches zero times the tool refuses and returns an error so
    you know the pattern needs adjustment before anything is written.

    Args:
        path: Absolute path to the file on the remote host.
        pattern: Python regex pattern string.
        replacement: Replacement string (supports backreferences like \\1).
        host: Named host from config (defaults to default_host).
        flags: Pipe-separated regex flag names, e.g. "DOTALL" or "DOTALL|MULTILINE".
               Supported: DOTALL, MULTILINE, IGNORECASE, VERBOSE.
        use_sudo: If True, read via 'sudo cat' and write via 'sudo tee'.
    """
    flag_map = {
        "DOTALL": _re.DOTALL,
        "MULTILINE": _re.MULTILINE,
        "IGNORECASE": _re.IGNORECASE,
        "VERBOSE": _re.VERBOSE,
    }
    re_flags = 0
    for name in (f.strip() for f in flags.split("|") if f.strip()):
        if name not in flag_map:
            return {"ok": False, "error": f"Unknown flag: {name!r}. Supported: {list(flag_map)}", "path": path}
        re_flags |= flag_map[name]

    try:
        compiled = _re.compile(pattern, re_flags)
    except _re.error as exc:
        return {"ok": False, "error": f"Invalid regex: {exc}", "path": path}

    try:
        _check_secret_path(path)
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host, "path": path}

    def _apply(content: str) -> tuple[str, int]:
        matches = len(compiled.findall(content))
        if matches == 0:
            return content, 0
        return compiled.sub(replacement, content), matches

    if use_sudo:
        client = None
        try:
            client = _ssh_connect(host_cfg)
            _, stdout_r, stderr_r = client.exec_command(f"sudo cat {path}", timeout=30)
            content = stdout_r.read().decode("utf-8", errors="replace")
            if stdout_r.channel.recv_exit_status() != 0:
                err = stderr_r.read().decode("utf-8", errors="replace").strip()
                return {"ok": False, "error": err, "host": host_name, "path": path}
            new_content, count = _apply(content)
            if count == 0:
                return {"ok": False, "error": "Pattern matched zero times — nothing written.", "host": host_name, "path": path}
            stdin_w, stdout_w, stderr_w = client.exec_command(f"sudo tee {path} > /dev/null", timeout=30)
            stdin_w.write(new_content.encode("utf-8"))
            stdin_w.channel.shutdown_write()
            exit_code = stdout_w.channel.recv_exit_status()
            err = stderr_w.read().decode("utf-8", errors="replace").strip()
            if exit_code != 0:
                return {"ok": False, "error": err, "host": host_name, "path": path}
            return {"ok": True, "host": host_name, "path": path, "replacements": count}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc), "host": host_name, "path": path}
        finally:
            if client is not None:
                client.close()

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()

        with sftp.file(path, "r") as f:
            content = f.read().decode("utf-8", errors="replace")

        new_content, count = _apply(content)
        if count == 0:
            sftp.close()
            return {"ok": False, "error": "Pattern matched zero times — nothing written.", "host": host_name, "path": path}

        with sftp.file(path, "w") as f:
            f.write(new_content.encode("utf-8"))
        sftp.close()

        return {"ok": True, "host": host_name, "path": path, "replacements": count}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


@_tool
def tail_file(path: str, lines: int = 50, host: Optional[str] = None) -> dict:
    """
    Return the last N lines of a file on a remote host.

    More efficient than read_file for log files — avoids loading the entire
    file into context when you only need recent entries.

    Args:
        path: Absolute path to the file on the remote host.
        lines: Number of lines to return from the end (default 50, max 500).
        host: Named host from config (defaults to default_host).
    """
    try:
        _check_secret_path(path)
        capped = min(int(lines), 500)
        result = _run(host, f"tail -n {capped} {path}")
        if result["exit_code"] != 0:
            return {"ok": False, "error": result["stderr"], "host": result["host"], "path": path}
        return {
            "content": result["stdout"],
            "lines": len(result["stdout"].splitlines()),
            "host": result["host"],
            "path": path,
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "path": path}


@_tool
def grep_file(path: str, pattern: str, host: Optional[str] = None, context: int = 0,
               max_matches: int = 200) -> dict:
    """
    Search for a pattern in a remote file and return matching lines.

    Returns only the matching lines (with optional context) rather than the
    full file — keeps large file content out of the conversation.

    Args:
        path: Absolute path to the file on the remote host.
        pattern: Search string or extended regex (ERE) — `a|b` alternation works.
        host: Named host from config (defaults to default_host).
        context: Number of lines to show before and after each match (default 0, max 5).
        max_matches: Cap matches at this many (default 200, max 2000 — a
                     generic/unanchored pattern against a huge file can
                     otherwise match many thousands of times). Passed to
                     grep -m, which stops the remote grep early rather than
                     transferring everything and truncating afterward.
    """
    try:
        _check_secret_path(path)
        ctx = min(int(context), 5)
        ctx_flag = f" -C {ctx}" if ctx > 0 else ""
        cap = min(int(max_matches), 2000) if max_matches else 2000
        # -E (ERE), not plain grep (BRE). In BRE `|` is a LITERAL pipe, so an
        # ordinary `a|b` alternation silently matched nothing and returned
        # {"matches": [], "match_count": 0} — indistinguishable from a genuine
        # no-match. Found 2026-09-21 by holocron-audit, which reported that
        # patterns using `|` simply didn't match and fell back to shell grep.
        #
        # shlex.quote, not {!r}. Python's repr is not a shell quoter: it doubles
        # backslashes (so the BRE workaround `a\|b` was broken too), and for a
        # pattern containing a single quote it emits DOUBLE quotes, which lets
        # the shell expand the contents — `it's $HOME` became `it's /home/skip`.
        result = _run(host, f"grep -nE{ctx_flag} -m {cap} {shlex.quote(pattern)} {shlex.quote(path)}")
        if result["exit_code"] == 1 and not result["stderr"]:
            # exit code 1 with empty stderr = no matches (not an error). On
            # Windows hosts cmd.exe's "not recognized" error also exits 1, but
            # populates stderr — the stderr check keeps that a real error
            # instead of a false "no matches" (there is no grep.exe on PATH
            # on ganymede today, so grep_file will correctly error there).
            return {"matches": [], "match_count": 0, "host": result["host"], "path": path}
        if result["exit_code"] != 0:
            return {"ok": False, "error": result["stderr"] or f"grep exited {result['exit_code']}", "host": result["host"], "path": path}
        lines = result["stdout"].splitlines()
        match_count = len([l for l in lines if ":" in l])
        out = {
            "matches": lines,
            "match_count": match_count,
            "host": result["host"],
            "path": path,
        }
        if match_count >= cap:
            out["truncated"] = True
            out["note"] = (
                f"Stopped after {cap} matches — there may be more in the "
                "file. Narrow the pattern or raise max_matches to see further."
            )
        return out
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "path": path}


@_tool
def stat_file(path: str, host: Optional[str] = None) -> dict:
    """
    Return metadata for a file or directory on a remote host without reading its content.

    Returns exists, type (file/directory/symlink), size_bytes, size_kb, and
    modified time. Use this to check whether a path exists or how large a file
    is before deciding to read it.

    Args:
        path: Absolute path on the remote host.
        host: Named host from config (defaults to default_host).
    """
    try:
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host, "path": path}

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()
        try:
            attr = sftp.stat(path)
        except FileNotFoundError:
            return {"exists": False, "host": host_name, "path": path}
        finally:
            sftp.close()

        mode = attr.st_mode or 0
        if _stat.S_ISDIR(mode):
            file_type = "directory"
        elif _stat.S_ISLNK(mode):
            file_type = "symlink"
        else:
            file_type = "file"

        size_bytes = attr.st_size or 0
        modified = (
            datetime.fromtimestamp(attr.st_mtime, tz=timezone.utc).isoformat()
            if attr.st_mtime else None
        )
        return {
            "exists": True,
            "type": file_type,
            "size_bytes": size_bytes,
            "size_kb": round(size_bytes / 1024, 1),
            "modified": modified,
            "host": host_name,
            "path": path,
        }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


@_tool
def list_directory(path: str, host: Optional[str] = None, all: bool = True,
                   use_sudo: bool = False) -> dict:
    """
    List the contents of a directory on a remote host.

    Returns a structured list of entries with name, type, permissions, size, and
    modified time. Uses SFTP (like read_file/stat_file), so it works against
    Windows hosts too — unlike a shell `ls`, which cmd.exe doesn't have.

    Args:
        path: Absolute path to the directory on the remote host.
        host: Named host from config (defaults to default_host).
        all: Include hidden files (dot-files). Default True. Ignored with use_sudo
             (sudo ls always shows everything `ls -la` would).
        use_sudo: If True, run `ls` via sudo instead of SFTP. Use for directories
                  only accessible as root (e.g. /var/lib/docker/volumes/) — SFTP
                  can't sudo. Requires passwordless sudo; Linux hosts only.
                  Returns resolved owner/group names on this path, unlike the
                  default SFTP path (see below).
    """
    if use_sudo:
        try:
            result = _run(host, f"sudo ls -la --time-style=long-iso {path} 2>&1")
        except ValueError as exc:
            return {"ok": False, "path": path, "error": str(exc)}
        if result["exit_code"] != 0:
            return {"ok": False, "path": path, "host": result["host"], "error": result["stdout"]}

        entries = []
        for line in result["stdout"].splitlines():
            if line.startswith("total "):
                continue
            parts = line.split(None, 8)
            if len(parts) < 8:
                continue
            perms, _, owner, group, size, date, time_, *name_parts = parts
            name = " ".join(name_parts)
            display_name, target = name.split(" -> ", 1) if " -> " in name else (name, None)
            entry: dict[str, Any] = {
                "name": display_name,
                "permissions": perms,
                "owner": owner,
                "group": group,
                "size_bytes": int(size) if size.isdigit() else size,
                "modified": f"{date} {time_}",
                "type": "directory" if perms.startswith("d") else
                        "symlink" if perms.startswith("l") else "file",
            }
            if target:
                entry["symlink_target"] = target
            entries.append(entry)

        if not entries:
            return {"ok": False, "path": path, "host": result["host"],
                    "error": "sudo ls succeeded but returned no entries — sudo may lack a TTY or the path is empty."}
        return {"ok": True, "path": path, "host": result["host"],
                "entries": entries, "count": len(entries)}

    try:
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}

    client = None
    try:
        sep = "\\" if _is_windows_host(host_name, host_cfg) else "/"
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()
        entries = []
        for attr in sftp.listdir_attr(path):
            name = attr.filename
            if not all and name.startswith("."):
                continue
            mode = attr.st_mode or 0
            entry: dict[str, Any] = {
                "name": name,
                "permissions": _stat.filemode(mode) if mode else None,
                "owner": attr.st_uid,   # numeric — SFTP doesn't resolve names;
                "group": attr.st_gid,   # meaningless (0) on most Windows OpenSSH servers
                "size_bytes": attr.st_size,
                "modified": (
                    datetime.fromtimestamp(attr.st_mtime, tz=timezone.utc).isoformat()
                    if attr.st_mtime else None
                ),
                "type": "directory" if _stat.S_ISDIR(mode) else
                        "symlink" if _stat.S_ISLNK(mode) else "file",
            }
            if entry["type"] == "symlink":
                try:
                    entry["symlink_target"] = sftp.readlink(f"{path.rstrip(sep)}{sep}{name}")
                except Exception:  # noqa: BLE001 — best-effort, don't fail the listing over it
                    pass
            entries.append(entry)
        sftp.close()
        return {"ok": True, "path": path, "host": host_name,
                "entries": entries, "count": len(entries)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "path": path, "host": host_name, "error": str(exc)}
    finally:
        if client is not None:
            client.close()


# ---------------------------------------------------------------------------
# Screenshots — multi-host, image-returning
# ---------------------------------------------------------------------------
#
# Screenshots are taken on Windows laptops/desktops (ganymede, phobos) but
# Claude sessions can run on any host (docker-server, or natively on
# ganymede/phobos), and the physical machine being typed on doesn't have to
# match the machine the session runs on. So these tools never assume "local
# file" — they always fetch over SFTP from whichever configured host(s) have
# a screenshot_dir set, and merge results by recency so the caller doesn't
# need to know or guess which machine has the screenshot.

_SCREENSHOT_CONNECT_TIMEOUT = 6  # short on purpose — a sleeping/offline
# laptop (phobos) must fail fast, not stall a multi-host query for 30s.
_SCREENSHOT_MAX_DIMENSION = 1568  # matches Claude's vision downscale
# threshold — sending more pixels than this costs bytes/tokens for no
# fidelity gain.
_SCREENSHOT_MAX_BYTES = 3_500_000  # raw bytes; base64 inflates ~33%, this
# keeps the encoded payload safely under common ~5MB image-upload caps.
_SCREENSHOT_EXTENSIONS = (".png", ".jpg", ".jpeg", ".gif", ".webp", ".bmp")
_SCREENSHOT_UNREACHABLE_COOLDOWN = 1800  # 30 min — once a host fails, skip
# retrying it (no more 6s waits) until the cooldown lapses or recheck=True is
# passed. Process-lifetime cache (in-memory, resets on container restart);
# the cooldown is a safety net for a stuck flag, not the expected recovery
# path — the expected path is the caller passing recheck=True once told the
# host is back.

_SCREENSHOT_UNREACHABLE: dict[str, float] = {}  # host_name -> epoch time of last failure


def _screenshot_host_skip_entry(host_name: str, recheck: bool) -> Optional[dict]:
    """None if host_name should be tried; else the unreachable_hosts entry to use instead."""
    since = _SCREENSHOT_UNREACHABLE.get(host_name)
    if since is None or recheck:
        return None
    if time.time() - since >= _SCREENSHOT_UNREACHABLE_COOLDOWN:
        return None
    return {
        "host": host_name,
        "error": "skipped — marked unreachable at a recent check; pass recheck=True to retry now",
        "cached": True,
        "since": datetime.fromtimestamp(since, tz=timezone.utc).isoformat(),
    }


def _screenshot_hosts() -> list[tuple[str, dict]]:
    """Every configured host with a screenshot_dir set.

    Adding/removing a screenshot host is a config.yaml edit (hot-reloaded),
    not a code change.
    """
    cfg = _load_config()
    hosts: dict = cfg.get("hosts", {})
    return [(name, h) for name, h in hosts.items() if h.get("screenshot_dir")]


def _screenshot_sftp_connect(host_cfg: dict, timeout: int = _SCREENSHOT_CONNECT_TIMEOUT):
    """Short-timeout SSH+SFTP connection (hostname, falling back to
    fallback_hostname per _ssh_connect). Caller must close the returned client."""
    client = _ssh_connect(host_cfg, timeout=timeout)
    return client, client.open_sftp()


def _screenshot_path(host_name: str, host_cfg: dict, filename: str) -> str:
    sep = "\\" if _is_windows_host(host_name, host_cfg) else "/"
    return f"{host_cfg['screenshot_dir'].rstrip(sep)}{sep}{filename}"


def _list_screenshots_raw(limit: int, recheck: bool = False) -> tuple[list[dict], list[dict]]:
    """Query every screenshot host over SFTP; return (entries, unreachable_hosts).

    entries are newest-first across all hosts combined. A host that times out
    or errors is recorded in unreachable_hosts and skipped, rather than
    failing the whole call — see _SCREENSHOT_CONNECT_TIMEOUT. A host that
    just failed is skipped without retrying (no repeated 6s waits) until
    _SCREENSHOT_UNREACHABLE_COOLDOWN lapses or recheck=True is passed — see
    _screenshot_host_skip_entry.
    """
    entries: list[dict] = []
    unreachable: list[dict] = []
    for host_name, host_cfg in _screenshot_hosts():
        skip_entry = _screenshot_host_skip_entry(host_name, recheck)
        if skip_entry is not None:
            unreachable.append(skip_entry)
            continue
        client = None
        try:
            client, sftp = _screenshot_sftp_connect(host_cfg)
            _SCREENSHOT_UNREACHABLE.pop(host_name, None)
            for attr in sftp.listdir_attr(host_cfg["screenshot_dir"]):
                name = attr.filename
                if not name.lower().endswith(_SCREENSHOT_EXTENSIONS):
                    continue
                entries.append({
                    "host": host_name,
                    "filename": name,
                    "size_bytes": attr.st_size,
                    "modified": (
                        datetime.fromtimestamp(attr.st_mtime, tz=timezone.utc).isoformat()
                        if attr.st_mtime else None
                    ),
                    "_mtime": attr.st_mtime or 0,
                })
        except Exception as exc:  # noqa: BLE001
            _SCREENSHOT_UNREACHABLE[host_name] = time.time()
            unreachable.append({"host": host_name, "error": str(exc), "cached": False})
        finally:
            if client is not None:
                client.close()

    entries.sort(key=lambda e: e["_mtime"], reverse=True)
    for e in entries:
        del e["_mtime"]
    return entries[:limit], unreachable


def _prepare_screenshot_bytes(raw: bytes, filename: str) -> tuple[bytes, str, dict]:
    """Downscale/recompress an oversized screenshot; pass small ones through untouched.

    Returns (final_bytes, mime_type, metadata dict describing what happened).
    """
    meta: dict[str, Any] = {"original_size_bytes": len(raw)}
    try:
        img = PILImage.open(io.BytesIO(raw))
        img.load()
    except Exception as exc:  # noqa: BLE001
        # Undecodable (or a format Pillow doesn't handle) — pass raw bytes
        # through as-is rather than failing; the client may still render it.
        meta["resized"] = False
        meta["warning"] = f"could not decode for resize check: {exc}"
        ext = filename.lower().rsplit(".", 1)[-1] if "." in filename else "png"
        mime = {"jpg": "image/jpeg"}.get(ext, f"image/{ext}")
        return raw, mime, meta

    meta["original_dimensions"] = f"{img.width}x{img.height}"
    longest_edge = max(img.width, img.height)
    if longest_edge <= _SCREENSHOT_MAX_DIMENSION and len(raw) <= _SCREENSHOT_MAX_BYTES:
        meta["resized"] = False
        return raw, PILImage.MIME.get(img.format, "image/png"), meta

    if longest_edge > _SCREENSHOT_MAX_DIMENSION:
        scale = _SCREENSHOT_MAX_DIMENSION / longest_edge
        img = img.resize(
            (max(1, round(img.width * scale)), max(1, round(img.height * scale))),
            PILImage.LANCZOS,
        )
    if img.mode in ("RGBA", "P", "LA"):
        img = img.convert("RGB")

    buf = io.BytesIO()
    img.save(buf, format="JPEG", quality=85, optimize=True)
    final = buf.getvalue()
    meta.update({
        "resized": True,
        "returned_dimensions": f"{img.width}x{img.height}",
        "returned_size_bytes": len(final),
    })
    return final, "image/jpeg", meta


@_tool
def list_screenshots(n: int = 5, recheck: bool = False) -> dict:
    """
    List the most recent screenshots across all configured screenshot hosts.

    Screenshots are taken locally on Windows machines (ganymede, phobos) and
    read remotely over SFTP — works no matter which host this Claude session
    itself is running on. Hosts that are unreachable (e.g. a sleeping laptop)
    are skipped rather than failing the call; check unreachable_hosts if an
    expected screenshot is missing. Once a host fails, it's skipped without
    retrying (no repeated multi-second waits) for a while — see recheck.

    Args:
        n: Maximum number of screenshots to return, newest first (default 5).
        recheck: If True, retry every host now even if one recently failed
                 and would otherwise be skipped from cache. Use this when
                 told a previously-unreachable host is back online — don't
                 set it on every call, only once, right after being told.
    """
    entries, unreachable = _list_screenshots_raw(n, recheck=recheck)
    return {"screenshots": entries, "count": len(entries), "unreachable_hosts": unreachable}


@_tool
def get_screenshot(filename: Optional[str] = None, host: Optional[str] = None,
                    recheck: bool = False) -> list:
    """
    Fetch a screenshot and return it as a viewable image.

    With no arguments, returns the single most recent screenshot across every
    configured screenshot host — the caller does not need to know which
    physical machine it was taken on. Pass filename (from list_screenshots)
    to fetch a specific one; pass host too only if that filename could exist
    on more than one host.

    Large images are automatically downscaled/recompressed to JPEG before
    being returned, to stay within a safe size for the model to view — see
    the accompanying metadata for original vs. returned dimensions/size.

    Args:
        filename: Specific screenshot filename. If omitted, the most recent
                  screenshot across all hosts is used.
        host: Named host to fetch from. Only needed to disambiguate a
              filename that exists on more than one host.
        recheck: If True, retry a recently-unreachable host now instead of
                 skipping it from cache. See list_screenshots' recheck.
    """
    if filename is None:
        entries, unreachable = _list_screenshots_raw(1, recheck=recheck)
        if not entries:
            return [{"error": "No screenshots found.", "unreachable_hosts": unreachable}]
        host_name, filename = entries[0]["host"], entries[0]["filename"]
    else:
        candidates = [(h, cfg) for h, cfg in _screenshot_hosts() if host is None or h == host]
        if host is not None and not candidates:
            return [{"error": f"Host '{host}' has no screenshot_dir configured."}]
        found: list[str] = []
        skipped: list[dict] = []
        for h, cfg in candidates:
            skip_entry = _screenshot_host_skip_entry(h, recheck)
            if skip_entry is not None:
                skipped.append(skip_entry)
                continue
            client = None
            try:
                client, sftp = _screenshot_sftp_connect(cfg)
                sftp.stat(_screenshot_path(h, cfg, filename))
                _SCREENSHOT_UNREACHABLE.pop(h, None)
                found.append(h)
            except FileNotFoundError:
                continue
            except Exception:  # noqa: BLE001 — host unreachable, not just a missing file
                _SCREENSHOT_UNREACHABLE[h] = time.time()
                continue
            finally:
                if client is not None:
                    client.close()
        if not found:
            return [{"error": f"'{filename}' not found on any reachable screenshot host.",
                     "skipped_hosts": skipped}]
        if len(found) > 1:
            return [{"error": f"'{filename}' exists on multiple hosts {found} — pass host= to disambiguate."}]
        host_name = found[0]

    host_cfg = dict(_screenshot_hosts())[host_name]
    client = None
    target_path = None
    try:
        target_path = _screenshot_path(host_name, host_cfg, filename)
        client, sftp = _screenshot_sftp_connect(host_cfg)
        with sftp.file(target_path, "rb") as f:
            raw = f.read()
        _SCREENSHOT_UNREACHABLE.pop(host_name, None)
    except Exception as exc:  # noqa: BLE001
        _SCREENSHOT_UNREACHABLE[host_name] = time.time()
        return [{"error": str(exc), "host": host_name, "path": target_path}]
    finally:
        if client is not None:
            client.close()

    data, mime, meta = _prepare_screenshot_bytes(raw, filename)
    meta.update({"host": host_name, "filename": filename, "path": target_path})
    return [MCPImage(data=data, format=mime.split("/")[-1]), meta]


@_tool
def rclone_ls(remote_path: str, host: Optional[str] = None,
              max_depth: int = 1, recursive: bool = False) -> dict:
    """
    List files on an rclone remote, returning structured size+path entries.

    Runs `rclone ls` on the target host via SSH. Output is parsed into a list
    of {"size_bytes": int, "path": str} entries.

    Args:
        remote_path: rclone remote path, e.g. "b2:my-backups/subdir/".
        host: Named host from config (defaults to default_host).
        max_depth: Passed as --max-depth (default 1). Ignored when recursive=True.
        recursive: If True, omit --max-depth and list all files recursively.
    """
    try:
        depth_flag = "" if recursive else f"--max-depth {max_depth}"
        cmd = f"rclone ls {depth_flag} {shlex.quote(remote_path)}".strip()
        result = _run(host, cmd, timeout=60)
        host_name = result["host"]

        if result["exit_code"] != 0:
            stderr = result["stderr"] or result["stdout"]
            if "not found" in stderr.lower() or "command not found" in stderr.lower():
                error = "rclone not found on host"
            else:
                error = stderr or f"rclone exited with code {result['exit_code']}"
            log.warning("rclone_ls failed", extra={
                "event": "rclone_ls", "host": host_name,
                "remote_path": remote_path, "error": error,
            })
            return {"ok": False, "remote_path": remote_path, "host": host_name, "error": error}

        entries = []
        for line in result["stdout"].splitlines():
            parts = line.split(None, 1)
            if len(parts) != 2:
                continue
            size_str, path = parts
            if size_str.isdigit():
                entries.append({"size_bytes": int(size_str), "path": path})

        log.info("rclone_ls complete", extra={
            "event": "rclone_ls", "host": host_name,
            "remote_path": remote_path, "count": len(entries),
        })
        return {"ok": True, "remote_path": remote_path, "host": host_name,
                "entries": entries, "count": len(entries)}
    except ValueError as exc:
        return {"ok": False, "remote_path": remote_path, "error": str(exc)}


@_tool
def make_directory(path: str, host: Optional[str] = None, use_sudo: bool = False) -> dict:
    """
    Create a directory (and any missing parents) on a remote host.

    Args:
        path: Absolute path of the directory to create.
        host: Named host from config (defaults to default_host).
        use_sudo: If True, run mkdir via sudo. Required when the parent directory
                  is root-owned (e.g. /srv/, /etc/). Requires passwordless sudo.
    """
    try:
        sudo_prefix = "sudo " if use_sudo else ""
        result = _run(host, f"{sudo_prefix}mkdir -p {path} 2>&1")
        ok = result["exit_code"] == 0
        return {"ok": ok, "path": path, "host": result["host"],
                **({"error": result["stdout"]} if not ok else {})}
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}


@_tool
def backup_file(path: str, host: Optional[str] = None, use_sudo: bool = False) -> dict:
    """
    Create a timestamped backup of a file on a remote host before editing it.

    Copies the file to <path>.backup.YYYYMMDD-HHMM in the same directory.
    Run this before patch_file or write_file when editing important config files.

    Args:
        path: Absolute path to the file to back up.
        host: Named host from config (defaults to default_host).
        use_sudo: If True, run cp via sudo. Use for root-owned files the SSH
                  user cannot copy directly (e.g. files in /srv/ or /etc/).
                  Requires passwordless sudo on the target host.
    """
    try:
        sudo_prefix = "sudo " if use_sudo else ""
        result = _run(host, f"{sudo_prefix}cp {path} {path}.backup.$(date +%Y%m%d-%H%M)")
        ok = result["exit_code"] == 0
        return {
            "ok": ok,
            "path": path,
            "backup_path": f"{path}.backup.<YYYYMMDD-HHMM>",
            "host": result["host"],
            **({"error": result["stderr"]} if not ok else {}),
        }
    except ValueError as exc:
        return {"ok": False, "path": path, "error": str(exc)}


@_tool
def validate_config(path: str, host: Optional[str] = None) -> dict:
    """
    Validate a YAML or JSON config file on a remote host without restarting any service.

    Reads the file via SFTP and parses it locally — catches syntax errors before
    they cause a failed service restart. File type is detected from the extension
    (.yml/.yaml for YAML, .json for JSON).

    Args:
        path: Absolute path to the config file on the remote host.
        host: Named host from config (defaults to default_host).
    """
    try:
        host_name, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host, "path": path}

    ext = Path(path).suffix.lower()
    if ext in (".yml", ".yaml"):
        file_type = "yaml"
    elif ext == ".json":
        file_type = "json"
    else:
        return {"ok": False, "error": f"Unsupported extension '{ext}'. Expected .yml, .yaml, or .json.", "path": path}

    client = None
    try:
        client = _ssh_connect(host_cfg)
        sftp = client.open_sftp()
        with sftp.file(path, "r") as f:
            content = f.read().decode("utf-8", errors="replace")
        sftp.close()

        try:
            if file_type == "yaml":
                yaml.safe_load(content)
            else:
                json.loads(content)
            return {"ok": True, "valid": True, "file_type": file_type, "host": host_name, "path": path}
        except Exception as parse_exc:
            return {
                "ok": True,
                "valid": False,
                "file_type": file_type,
                "error": str(parse_exc),
                "host": host_name,
                "path": path,
            }
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": str(exc), "host": host_name, "path": path}
    finally:
        if client is not None:
            client.close()


# ---------------------------------------------------------------------------
# Tools — System info
# ---------------------------------------------------------------------------


@_tool
def disk_usage(host: Optional[str] = None) -> dict:
    """Return disk usage summary (df -h) for the named host."""
    try:
        return _run(host, "df -h")
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}


@_tool
def memory_usage(host: Optional[str] = None) -> dict:
    """Return memory usage summary (free -h) for the named host."""
    try:
        return _run(host, "free -h")
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}


@_tool
def list_crontab(host: Optional[str] = None) -> dict:
    """
    List cron jobs from the crontab (read-only).

    Runs `crontab -l` on the target host to show scheduled jobs for the
    SSH user.  This tool never modifies crontabs.
    """
    try:
        return _run(host, "crontab -l")
    except ValueError as exc:
        return {"stdout": "", "stderr": str(exc), "exit_code": -1}


# ---------------------------------------------------------------------------
# Tools — Media (ffmpeg)
# ---------------------------------------------------------------------------


@_tool
def ffmpeg_probe(input_path: str, host: Optional[str] = None, timeout: int = 20) -> dict:
    """
    Probe a media file or stream URL with ffmpeg and return its stream info.

    Fixed to `ffmpeg -i <input> -t 5 -f null -` — reads up to 5 seconds of the
    input and discards all output (the null muxer writes nothing anywhere).
    No arbitrary ffmpeg flags are accepted, so this cannot be turned into a
    passthrough for ffmpeg's dozens of protocol handlers (http://, rtmp://,
    tee, etc.) the way a raw ffmpeg allowlist entry could — there is no
    output destination for it to write to. input_path is shell-quoted, so it
    is treated as one literal path/URL, not additional flags.

    Useful for checking codec, resolution, and container info on an IPTV
    stream URL or local media file before committing to a real transcode.

    Args:
        input_path: Local file path or stream URL (http://, rtmp://, etc.) to probe.
        host: Named host from config (defaults to default_host).
        timeout: Seconds before the probe is force-killed (default 20). Covers
                 slow-to-connect streams; the -t 5 flag bounds actual read time
                 once connected.
    """
    try:
        _check_secret_path(input_path)
        cmd = f"ffmpeg -hide_banner -i {shlex.quote(input_path)} -t 5 -f null - 2>&1"
        result = _run(host, cmd, timeout=timeout)
        return {"input": input_path, "host": result["host"],
                "output": result["stdout"], "exit_code": result["exit_code"]}
    except ValueError as exc:
        return {"input": input_path, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — Proxmox (uses REST API)
# ---------------------------------------------------------------------------


@_tool
def proxmox_vm_list(host: str) -> dict:
    """
    List all VMs and containers on a Proxmox node.

    Queries both QEMU VMs and LXC containers and returns a combined list
    sorted by VMID.

    Returns vmid, name, status, uptime, and type ('qemu' or 'lxc') for each.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        vms_resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/qemu")
        lxc_resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/lxc")
        vms = [
            {
                "vmid": vm.get("vmid"),
                "name": vm.get("name"),
                "status": vm.get("status"),
                "uptime": vm.get("uptime"),
                "type": "qemu",
            }
            for vm in vms_resp.get("data", [])
        ]
        containers = [
            {
                "vmid": ct.get("vmid"),
                "name": ct.get("name"),
                "status": ct.get("status"),
                "uptime": ct.get("uptime"),
                "type": "lxc",
            }
            for ct in lxc_resp.get("data", [])
        ]
        all_vms = sorted(vms + containers, key=lambda x: x.get("vmid") or 0)
        return {
            "ok": True,
            "node": node,
            "host": node_cfg["host"],
            "vms": all_vms,
            "count": len(all_vms),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_snapshot_list(host: str, vmid: int) -> dict:
    """
    List all snapshots for a Proxmox VM or container.

    Returns snapshot name, description, and creation time (Unix timestamp).
    The 'current' pseudo-snapshot is excluded from results.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
        vmid: VM or container ID.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        # Try qemu first, fall back to lxc
        vm_type = "qemu"
        try:
            resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/qemu/{vmid}/snapshot")
        except _requests.RequestException:
            vm_type = "lxc"
            resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/lxc/{vmid}/snapshot")
        snapshots = [
            {
                "name": snap.get("name"),
                "description": snap.get("description", ""),
                "snaptime": snap.get("snaptime"),
            }
            for snap in resp.get("data", [])
            if snap.get("name") != "current"
        ]
        return {
            "ok": True,
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "snapshots": snapshots,
            "count": len(snapshots),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_snapshot_create(host: str, vmid: int, snapname: str, description: str = "") -> dict:
    """
    Create a disk-only snapshot for a Proxmox VM or container.

    Waits for the task to complete before returning — polls until status is
    'stopped', then reports success or failure based on exitstatus. This is
    more reliable than pvesh, which is fire-and-forget.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
        vmid: VM or container ID.
        snapname: Name for the new snapshot (no spaces).
        description: Optional description for the snapshot.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        body: dict[str, Any] = {"snapname": snapname, "vmstate": 0}
        if description:
            body["description"] = description
        # Try qemu first, fall back to lxc
        vm_type = "qemu"
        try:
            resp = _proxmox_api(
                node_cfg, "POST", f"/nodes/{node}/qemu/{vmid}/snapshot", json=body
            )
        except _requests.RequestException:
            vm_type = "lxc"
            lxc_body = {"snapname": snapname}
            if description:
                lxc_body["description"] = description
            resp = _proxmox_api(
                node_cfg, "POST", f"/nodes/{node}/lxc/{vmid}/snapshot", json=lxc_body
            )
        upid = resp.get("data", "")
        task_result = _proxmox_wait_task(node_cfg, upid)
        return {
            "ok": task_result["ok"],
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "snapname": snapname,
            "upid": upid,
            "exitstatus": task_result.get("exitstatus"),
            **({"error": task_result["error"]} if not task_result["ok"] and "error" in task_result else {}),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_snapshot_delete(host: str, vmid: int, snapname: str) -> dict:
    """
    Delete a snapshot from a Proxmox VM or container.

    Waits for the task to complete before returning, so callers know whether
    the delete actually succeeded.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
        vmid: VM or container ID.
        snapname: Name of the snapshot to delete.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        # Try qemu first, fall back to lxc
        vm_type = "qemu"
        try:
            resp = _proxmox_api(
                node_cfg, "DELETE", f"/nodes/{node}/qemu/{vmid}/snapshot/{snapname}"
            )
        except _requests.RequestException:
            vm_type = "lxc"
            resp = _proxmox_api(
                node_cfg, "DELETE", f"/nodes/{node}/lxc/{vmid}/snapshot/{snapname}"
            )
        upid = resp.get("data", "")
        task_result = _proxmox_wait_task(node_cfg, upid)
        return {
            "ok": task_result["ok"],
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "snapname": snapname,
            "upid": upid,
            "exitstatus": task_result.get("exitstatus"),
            **({"error": task_result["error"]} if not task_result["ok"] and "error" in task_result else {}),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_task_status(host: str, upid: str) -> dict:
    """
    Poll the current status of a Proxmox task by its UPID.

    Returns the task status, exitstatus (if finished), and whether it is
    still running. Useful for checking tasks independently of snapshot tools.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
        upid: Task UPID string (returned by snapshot_create, snapshot_delete, etc.).
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        encoded_upid = _url_quote(upid, safe="")
        resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/tasks/{encoded_upid}/status")
        data = resp.get("data", {})
        return {
            "ok": True,
            "node": node,
            "upid": upid,
            "status": data.get("status"),
            "exitstatus": data.get("exitstatus"),
            "running": data.get("status") != "stopped",
            "type": data.get("type"),
            "user": data.get("user"),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_storage_info(host: str) -> dict:
    """
    Return storage status for all active storage on a Proxmox node.

    Includes name, type, total/used/free space in bytes and GB, and percentage
    used. Particularly useful for monitoring LVM thin pool fill on pve2.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox2') or bare IP address.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        resp = _proxmox_api(node_cfg, "GET", f"/nodes/{node}/storage")
        storages = []
        for s in resp.get("data", []):
            if not s.get("active"):
                continue
            total = s.get("total", 0)
            used = s.get("used", 0)
            avail = s.get("avail", 0)
            used_pct = round(used / total * 100, 1) if total else 0
            storages.append({
                "name": s.get("storage"),
                "type": s.get("type"),
                "total_bytes": total,
                "used_bytes": used,
                "free_bytes": avail,
                "total_gb": round(total / 1_073_741_824, 2),
                "used_gb": round(used / 1_073_741_824, 2),
                "free_gb": round(avail / 1_073_741_824, 2),
                "used_pct": used_pct,
            })
        return {
            "ok": True,
            "node": node,
            "host": node_cfg["host"],
            "storages": storages,
            "count": len(storages),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_list_backup_jobs(host: str) -> dict:
    """
    List configured vzdump backup jobs on a Proxmox node.

    Returns each job's id, schedule, storage target, retention
    (prune-backups), enabled state, mode, compression, and VMID selector
    (which guests it covers — "all" or a specific vmid list). Omits
    "mailto" — the job's notification email isn't needed for audit
    purposes.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1') or bare IP address.
    """
    try:
        node_cfg = _resolve_proxmox_node(host)
        resp = _proxmox_api(node_cfg, "GET", "/cluster/backup")
        jobs = [
            {
                "id": j.get("id", ""),
                "enabled": bool(j.get("enabled", 0)),
                "schedule": j.get("schedule", ""),
                "next_run": j.get("next-run"),
                "storage": j.get("storage", ""),
                "retention": j.get("prune-backups", ""),
                "mode": j.get("mode", ""),
                "compress": j.get("compress", ""),
                "vmid": j.get("vmid", j.get("all") and "all" or ""),
            }
            for j in resp.get("data", [])
        ]
        return {"ok": True, "host": node_cfg["host"], "jobs": jobs, "count": len(jobs)}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_vm_start(host: str, vmid: int, confirmed: bool = False) -> dict:
    """
    Start a stopped Proxmox VM or container.

    Requires confirmed=True — only set this after the user has explicitly
    approved starting this VM in the current conversation.

    Waits up to 2 minutes for the start task to complete.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1').
        vmid: VM or container ID.
        confirmed: Must be True to execute. Default False blocks the action.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": "Set confirmed=True after the user explicitly approves starting this VM.",
            "host": host,
            "vmid": vmid,
        }
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        vm_type = _proxmox_guest_type(node_cfg, vmid)
        resp = _proxmox_api(node_cfg, "POST", f"/nodes/{node}/{vm_type}/{vmid}/status/start")
        upid = resp.get("data", "")
        task_result = _proxmox_wait_task(node_cfg, upid, timeout=120)
        return {
            "ok": task_result["ok"],
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "action": "start",
            "upid": upid,
            "exitstatus": task_result.get("exitstatus"),
            **({"error": task_result["error"]} if not task_result["ok"] and "error" in task_result else {}),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def proxmox_vm_stop(host: str, vmid: int, confirmed: bool = False) -> dict:
    """
    Gracefully shut down a running Proxmox VM or container (ACPI shutdown).

    Sends the ACPI shutdown signal so the guest OS shuts down cleanly.
    For a hard power-off, use the Proxmox web UI directly.

    Requires confirmed=True — only set this after the user has explicitly
    approved stopping this VM in the current conversation.

    Waits up to 3 minutes for shutdown to complete.

    Args:
        host: Proxmox node name from config (e.g. 'proxmox1').
        vmid: VM or container ID.
        confirmed: Must be True to execute. Default False blocks the action.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": "Set confirmed=True after the user explicitly approves stopping this VM.",
            "host": host,
            "vmid": vmid,
        }
    try:
        node_cfg = _resolve_proxmox_node(host)
        node = node_cfg["node"]
        vm_type = _proxmox_guest_type(node_cfg, vmid)
        resp = _proxmox_api(node_cfg, "POST", f"/nodes/{node}/{vm_type}/{vmid}/status/shutdown")
        upid = resp.get("data", "")
        task_result = _proxmox_wait_task(node_cfg, upid, timeout=180)
        return {
            "ok": task_result["ok"],
            "node": node,
            "vmid": vmid,
            "vm_type": vm_type,
            "action": "shutdown",
            "upid": upid,
            "exitstatus": task_result.get("exitstatus"),
            **({"error": task_result["error"]} if not task_result["ok"] and "error" in task_result else {}),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — BookStack
# Removed 2026-05-29: BookStack decommissioned. Full implementation preserved
# in git at tag: bookstack-final
# ---------------------------------------------------------------------------



# ---------------------------------------------------------------------------
# Tools — Loki
# ---------------------------------------------------------------------------


def _loki_cfg() -> str:
    """Return Loki base URL from config."""
    url = _load_config().get("loki", {}).get("url", "").rstrip("/")
    if not url:
        raise ValueError("loki config missing — set loki.url in config.yaml")
    return url


@_tool
def loki_query(
    since: str = "1h",
    limit: int = 50,
    container: Optional[str] = None,
    query: Optional[str] = None,
) -> dict:
    """
    Query Loki for logs using LogQL.

    Provide either container (simple label filter) or a raw LogQL query string.
    Results are returned newest-first.

    Args:
        since: How far back to query. Examples: "15m", "1h", "6h", "24h". Default "1h".
        limit: Maximum log lines to return. Default 50.
        container: Container name shorthand — expands to {container="<value>"}.
        query: Raw LogQL query. Overrides container if both provided.
               Example: '{compose_project=~".+"} |= "error"'
    """
    try:
        base_url = _loki_cfg()

        if query:
            logql = query
        elif container:
            logql = f'{{container="{container}"}}'
        else:
            return {"ok": False, "error": "Provide either container or query."}

        unit = since[-1]
        try:
            value = int(since[:-1])
        except ValueError:
            return {"ok": False, "error": f"Invalid since value '{since}'. Examples: 15m, 1h, 6h."}
        multipliers = {"s": 1, "m": 60, "h": 3600, "d": 86400}
        if unit not in multipliers:
            return {"ok": False, "error": f"Invalid since unit '{unit}'. Use s, m, h, or d."}
        duration_ns = value * multipliers[unit] * 1_000_000_000

        now_ns = int(time.time() * 1e9)
        resp = _requests.get(
            f"{base_url}/loki/api/v1/query_range",
            params={"query": logql, "start": str(now_ns - duration_ns),
                    "end": str(now_ns), "limit": limit, "direction": "backward"},
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()

        payload = data.get("data", {})
        results = payload.get("result", [])

        # Metric queries (count_over_time, sum by (...), rate, unwrap ...) come
        # back as resultType "matrix": one series per label set, each with
        # [ts, value] points. Flattening those into "lines" dropped the labels,
        # so `sum by (device)` returned unlabeled numbers (found 2026-12-04).
        if payload.get("resultType") == "matrix":
            series = []
            for s in results:
                points = [{"ts": int(float(ts)), "value": v} for ts, v in s.get("values", [])]
                points.sort(key=lambda p: p["ts"], reverse=True)
                series.append({
                    "labels": s.get("metric", {}),
                    "latest": points[0]["value"] if points else None,
                    "latest_ts": points[0]["ts"] if points else None,
                    "points": points[:limit],
                })
            # A series whose newest point is older than the query's last step has
            # no samples in the most recent range window, i.e. its events aged
            # out. With count_over_time(...[7d]) over since=7d the earliest steps
            # look back ~14 d, so such a series reports old events (found
            # 2026-12-04: a 'set' series from 11-26 showed up in a 7-day count).
            newest = max((x["latest_ts"] for x in series if x["latest_ts"] is not None), default=None)
            for x in series:
                x["stale"] = x["latest_ts"] is not None and newest is not None and x["latest_ts"] < newest
            def _num(v):
                try:
                    return float(v)
                except (TypeError, ValueError):
                    return float("-inf")
            series.sort(key=lambda x: _num(x["latest"]), reverse=True)
            return {"ok": True, "query": logql, "since": since, "result_type": "matrix",
                    "series_count": len(series), "series": series,
                    "note": "Metric query: one entry per label set, newest point first. "
                            "'latest' is the series' most recent step value; for a range "
                            "total like count_over_time(...[7d]) that's the window figure "
                            "ONLY if stale is false. stale=true means the series has no "
                            "samples in the latest window (its events are older than the "
                            "range, up to since + range ago); ignore it for current counts."}

        lines = []
        for stream in results:
            for ts, line in stream.get("values", []):
                lines.append({"ts": ts, "line": line})
        lines.sort(key=lambda x: x["ts"], reverse=True)

        return {"ok": True, "query": logql, "since": since,
                "count": len(lines), "lines": lines[:limit]}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — OPNsense (Caddy + DHCP)
# ---------------------------------------------------------------------------

_CF_API_BASE = "https://api.cloudflare.com/client/v4"


def _opnsense_api(method: str, path: str, **kwargs) -> dict:
    """Make an authenticated OPNsense API request. Returns parsed JSON."""
    cfg = _load_config().get("opnsense", {})
    base_url = cfg.get("url", "").rstrip("/")
    api_key = os.environ.get("OPNSENSE_API_KEY", "")
    api_secret = os.environ.get("OPNSENSE_API_SECRET", "")
    if not (base_url and api_key and api_secret):
        raise ValueError(
            "opnsense config missing — set opnsense.url in config.yaml and "
            "OPNSENSE_API_KEY / OPNSENSE_API_SECRET in .env"
        )
    resp = _requests.request(
        method,
        f"{base_url}/api{path}",
        auth=(api_key, api_secret),
        verify=False,
        timeout=30,
        **kwargs,
    )
    resp.raise_for_status()
    return resp.json()


def _caddy_parse_destination(to_destination: str) -> tuple[str, str, str]:
    """Parse 'http://host:port' into (http_tls, to_domain, to_port)."""
    from urllib.parse import urlparse
    parsed = urlparse(to_destination if "://" in to_destination else f"http://{to_destination}")
    http_tls = "1" if parsed.scheme == "https" else "0"
    to_domain = parsed.hostname or ""
    to_port = str(parsed.port) if parsed.port else ("443" if http_tls == "1" else "80")
    return http_tls, to_domain, to_port


# ---------------------------------------------------------------------------
# Route snapshots for the weekly SITREP (§14)
# ---------------------------------------------------------------------------
# The SITREP diffs three snapshots in the homelab-status repo every week. Until
# 2026-12-25 Claude transcribed this tool output into them by hand, so a dropped
# or garbled line read as route drift. With save_snapshot=True the list tool
# writes the normalized file itself.
#
# Fixed file names in one fixed directory, and no caller-supplied path, so these
# read-only tools don't become a file-write primitive. Only the main homelab-mcp
# instance mounts the directory; elsewhere save_snapshot returns an error and the
# listing still works.
_SNAPSHOT_DIR = os.environ.get("SNAPSHOT_DIR", "/snapshots")
_SNAPSHOT_FILES = {
    "caddy": "routes-caddy.json",
    "cf_tunnel": "routes-cf-tunnel.json",
    "cf_access": "access-cf.json",
}


def _snapshot_caddy(routes: list[dict]) -> list[dict]:
    """from_domain, backend(s), enabled. No UUIDs: they'd make every diff noisy."""
    rows = [
        {
            "from_domain": r.get("from_domain", ""),
            "backend": ", ".join(b.get("backend", "") for b in r.get("backends", [])),
            "enabled": bool(r.get("enabled")),
        }
        for r in routes
    ]
    return sorted(rows, key=lambda x: x["from_domain"])


def _snapshot_cf_tunnel(routes: list[dict]) -> list[dict]:
    rows = [{"hostname": r.get("hostname", ""), "service": r.get("service", "")} for r in routes]
    return sorted(rows, key=lambda x: x["hostname"])


def _access_identity(rule: dict) -> str:
    """One include rule as a short label: an email, 'everyone', '@domain', 'group:<id>'."""
    if not isinstance(rule, dict) or not rule:
        return "?"
    kind, val = next(iter(rule.items()))
    val = val if isinstance(val, dict) else {}
    if kind == "email":
        return val.get("email", "?")
    if kind == "everyone":
        return "everyone"
    if kind == "email_domain":
        return "@" + val.get("domain", "?")
    if kind == "group":
        return "group:" + val.get("id", "?")
    return kind


def _snapshot_cf_access(apps: list[dict]) -> list[dict]:
    """name, primary domain, a one-line policy summary, and secondary
    destinations (other_domains, only when there are any: SITREP §14 must check
    them before calling a hostname ungated)."""
    rows = []
    for a in apps:
        row = {
            "name": a.get("name") or "",
            "domain": a.get("domain") or "",
            "policy": "; ".join(
                f"{p.get('decision')} {','.join(_access_identity(i) for i in (p.get('include') or []))}"
                for p in (a.get("policies") or [])
            ),
        }
        if a.get("other_domains"):
            row["other_domains"] = sorted(a["other_domains"])
        rows.append(row)
    return sorted(rows, key=lambda x: (x["name"], x["domain"]))


def _save_snapshot(kind: str, rows: list[dict]) -> dict:
    import hashlib
    import tempfile

    name = _SNAPSHOT_FILES[kind]
    if not os.path.isdir(_SNAPSHOT_DIR):
        return {"saved": False, "error": f"snapshot directory {_SNAPSHOT_DIR} isn't mounted in this instance"}
    text = json.dumps(rows, indent=2, sort_keys=True, ensure_ascii=False) + "\n"
    fd, tmp = tempfile.mkstemp(dir=_SNAPSHOT_DIR, prefix=".snapshot-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.chmod(tmp, 0o664)
        os.replace(tmp, os.path.join(_SNAPSHOT_DIR, name))  # replaces a symlink, never follows it
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        return {"saved": False, "error": f"couldn't write {name}: {exc.strerror or exc}"}
    return {
        "saved": True,
        "file": f"snapshots/{name}",
        "entries": len(rows),
        "sha256": hashlib.sha256(text.encode("utf-8")).hexdigest()[:12],
    }


@_tool
def caddy_list_routes(save_snapshot: bool = False) -> dict:
    """
    List all Caddy reverse proxy routes configured on OPNsense.

    Joins the reverse-proxy domain entries with their handle (backend) entries
    to return each route's UUID, from_domain, backend address, enabled state,
    and description.

    Args:
        save_snapshot: Also write the normalized list (from_domain, backend,
            enabled; sorted, no UUIDs) to the weekly SITREP's
            homelab-status/snapshots/routes-caddy.json. Fixed file name; only
            the main homelab-mcp instance has the directory.
    """
    try:
        rev_data = _opnsense_api(
            "POST",
            "/caddy/ReverseProxy/searchReverseProxy",
            json={"current": 1, "rowCount": 100, "searchPhrase": ""},
        )
        han_data = _opnsense_api(
            "POST",
            "/caddy/ReverseProxy/searchHandle",
            json={"current": 1, "rowCount": 500, "searchPhrase": ""},
        )
        # Index handles by the reverse UUID they reference
        handles: dict[str, list] = {}
        for h in han_data.get("rows", []):
            rev_uuid = h.get("reverse", "")
            handles.setdefault(rev_uuid, []).append(h)

        routes = []
        for r in rev_data.get("rows", []):
            uuid = r.get("uuid", "")
            hs = handles.get(uuid, [])
            backends = []
            for h in hs:
                proto = "https://" if h.get("HttpTls") == "1" else "http://"
                domain = h.get("ToDomain", "")
                port = h.get("ToPort", "")
                backends.append({
                    "handle_uuid": h.get("uuid"),
                    "backend": f"{proto}{domain}:{port}" if port else f"{proto}{domain}",
                })
            routes.append({
                "uuid": uuid,
                "from_domain": r.get("FromDomain", ""),
                "enabled": r.get("enabled", "1") in (True, "1", 1),
                "description": r.get("description", ""),
                "backends": backends,
            })
        out = {"ok": True, "routes": routes, "count": len(routes)}
        if save_snapshot:
            out["snapshot"] = _save_snapshot("caddy", _snapshot_caddy(routes))
        return out
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def caddy_add_route(
    from_domain: str,
    to_destination: str,
    description: Optional[str] = None,
) -> dict:
    """
    Add a Caddy reverse proxy route on OPNsense and apply the configuration.

    Creates both the reverse-proxy domain entry and its handle (backend) entry,
    then reconfigures Caddy. Loopback upstreams are rejected.

    Args:
        from_domain: Incoming hostname to match (e.g. "app.pelorus.org").
        to_destination: Backend URL (e.g. "http://192.168.0.10:3000").
        description: Optional human-readable label for this route.
    """
    if _re.search(r"127\.\d+\.\d+\.\d+|localhost|::1", to_destination):
        return {"ok": False, "error": "Loopback upstream addresses are not allowed."}
    try:
        http_tls, to_domain, to_port = _caddy_parse_destination(to_destination)

        # OPNsense os-caddy model key is "reverse" (not "reverseproxy")
        reverse_payload: dict = {
            "reverse": {
                "enabled": "1",
                "FromDomain": from_domain,
                "FromPort": "",
                "accesslist": "",
                "description": description or "",
                "DnsChallenge": "1",
                "DnsChallengeOverrideDomain": "",
                "CustomCertificate": "",
                "AccessLog": "0",
                "DynDns": "0",
                "AcmePassthrough": "",
                "DisableTls": "0",
                "ClientAuthMode": "",
                "ClientAuthTrustPool": "",
            }
        }
        rev = _opnsense_api("POST", "/caddy/ReverseProxy/addReverseProxy", json=reverse_payload)
        if rev.get("result") not in ("saved", "ok"):
            return {
                "ok": False,
                "error": (
                    "OPNsense rejected reverse proxy creation — "
                    f"endpoint=POST /caddy/ReverseProxy/addReverseProxy, "
                    f"fields={list(reverse_payload['reverse'].keys())}, "
                    f"response={rev}"
                ),
            }
        reverse_uuid = rev.get("uuid", "")

        handle_payload: dict = {
            "handle": {
                "reverse": reverse_uuid,
                "enabled": "1",
                "HandleType": "handle",
                "HandleDirective": "reverse_proxy",
                "ToDomain": to_domain,
                "ToPort": to_port,
                "HttpTls": http_tls,
                "description": description or "",
            }
        }
        han = _opnsense_api("POST", "/caddy/ReverseProxy/addHandle", json=handle_payload)
        if han.get("result") not in ("saved", "ok"):
            # Roll back the reverse entry we just created
            _opnsense_api("POST", f"/caddy/ReverseProxy/delReverseProxy/{reverse_uuid}")
            return {
                "ok": False,
                "error": (
                    "OPNsense rejected handle creation (reverse entry rolled back) — "
                    f"endpoint=POST /caddy/ReverseProxy/addHandle, "
                    f"fields={list(handle_payload['handle'].keys())}, "
                    f"response={han}"
                ),
            }

        _opnsense_api("POST", "/caddy/service/reconfigure")
        return {
            "ok": True,
            "from_domain": from_domain,
            "to_destination": to_destination,
            "uuid": reverse_uuid,
            "handle_uuid": han.get("uuid"),
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def caddy_remove_route(uuid: str) -> dict:
    """
    Remove a Caddy reverse proxy route by UUID and apply the configuration.

    Deletes both the reverse-proxy domain entry and any associated handle
    (backend) entries, then reconfigures Caddy. Use caddy_list_routes to
    find the UUID.

    Args:
        uuid: UUID of the reverse-proxy entry to remove (from caddy_list_routes).
    """
    try:
        # Find and delete all handles referencing this reverse entry
        han_data = _opnsense_api(
            "POST",
            "/caddy/ReverseProxy/searchHandle",
            json={"current": 1, "rowCount": 500, "searchPhrase": ""},
        )
        for h in han_data.get("rows", []):
            if h.get("reverse") == uuid:
                _opnsense_api("POST", f"/caddy/ReverseProxy/delHandle/{h['uuid']}")

        data = _opnsense_api("POST", f"/caddy/ReverseProxy/delReverseProxy/{uuid}")
        if data.get("result") not in ("deleted", "ok"):
            return {"ok": False, "error": f"Unexpected API response: {data}"}
        _opnsense_api("POST", "/caddy/service/reconfigure")
        return {"ok": True, "uuid": uuid, "deleted": True}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


def _opnsense_ssh_cfg() -> dict:
    """Build a host_cfg dict for _ssh_connect from the opnsense.ssh config block."""
    ssh_cfg = _load_config().get("opnsense", {}).get("ssh")
    if not ssh_cfg or not ssh_cfg.get("hostname"):
        raise ValueError(
            "opnsense.ssh config missing — set opnsense.ssh.hostname/user/key_path "
            "in config.yaml"
        )
    return ssh_cfg


@_tool
def opnsense_read_file(path: str, max_bytes: int = 262144) -> dict:
    """
    Read a file off OPNsense over SSH (SFTP), for backing up router/plugin
    config that isn't covered by config.xml's own daily backup — e.g.
    AdGuard Home's AdGuardHome.yaml, which has no backup coverage otherwise
    (see incident-2026-07-25-adguard-dns-outage.md, TODO1).

    Unlike the generic read_file tool, this takes no host parameter and only
    works for exact paths listed in opnsense.file_allowlist in config.yaml.
    OPNsense is the router/firewall for the whole network, and its
    config.xml carries plaintext secrets (WiFi PSKs, VPN keys, password
    hashes) that the generic secret-path guard doesn't recognize — so this
    tool deliberately can't reach anything outside the curated allowlist,
    regardless of what the connecting SSH user (root) could otherwise see.

    Args:
        path: Absolute path on OPNsense. Must exactly match an entry in
              opnsense.file_allowlist in config.yaml.
        max_bytes: Maximum bytes to read (default 256 KB). Use 0 for unlimited.
    """
    allowlist: list[str] = _load_config().get("opnsense", {}).get("file_allowlist", [])
    if path not in allowlist:
        return {
            "content": None,
            "path": path,
            "error": f"'{path}' is not in opnsense.file_allowlist. Allowed: {allowlist}",
        }
    try:
        ssh_cfg = _opnsense_ssh_cfg()
    except ValueError as exc:
        return {"content": None, "path": path, "error": str(exc)}

    client = None
    try:
        client = _ssh_connect(ssh_cfg)
        sftp = client.open_sftp()
        with sftp.file(path, "r") as f:
            raw = f.read(max_bytes if max_bytes else -1)
        sftp.close()
        content = raw.decode("utf-8", errors="replace")
        result: dict[str, Any] = {"content": content, "path": path, "size_bytes": len(raw)}
        if max_bytes and len(raw) == max_bytes:
            result["truncated"] = True
        return result
    except Exception as exc:  # noqa: BLE001
        return {"content": None, "path": path, "error": str(exc)}
    finally:
        if client is not None:
            client.close()


@_tool
def opnsense_list_dhcp_leases(search: Optional[str] = None) -> dict:
    """
    List DHCP leases from OPNsense (Dnsmasq).

    Returns hostname, IP, MAC, vendor, whether the client has a static
    reservation, and lease expiry for each client. Phones/tablets usually have
    no reservation, so their IP can change.

    Args:
        search: Optional case-insensitive filter matched against hostname, IP,
                MAC, or vendor. An IP matches exactly ("192.168.0.6" does not
                match .64).
    """
    # DHCP moved from ISC to Dnsmasq on 2026-11-28. The old ISC endpoint
    # (/dhcpv4/leases/searchLease) kept answering 200 with zero rows, so this
    # tool silently reported "no leases" for every query. The mcp-api OPNsense
    # user gets 403 on /api/dnsmasq/leases, so read through the existing
    # opnsense-dnsmasq api_service credential (claude-dnsmasq user) instead of
    # widening mcp-api. GET only; that service's writes stay behind its
    # post_allowlist. Dnsmasq ignores searchPhrase, so filter here.
    try:
        cfg = _api_svc_cfg("opnsense-dnsmasq")
        url, headers, params, _note = _api_build_request(cfg, "/leases/search", None)
        resp = _requests.get(url, headers=headers, params=params, timeout=15, verify=False)
        result = _api_parse_response(cfg, resp)
        if not result.get("ok"):
            return {"ok": False, "error": f"Dnsmasq lease query failed: {result.get('error') or result.get('status')}"}
        rows = (result.get("data") or {}).get("rows")
        if not isinstance(rows, list):
            return {"ok": False, "error": "Dnsmasq lease query returned no 'rows' list (API shape changed?)"}
        if not rows:
            return {"ok": False, "error": "Dnsmasq returned 0 leases. DHCP is down or no longer on Dnsmasq; "
                                          "don't read this as 'device not on the network'."}
        leases = []
        for r in rows:
            expire = r.get("expire")
            leases.append({
                "hostname": r.get("hostname", ""),
                "ip": r.get("address", ""),
                "mac": r.get("hwaddr", ""),
                "vendor": r.get("mac_info", ""),
                "reserved": bool(r.get("is_reserved")),
                "expires": (datetime.fromtimestamp(expire, tz=timezone.utc).isoformat()
                            if isinstance(expire, (int, float)) and expire > 0 else ""),
                "interface": r.get("if_descr") or r.get("if", ""),
            })
        if search:
            q = search.strip().lower()
            leases = [
                l for l in leases
                if l["ip"] == q
                or any(q in l[k].lower() for k in ("hostname", "mac", "vendor"))
            ]
        return {"ok": True, "leases": leases, "count": len(leases), "total_leases": len(rows)}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — Cloudflare Tunnel
# ---------------------------------------------------------------------------


def _cf_tunnel_cfg() -> tuple[str, str, dict]:
    """Return (account_id, tunnel_id, headers) for Cloudflare Tunnel API calls."""
    cfg = _load_config().get("cloudflare", {})
    account_id = cfg.get("account_id", "")
    tunnel_id = cfg.get("tunnel_id", "")
    token = os.environ.get("CLOUDFLARE_TUNNEL_API_TOKEN", "")
    if not (account_id and tunnel_id and token):
        raise ValueError(
            "cloudflare tunnel config missing — set cloudflare.account_id and tunnel_id "
            "in config.yaml and CLOUDFLARE_TUNNEL_API_TOKEN in .env"
        )
    return account_id, tunnel_id, {"Authorization": f"Bearer {token}"}


def _cf_access_cfg() -> tuple[str, dict]:
    """Return (account_id, headers) for Cloudflare Access API calls."""
    cfg = _load_config().get("cloudflare", {})
    account_id = cfg.get("account_id", "")
    token = os.environ.get("CLOUDFLARE_ACCESS_API_TOKEN", "")
    if not (account_id and token):
        raise ValueError(
            "cloudflare access config missing — set cloudflare.account_id in config.yaml "
            "and CLOUDFLARE_ACCESS_API_TOKEN in .env"
        )
    return account_id, {"Authorization": f"Bearer {token}"}


def _cf_get_tunnel_config(account_id: str, tunnel_id: str, headers: dict) -> dict:
    """Fetch the full tunnel ingress configuration from Cloudflare."""
    resp = _requests.get(
        f"{_CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
        headers=headers,
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    if not data.get("success"):
        raise ValueError(f"Cloudflare API error: {data.get('errors')}")
    return data.get("result", {})


def _cf_put_tunnel_config(account_id: str, tunnel_id: str, headers: dict, config: dict) -> dict:
    """Replace the tunnel ingress configuration on Cloudflare."""
    resp = _requests.put(
        f"{_CF_API_BASE}/accounts/{account_id}/cfd_tunnel/{tunnel_id}/configurations",
        headers={**headers, "Content-Type": "application/json"},
        json={"config": config},
        timeout=30,
    )
    resp.raise_for_status()
    data = resp.json()
    if not data.get("success"):
        raise ValueError(f"Cloudflare API error: {data.get('errors')}")
    return data.get("result", {})


@_tool
def cloudflare_list_tunnel_routes(save_snapshot: bool = False) -> dict:
    """
    List all ingress routes configured in the Cloudflare Tunnel.

    Returns each route's public hostname and backend service URL. The
    catch-all rule (no hostname) is excluded from the results.

    Args:
        save_snapshot: Also write the normalized list (hostname, service;
            sorted) to the weekly SITREP's
            homelab-status/snapshots/routes-cf-tunnel.json. Fixed file name;
            only the main homelab-mcp instance has the directory.
    """
    try:
        account_id, tunnel_id, headers = _cf_tunnel_cfg()
        result = _cf_get_tunnel_config(account_id, tunnel_id, headers)
        ingress = result.get("config", {}).get("ingress", [])
        routes = [
            {
                "hostname": rule.get("hostname", ""),
                "service": rule.get("service", ""),
                "origin_request": rule.get("originRequest", {}),
            }
            for rule in ingress
            if rule.get("hostname")
        ]
        out = {"ok": True, "routes": routes, "count": len(routes)}
        if save_snapshot:
            out["snapshot"] = _save_snapshot("cf_tunnel", _snapshot_cf_tunnel(routes))
        return out
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def cloudflare_add_tunnel_route(
    hostname: str,
    service: str,
    no_tls_verify: bool = False,
    disable_chunked_encoding: bool = False,
) -> dict:
    """
    Add an ingress route to the Cloudflare Tunnel.

    Fetches the current tunnel config, inserts the new route before the catch-all
    rule, and pushes the updated config. Loopback backends are rejected.

    Args:
        hostname: Public hostname to route (e.g. "app.pelorus.org").
        service: Internal backend URL (e.g. "http://192.168.0.10:3000").
        no_tls_verify: Skip TLS verification for the backend. Default False.
        disable_chunked_encoding: Set disableChunkedEncoding in originRequest.
                                  Required for some MCP/SSE backends. Default False.
    """
    if _re.search(r"127\.\d+\.\d+\.\d+|//localhost", service):
        return {"ok": False, "error": "Loopback backend addresses are not allowed."}
    try:
        account_id, tunnel_id, headers = _cf_tunnel_cfg()
        result = _cf_get_tunnel_config(account_id, tunnel_id, headers)
        config = result.get("config", {})
        ingress: list = config.get("ingress", [{"service": "http_status:404"}])

        if any(r.get("hostname") == hostname for r in ingress):
            return {"ok": False, "error": f"Route for '{hostname}' already exists."}

        new_rule: dict[str, Any] = {"hostname": hostname, "service": service}
        origin_req: dict[str, Any] = {}
        if no_tls_verify:
            origin_req["noTLSVerify"] = True
        if disable_chunked_encoding:
            origin_req["disableChunkedEncoding"] = True
        if origin_req:
            new_rule["originRequest"] = origin_req

        # Insert before the catch-all (last entry, which has no hostname)
        if ingress and not ingress[-1].get("hostname"):
            ingress = ingress[:-1] + [new_rule, ingress[-1]]
        else:
            ingress = ingress + [new_rule]

        config["ingress"] = ingress
        _cf_put_tunnel_config(account_id, tunnel_id, headers, config)
        return {"ok": True, "hostname": hostname, "service": service, "tunnel_id": tunnel_id}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def cloudflare_remove_tunnel_route(hostname: str) -> dict:
    """
    Remove an ingress route from the Cloudflare Tunnel by hostname.

    Fetches the current tunnel config, removes the matching route, and pushes
    the updated config. The catch-all rule is never removed.

    Args:
        hostname: Public hostname of the route to remove (e.g. "app.pelorus.org").
    """
    try:
        account_id, tunnel_id, headers = _cf_tunnel_cfg()
        result = _cf_get_tunnel_config(account_id, tunnel_id, headers)
        config = result.get("config", {})
        ingress: list = config.get("ingress", [])

        named = [r for r in ingress if r.get("hostname")]
        filtered = [r for r in ingress if r.get("hostname") != hostname]

        if len(named) == len([r for r in filtered if r.get("hostname")]):
            return {"ok": False, "error": f"No route found for hostname '{hostname}'."}

        config["ingress"] = filtered
        _cf_put_tunnel_config(account_id, tunnel_id, headers, config)
        return {"ok": True, "hostname": hostname, "removed": True, "tunnel_id": tunnel_id}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — Cloudflare Access
# ---------------------------------------------------------------------------


def _cf_access_app_hostnames(app: dict) -> list[str]:
    """Every hostname an Access app protects: primary `domain`, legacy
    `self_hosted_domains`, and public `destinations` URIs, de-duplicated in
    that order. `domain` alone misses secondary destinations ("+N other
    domains" in the dashboard) -- see skill-lessons 2026-09-27."""
    names = [app.get("domain")]
    names += app.get("self_hosted_domains") or []
    names += [
        d.get("uri")
        for d in app.get("destinations") or []
        if d.get("type", "public") == "public"
    ]
    seen: list[str] = []
    for n in names:
        if n and n not in seen:
            seen.append(n)
    return seen


@_tool
def cloudflare_list_access_policies(save_snapshot: bool = False) -> dict:
    """
    List all Cloudflare Access applications and their associated policies.

    Returns each application's name, primary domain, every hostname it
    protects (`hostnames`, including secondary destinations, with the
    non-primary ones also in `other_domains`), session duration, and a
    summary of its allow/block policies including which identities are
    permitted.

    Args:
        save_snapshot: Also write the normalized list (name, domain,
            other_domains, one-line policy summary; sorted, no IDs) to the
            weekly SITREP's homelab-status/snapshots/access-cf.json. Fixed
            file name; only the main homelab-mcp instance has the directory.
    """
    try:
        account_id, headers = _cf_access_cfg()

        resp = _requests.get(
            f"{_CF_API_BASE}/accounts/{account_id}/access/apps",
            headers=headers,
            timeout=30,
        )
        resp.raise_for_status()
        data = resp.json()
        if not data.get("success"):
            return {"ok": False, "error": str(data.get("errors"))}

        apps = []
        for app in data.get("result", []):
            app_id = app.get("id")
            pol_resp = _requests.get(
                f"{_CF_API_BASE}/accounts/{account_id}/access/apps/{app_id}/policies",
                headers=headers,
                timeout=30,
            )
            pol_resp.raise_for_status()
            pol_data = pol_resp.json()
            policies = [
                {
                    "name": p.get("name"),
                    "decision": p.get("decision"),
                    "include": p.get("include", []),
                }
                for p in pol_data.get("result", [])
            ]
            hostnames = _cf_access_app_hostnames(app)
            apps.append({
                "id": app_id,
                "name": app.get("name"),
                "domain": app.get("domain"),
                "hostnames": hostnames,
                "other_domains": [h for h in hostnames if h != app.get("domain")],
                "session_duration": app.get("session_duration"),
                "policies": policies,
            })

        out = {"ok": True, "apps": apps, "count": len(apps)}
        if save_snapshot:
            out["snapshot"] = _save_snapshot("cf_access", _snapshot_cf_access(apps))
        return out
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def cloudflare_add_access_policy(
    hostname: str,
    name: str,
    allowed_emails: str,
    session_duration: str = "24h",
) -> dict:
    """
    Create a Cloudflare Access application and allow policy for a hostname.

    Creates the Access Application protecting the hostname, then adds an Allow
    policy restricting access to the specified email addresses. Use the
    Cloudflare dashboard to remove or modify policies — no delete tool is
    provided here by design.

    Args:
        hostname: Hostname to protect (e.g. "app.pelorus.org").
        name: Human-readable name for the application.
        allowed_emails: Comma-separated email addresses to permit (e.g. "you@example.com").
        session_duration: Session length (e.g. "24h", "7d"). Default "24h".
    """
    emails = [e.strip() for e in allowed_emails.split(",") if e.strip()]
    if not emails:
        return {"ok": False, "error": "At least one email address is required."}
    try:
        account_id, headers = _cf_access_cfg()
        json_headers = {**headers, "Content-Type": "application/json"}

        app_resp = _requests.post(
            f"{_CF_API_BASE}/accounts/{account_id}/access/apps",
            headers=json_headers,
            json={
                "name": name,
                "domain": hostname,
                "type": "self_hosted",
                "session_duration": session_duration,
            },
            timeout=30,
        )
        app_resp.raise_for_status()
        app_data = app_resp.json()
        if not app_data.get("success"):
            return {"ok": False, "error": str(app_data.get("errors"))}

        app_id = app_data["result"]["id"]

        pol_resp = _requests.post(
            f"{_CF_API_BASE}/accounts/{account_id}/access/apps/{app_id}/policies",
            headers=json_headers,
            json={
                "name": f"Allow {name}",
                "decision": "allow",
                "include": [{"email": {"email": e}} for e in emails],
            },
            timeout=30,
        )
        pol_resp.raise_for_status()
        pol_data = pol_resp.json()
        if not pol_data.get("success"):
            return {"ok": False, "error": str(pol_data.get("errors"))}

        return {
            "ok": True,
            "app_id": app_id,
            "policy_id": pol_data["result"]["id"],
            "hostname": hostname,
            "name": name,
            "allowed_emails": emails,
            "session_duration": session_duration,
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


# ---------------------------------------------------------------------------
# Tools — Home Assistant (uses REST API)
# ---------------------------------------------------------------------------


def _ha_request(method: str, path: str, **kwargs) -> _requests.Response:
    """Make an authenticated Home Assistant REST API request.

    Base URL is read from the 'homeassistant' api_services entry in config.yaml;
    the bearer token is read from HA_TOKEN in the environment (never config).
    Follows the same direct-HTTP pattern as the Proxmox tools rather than the
    homelab_api_* proxy. Returns the raw requests.Response (caller parses).
    """
    svc = _load_config().get("api_services", {}).get("homeassistant", {})
    base_url = svc.get("base_url", "").rstrip("/")
    if not base_url:
        raise ValueError(
            "homeassistant.base_url not configured under api_services in config.yaml"
        )
    token = os.environ.get("HA_TOKEN", "")
    if not token:
        raise ValueError(
            "HA_TOKEN is not set in the environment. "
            "Add it to .env on docker-server and restart the container."
        )
    headers = {"Authorization": f"Bearer {token}"}
    if method.upper() == "POST":
        headers["Content-Type"] = "application/json"
    resp = _requests.request(method, f"{base_url}{path}", headers=headers, timeout=15, **kwargs)
    resp.raise_for_status()
    return resp


@_tool
def ha_get_states(domain: Optional[str] = None) -> dict:
    """
    Fetch entity states from Home Assistant, optionally filtered to one domain.

    Returns a list of {entity_id, state, attributes, last_changed} for every
    entity (or only those whose entity_id starts with "<domain>." when domain
    is given).

    Args:
        domain: Optional domain prefix to filter by, e.g. "light", "switch",
                "timer", "sensor", "climate". Omit to return all entities.
    """
    try:
        resp = _ha_request("GET", "/states")
        states = resp.json()
        if domain:
            prefix = f"{domain}."
            states = [s for s in states if str(s.get("entity_id", "")).startswith(prefix)]
        entities = [
            {
                "entity_id": s.get("entity_id"),
                "state": s.get("state"),
                "attributes": s.get("attributes", {}),
                "last_changed": s.get("last_changed"),
            }
            for s in states
        ]
        return {"ok": True, "count": len(entities), "entities": entities}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def ha_get_state(entity_id: str) -> dict:
    """
    Fetch the full state of a single Home Assistant entity, including attributes.

    Args:
        entity_id: Full entity id, e.g. "light.kitchen" or "timer.laundry".
    """
    try:
        resp = _ha_request("GET", f"/states/{_url_quote(entity_id)}")
        return {"ok": True, "state": resp.json()}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "entity_id": entity_id}


@_tool
def ha_call_service(
    domain: str,
    service: str,
    data: Optional[dict] = None,
    confirmed: bool = False,
) -> dict:
    """
    Call any Home Assistant service — the universal control tool.

    Use this to turn lights/switches on or off, start/cancel timers, set climate,
    run scripts, etc. The (domain, service) pair maps to POST /services/<domain>/<service>
    and `data` is the service-call payload (e.g. {"entity_id": "light.kitchen"}).

    Requires confirmed=True — only set this after the user has explicitly approved
    this specific action in the current conversation. If confirmed=False (default)
    no request is made.

    Args:
        domain: Service domain, e.g. "light", "switch", "timer", "climate", "script".
        service: Service name, e.g. "turn_on", "turn_off", "start", "set_temperature".
        data: Service data dict, typically including "entity_id". Optional.
        confirmed: Must be True to execute. Default False blocks the action.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": (
                "Set confirmed=True only after the user explicitly approves this "
                "Home Assistant service call in the current conversation."
            ),
            "domain": domain,
            "service": service,
        }
    try:
        resp = _ha_request("POST", f"/services/{domain}/{service}", json=data or {})
        try:
            result = resp.json()
        except ValueError:
            result = resp.text
        return {"ok": True, "domain": domain, "service": service, "result": result}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "domain": domain, "service": service}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "domain": domain, "service": service}


@_tool
def ha_light_control(
    entity_id: str,
    action: str,
    brightness_pct: Optional[int] = None,
) -> dict:
    """
    Turn a whitelisted Home Assistant light on, off, or toggle it.

    A deliberately narrow, safe control tool for untrusted/automated callers
    (e.g. the Mattermost bot). Unlike ha_call_service, it can ONLY:
      - act on the "light" domain, and
      - act on entity_ids listed in `ha_light_allowlist` in config.yaml.
    Anything else is rejected. There is no `confirmed` gate — the allowlist IS
    the safety boundary, so the bot can act on approved lights directly.

    Args:
        entity_id: A light entity, e.g. "light.office_lamps". Must appear in
                   ha_light_allowlist in config.yaml or the call is refused.
        action: "on", "off", or "toggle".
        brightness_pct: Optional 0-100 brightness, applied only with action="on"
                        on dimmable lights. Ignored for "off"/"toggle".
    """
    act = (action or "").strip().lower()
    if act not in ("on", "off", "toggle"):
        return {"ok": False, "error": "action must be 'on', 'off', or 'toggle'."}
    if not entity_id.startswith("light."):
        return {"ok": False, "error": "ha_light_control only controls 'light.' entities."}
    allow = _load_config().get("ha_light_allowlist") or []
    if entity_id not in allow:
        return {
            "ok": False,
            "error": f"'{entity_id}' is not in ha_light_allowlist; refusing.",
            "allowed": allow,
        }
    service = {"on": "turn_on", "off": "turn_off", "toggle": "toggle"}[act]
    data: dict = {"entity_id": entity_id}
    if act == "on" and brightness_pct is not None:
        try:
            pct = int(brightness_pct)
        except (TypeError, ValueError):
            return {"ok": False, "error": "brightness_pct must be an integer 0-100."}
        if not 0 <= pct <= 100:
            return {"ok": False, "error": "brightness_pct must be between 0 and 100."}
        data["brightness_pct"] = pct
    try:
        resp = _ha_request("POST", f"/services/light/{service}", json=data)
        try:
            result = resp.json()
        except ValueError:
            result = resp.text
        return {"ok": True, "entity_id": entity_id, "action": act, "result": result}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "entity_id": entity_id}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "entity_id": entity_id}


_ZIGBEE_REBOOT_COOLDOWN_S = 600
_zigbee_last_reboot: float | None = None


def _tcp_port_open(host: str, port: int, timeout: float = 2.0) -> bool:
    import socket

    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _ha_service(domain: str, service: str, data: dict) -> None:
    _ha_request("POST", f"/services/{domain}/{service}", json=data)


@_tool
def zigbee_coordinator_reboot() -> dict:
    """
    Reboot the Zigbee coordinator (tubesZB) and bring Zigbee2MQTT back.

    Use when the Zigbee2MQTT bridge is disconnected and the coordinator is the
    likely cause (e.g. after a proxmox2/HA VM reboot), or when the user asks.
    Takes no arguments: it acts ONLY on the `zigbee_coordinator` block in
    config.yaml, so it cannot be pointed at any other device or add-on.

    Steps: turn the coordinator's power plug off, wait 10 s, turn it on (always
    attempted, even if an earlier step failed), wait up to 60 s for the
    coordinator's TCP port, restart the Zigbee2MQTT add-on (it gives up after
    ~4 failed reconnects, so this is required), then wait up to 90 s for the
    bridge entity to report "on". All Zigbee devices are offline for ~30-60 s.
    Refuses to run again within 10 minutes of a previous reboot.
    """
    global _zigbee_last_reboot
    cfg = _load_config().get("zigbee_coordinator") or {}
    required = ("power_switch", "host", "port", "z2m_addon", "bridge_entity")
    missing = [k for k in required if not cfg.get(k)]
    if missing:
        return {"ok": False, "error": f"zigbee_coordinator in config.yaml is missing: {', '.join(missing)}"}
    if not str(cfg["power_switch"]).startswith("switch."):
        return {"ok": False, "error": "zigbee_coordinator.power_switch must be a switch.* entity."}

    now = time.monotonic()
    if _zigbee_last_reboot is not None and now - _zigbee_last_reboot < _ZIGBEE_REBOOT_COOLDOWN_S:
        wait = int(_ZIGBEE_REBOOT_COOLDOWN_S - (now - _zigbee_last_reboot))
        return {"ok": False, "error": f"Coordinator was rebooted recently; refusing for another {wait}s."}
    _zigbee_last_reboot = now

    switch = {"entity_id": cfg["power_switch"]}
    steps: list[str] = []
    start = time.monotonic()

    def mark(msg: str) -> None:
        steps.append(f"+{time.monotonic() - start:.0f}s {msg}")

    try:
        try:
            _ha_service("switch", "turn_off", switch)
            mark(f"{cfg['power_switch']} off")
            time.sleep(10)
        finally:
            # Power must come back even if turn_off or the wait blew up.
            _ha_service("switch", "turn_on", switch)
            mark(f"{cfg['power_switch']} on")

        deadline = time.monotonic() + 60
        while not _tcp_port_open(cfg["host"], int(cfg["port"])):
            if time.monotonic() > deadline:
                mark("coordinator port still closed after 60s")
                return {"ok": False, "error": "Coordinator did not come back; Zigbee2MQTT not restarted.", "steps": steps}
            time.sleep(3)
        mark(f"{cfg['host']}:{cfg['port']} open")

        time.sleep(2)
        _ha_service("hassio", "addon_restart", {"addon": cfg["z2m_addon"]})
        mark(f"{cfg['z2m_addon']} restart requested")

        deadline = time.monotonic() + 90
        bridge = cfg["bridge_entity"]
        while True:
            try:
                state = _ha_request("GET", f"/states/{_url_quote(bridge)}").json().get("state")
            except (_requests.RequestException, ValueError):
                state = None
            if state == "on":
                mark(f"{bridge} on")
                return {"ok": True, "steps": steps}
            if time.monotonic() > deadline:
                mark(f"{bridge} still '{state}' after 90s")
                return {"ok": False, "error": "Zigbee2MQTT bridge did not reconnect within 90s.", "steps": steps}
            time.sleep(5)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "steps": steps}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "steps": steps}


@_tool
def ha_render_template(template: str) -> dict:
    """
    Render a Home Assistant Jinja2 template and return the resulting string.

    Useful for computed values and formatting, e.g.
    "{{ states('sensor.outside_temp') }}" or
    "{{ state_attr('climate.living_room', 'temperature') }}".

    Args:
        template: A Home Assistant Jinja2 template string.
    """
    try:
        resp = _ha_request("POST", "/template", json={"template": template})
        return {"ok": True, "result": resp.text}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def ha_get_history(entity_id: str, hours: int = 24) -> dict:
    """
    Return state-change history for one entity over the last N hours.

    Attributes are trimmed from the results (minimal_response + no_attributes)
    to keep responses small — each entry is just {state, last_changed}.

    Args:
        entity_id: Full entity id, e.g. "sensor.outside_temp".
        hours: How many hours of history to fetch (default 24).
    """
    try:
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=max(int(hours), 1))
        params = {
            "filter_entity_id": entity_id,
            # HA defaults end_time to start + 1 day when omitted, which silently
            # truncated any hours > 24 to the window's first day (2026-11-11).
            "end_time": now.isoformat(),
            "minimal_response": "true",
            "no_attributes": "true",
        }
        resp = _ha_request(
            "GET", f"/history/period/{_url_quote(start.isoformat())}", params=params
        )
        data = resp.json()
        # Response is a list of per-entity series; flatten to a single change list.
        changes = []
        for series in data:
            for entry in series:
                changes.append({
                    "state": entry.get("state"),
                    "last_changed": entry.get("last_changed") or entry.get("last_updated"),
                })
        result = {
            "ok": True,
            "entity_id": entity_id,
            "hours": hours,
            "count": len(changes),
            "history": changes,
        }
        if not changes:
            result["note"] = (
                "No recorded history. The entity may not exist, or may be excluded "
                "from the HA recorder (e.g. the whole media_player domain is excluded "
                "in configuration.yaml). Use ha_get_state for its current state."
            )
        return result
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "entity_id": entity_id}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "entity_id": entity_id}


@_tool
def ha_get_logbook(hours: int = 4) -> dict:
    """
    Return recent Home Assistant logbook entries — what happened and when.

    Results are capped at 200 entries to keep responses manageable.

    Args:
        hours: How many hours back to fetch (default 4).
    """
    try:
        now = datetime.now(timezone.utc)
        start = now - timedelta(hours=max(int(hours), 1))
        # HA defaults end_time to start + 1 day when omitted (same bug as
        # ha_get_history): hours > 24 returned only the window's first day.
        resp = _ha_request(
            "GET",
            f"/logbook/{_url_quote(start.isoformat())}",
            params={"end_time": now.isoformat()},
        )
        data = resp.json()
        entries = [
            {
                "when": e.get("when"),
                "name": e.get("name"),
                "message": e.get("message"),
                "entity_id": e.get("entity_id"),
                "domain": e.get("domain"),
            }
            for e in data
        ]
        capped = entries[-200:]
        return {
            "ok": True,
            "hours": hours,
            "count": len(capped),
            "total": len(entries),
            "entries": capped,
        }
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def ha_list_automations() -> dict:
    """
    List all Home Assistant automations with their on/off state and friendly name.

    Returns entity_id, friendly_name, state ("on"/"off"), and last_triggered for
    every automation.* entity.
    """
    try:
        resp = _ha_request("GET", "/states")
        states = resp.json()
        automations = [
            {
                "entity_id": s.get("entity_id"),
                "friendly_name": s.get("attributes", {}).get("friendly_name"),
                "state": s.get("state"),
                "last_triggered": s.get("attributes", {}).get("last_triggered"),
            }
            for s in states
            if str(s.get("entity_id", "")).startswith("automation.")
        ]
        return {"ok": True, "count": len(automations), "automations": automations}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc)}


def _ha_ws(msg_type: str, payload: Optional[dict] = None) -> dict:
    """Send one command over the HA websocket API and return the raw reply.

    Opens a fresh connection per call (auth_required -> auth -> command), which
    is plenty for interactive admin use. Raises ValueError on misconfiguration
    or failed auth; websockets' own exceptions propagate for the caller to wrap.
    """
    from websockets.sync.client import connect

    svc = _load_config().get("api_services", {}).get("homeassistant", {})
    base_url = svc.get("base_url", "").rstrip("/")
    token = os.environ.get("HA_TOKEN", "")
    if not base_url or not token:
        raise ValueError("homeassistant.base_url or HA_TOKEN not configured")
    ws_url = base_url.replace("https://", "wss://").replace("http://", "ws://") + "/websocket"
    # max_size: the full entity registry list is >1 MiB (websockets' default
    # limit, which killed the first live config/entity_registry/list call).
    with connect(ws_url, open_timeout=10, close_timeout=5, max_size=32 * 1024 * 1024) as ws:
        ws.recv(timeout=10)  # auth_required
        ws.send(json.dumps({"type": "auth", "access_token": token}))
        if json.loads(ws.recv(timeout=10)).get("type") != "auth_ok":
            raise ValueError("HA websocket auth failed")
        ws.send(json.dumps({**(payload or {}), "id": 1, "type": msg_type}))
        return json.loads(ws.recv(timeout=15))


@_tool
def ha_list_repairs(include_ignored: bool = False) -> dict:
    """
    List Home Assistant Repairs issues (Settings → System → Repairs).

    Read-only. Uses the websocket API (repairs/list_issues) since Repairs has
    no REST endpoint. Requires HA_TOKEN to belong to an admin user.

    Don't substitute /config/.storage/repairs.issue_registry for this -- that
    file keeps stale entries for dismissal tracking (50+ on 2026-10-04 when
    the live list had 1).

    Args:
        include_ignored: Also return issues the user has ignored/dismissed.
    """
    try:
        resp = _ha_ws("repairs/list_issues")
        if not resp.get("success"):
            return {"ok": False, "error": str(resp.get("error"))}
        keep = ("domain", "issue_id", "severity", "created", "is_fixable",
                "ignored", "breaks_in_ha_version", "learn_more_url",
                "translation_key", "translation_placeholders")
        issues = [
            {k: i.get(k) for k in keep}
            for i in resp["result"]["issues"]
            if include_ignored or not i.get("ignored")
        ]
        return {"ok": True, "count": len(issues), "issues": issues}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:  # websockets raises its own exception types
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


# Websocket command types ha_ws_call refuses even if config.yaml's
# ws_allowlist names them. The allowlist is the real gate; this is the
# backstop for the families that hand out credentials (auth tokens, OAuth
# client secrets, cloud/backup), reach the Supervisor (add-on options hold
# secrets, and it can run anything), or duplicate tools that already have
# their own gate (ha_call_service). subscribe_* would never return.
_HA_WS_DENY_PREFIXES = (
    "auth/", "config/auth", "application_credentials/", "cloud/", "backup/",
    "hassio/", "supervisor/", "call_service", "execute_script", "fire_event",
    "subscribe_", "unsubscribe_", "config_entries/flow",
    "config_entries/subentries/flow",
)


def _ha_ws_type_class(msg_type: str) -> str:
    """'read', 'write', or raise ValueError if the type isn't allowed."""
    if not msg_type or msg_type == "auth" or msg_type.startswith(_HA_WS_DENY_PREFIXES):
        raise ValueError(f"Websocket type '{msg_type}' is permanently denied by ha_ws_call.")
    allow = (
        _load_config().get("api_services", {}).get("homeassistant", {}).get("ws_allowlist") or {}
    )
    if msg_type in (allow.get("read") or []):
        return "read"
    if msg_type in (allow.get("write") or []):
        return "write"
    raise ValueError(
        f"Websocket type '{msg_type}' is not on api_services.homeassistant.ws_allowlist "
        f"in config.yaml. Allowed read: {allow.get('read') or []}; "
        f"write: {allow.get('write') or []}."
    )


@_tool
def ha_ws_call(
    type: str,
    payload: Optional[dict] = None,
    confirmed: bool = False,
    contains: Optional[str] = None,
    max_items: int = 100,
) -> dict:
    """
    Run an allowlisted Home Assistant websocket command: the admin API behind
    Settings (entity/device/area registries, config entries, labels...), which
    the REST API doesn't cover.

    The allowed types live in config.yaml under
    api_services.homeassistant.ws_allowlist (read: / write:), hot-reloaded.
    An unlisted type is refused with the current list. Write types need
    confirmed=True, set only after the user approved that specific change in
    the current conversation. Credential-bearing families (auth*, cloud/,
    backup/, application_credentials/, hassio/) are refused outright.

    Common uses:
      rename an entity id   type="config/entity_registry/update",
                            payload={"entity_id": "switch.old", "new_entity_id": "switch.new"}
      set a friendly name   same type, payload={"entity_id": ..., "name": "Shown name"}
      look up registry rows type="config/entity_registry/list", contains="garage"

    Args:
        type: Websocket message type, e.g. "config/entity_registry/update".
        payload: The message's other fields (not "id"/"type").
        confirmed: Required True for write types.
        contains: For list results, keep only items whose JSON contains this
            text (case-insensitive). Ignored for non-list results.
        max_items: For list results, return at most this many (default 100).
    """
    try:
        cls = _ha_ws_type_class(type)
        payload = dict(payload or {})
        if "id" in payload or "type" in payload:
            raise ValueError("payload must not set 'id' or 'type'; pass type as its own argument.")
        _check_no_redaction_markers(payload, "payload")
        if cls == "write" and not confirmed:
            return {
                "ok": False,
                "error": (
                    f"'{type}' changes Home Assistant config. Set confirmed=True only "
                    "after the user explicitly approves this change in the current conversation."
                ),
                "type": type,
            }
        resp = _ha_ws(type, payload)
        if not resp.get("success"):
            return {"ok": False, "type": type, "error": resp.get("error")}
        result = resp.get("result")
        out: dict = {"ok": True, "type": type}
        if isinstance(result, list):
            if contains:
                needle = contains.lower()
                result = [r for r in result if needle in json.dumps(r, default=str).lower()]
            out["total"] = len(result)
            limit = max(1, int(max_items))
            out["truncated"] = len(result) > limit
            result = result[:limit]
        out["result"] = result
        return out
    except ValueError as exc:
        return {"ok": False, "type": type, "error": str(exc)}
    except Exception as exc:  # websockets raises its own exception types
        return {"ok": False, "type": type, "error": f"{exc.__class__.__name__}: {exc}"}


@_tool
def ha_trigger_automation(automation_id: str, confirmed: bool = False) -> dict:
    """
    Trigger a Home Assistant automation by entity id (runs its actions now).

    Calls POST /services/automation/trigger with the given entity_id. Requires
    confirmed=True — only set this after the user has explicitly approved
    triggering this automation in the current conversation.

    Args:
        automation_id: Automation entity id, e.g. "automation.morning_lights".
        confirmed: Must be True to execute. Default False blocks the action.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": (
                "Set confirmed=True only after the user explicitly approves "
                "triggering this automation."
            ),
            "automation_id": automation_id,
        }
    try:
        resp = _ha_request(
            "POST", "/services/automation/trigger", json={"entity_id": automation_id}
        )
        try:
            result = resp.json()
        except ValueError:
            result = resp.text
        return {"ok": True, "automation_id": automation_id, "result": result}
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "automation_id": automation_id}
    except _requests.RequestException as exc:
        return {"ok": False, "error": str(exc), "automation_id": automation_id}


# ---------------------------------------------------------------------------
# Tools — Homelab API proxy
# ---------------------------------------------------------------------------


def _api_timeout(cfg: dict) -> float:
    """Read timeout for a proxied API call: the service's optional `timeout`
    (seconds, clamped to 1-120), else 15. Added 2026-12-23/25: Radarr's
    POST /release fetches the NZB from the indexer before answering and took
    longer than 15 s, so the proxy reported a failure for grabs that succeeded."""
    try:
        t = float(cfg.get("timeout", 15))
    except (TypeError, ValueError):
        return 15.0
    return min(max(t, 1.0), 120.0)


def _api_write_failure(exc: Exception) -> dict:
    """Error result for a failed POST/PUT/PATCH/DELETE. A read timeout means the
    request was sent and the upstream may already have applied it, so say so:
    a blind retry can duplicate the action (e.g. grab the same release twice)."""
    import requests as _rq
    if isinstance(exc, _rq.exceptions.ReadTimeout):
        return {
            "ok": False,
            "error": f"Request failed: {exc}",
            "maybe_applied": True,
            "note": (
                "The request was sent but no response arrived in time. The service may "
                "still have applied it: check its state (e.g. the queue) before retrying."
            ),
        }
    return {"ok": False, "error": f"Request failed: {exc}"}


def _api_svc_cfg(service: str) -> dict:
    """Resolve config for a named api_service. Raises ValueError on misconfiguration."""
    services = _load_config().get("api_services", {})
    if service not in services:
        available = sorted(services.keys())
        raise ValueError(f"Unknown service '{service}'. Available: {available}")
    cfg = dict(services[service])
    style = cfg.get("auth_style", "header")
    if style == "basic":
        user_env = cfg.get("auth_env_user", "")
        pass_env = cfg.get("auth_env_pass", "")
        user = os.environ.get(user_env, "") if user_env else ""
        password = os.environ.get(pass_env, "") if pass_env else ""
        missing = [e for e, v in ((user_env, user), (pass_env, password)) if not v]
        if missing:
            raise ValueError(
                f"Credential env var(s) {missing} not set for service '{service}'. "
                f"Add them to .env on docker-server and restart the container."
            )
        cfg["_token"] = f"{user}:{password}"
    else:
        auth_env = cfg.get("auth_env", "")
        token = os.environ.get(auth_env, "") if auth_env else ""
        if not token:
            raise ValueError(
                f"Credential env var '{auth_env}' is not set for service '{service}'. "
                f"Add it to .env on docker-server and restart the container."
            )
        cfg["_token"] = token
    return cfg


def _api_normalize_path(base_url: str, path: str) -> tuple[str, Optional[str]]:
    """Strip a path prefix that duplicates one already baked into base_url.

    Some base_urls already include an API prefix (e.g. n8n's
    http://host:5678/api/v1). Callers who don't know that will often repeat
    the prefix in `path` (e.g. "/api/v1/workflows"), doubling it into a 404.
    If `path` starts with the same prefix already present in base_url, strip
    it and return a note describing the correction rather than erroring out.
    """
    base_path = _urlparse(base_url.rstrip("/")).path.rstrip("/")
    if base_path and (path == base_path or path.startswith(base_path + "/")):
        stripped = path[len(base_path):] or "/"
        note = (
            f"Stripped duplicate prefix '{base_path}' from requested path "
            f"'{path}' (base_url already includes it) — used '{stripped}' instead."
        )
        return stripped, note
    return path, None


def _api_canonical_path(path: str) -> str:
    """Reduce a request path to the route the upstream server will dispatch.

    Used only for path_denylist matching, so it errs toward collapsing
    anything a router might treat as equivalent: repeated percent-decoding
    ("%2573" -> "%73" -> "s"), query/fragment dropped, backslashes and
    repeated slashes folded, "." / ".." resolved, case and trailing slash
    ignored.
    """
    p = path
    for _ in range(5):
        decoded = _url_unquote(p)
        if decoded == p:
            break
        p = decoded
    p = _re.split(r"[?#]", p, maxsplit=1)[0]
    p = _re.sub(r"/+", "/", "/" + p.replace("\\", "/"))
    p = _posixpath.normpath(p)
    return p.lower().rstrip("/") or "/"


def _api_check_denylist(cfg: dict, path: str) -> None:
    """Raise ValueError if path falls under the service's path_denylist.

    For endpoints whose response carries credentials the proxy cannot redact
    because it doesn't hold them -- e.g. Bazarr /system/settings returns the
    subtitle-provider logins and cookies (2026-10-19). Applies to every
    method, and an entry also denies everything below it.
    """
    denylist: list[str] = cfg.get("path_denylist", [])
    if not denylist:
        return
    canon = _api_canonical_path(path)
    for entry in denylist:
        deny = _api_canonical_path(entry)
        if canon == deny or canon.startswith(deny.rstrip("/") + "/"):
            raise ValueError(
                f"Path '{path}' is blocked by path_denylist (matched '{entry}'): "
                "its response contains credentials the proxy cannot redact. "
                "Use the service's own UI for it."
            )


def _api_query_values(path: str, params: dict | None) -> dict[str, list[str]]:
    """All query values a request will carry, keyed by lowercased name: the
    params dict plus any query string written into `path` itself
    (percent-decoded repeatedly, like _api_canonical_path)."""
    found: dict[str, list[str]] = {}

    def add(k, v):
        vals = v if isinstance(v, (list, tuple)) else [v]
        for x in vals:
            if isinstance(x, bool):
                x = "true" if x else "false"
            found.setdefault(str(k).strip().lower(), []).append(str(x).strip().lower())

    p = path
    for _ in range(5):
        decoded = _url_unquote(p)
        if decoded == p:
            break
        p = decoded
    if "?" in p:
        for k, v in _parse_qsl(p.split("?", 1)[1].split("#", 1)[0], keep_blank_values=True):
            add(k, v)
    for k, v in (params or {}).items():
        add(k, v)
    return found


def _api_check_param_denylist(cfg: dict, path: str, params: dict | None) -> None:
    """Raise ValueError if a query parameter value is denied for this service.

    path_denylist can't express SABnzbd, which routes everything through
    `?mode=` (mode=get_config returns usenet server passwords, nzb_key and the
    web UI password -- 2026-11-24). Config shape:

        param_denylist:
          - param: mode
            values: [get_config, set_config]
            unless:              # allowed only if EVERY listed param is
              section: [misc]    # present and ALL its values are listed
              keyword: [complete_dir, download_dir]

    Matching is case-insensitive on names and values; a value in the path's
    own query string counts the same as one in params.
    """
    rules = cfg.get("param_denylist") or []
    if not rules:
        return
    found = _api_query_values(path, params)
    for rule in rules:
        name = str(rule.get("param", "")).lower()
        denied = {str(v).lower() for v in rule.get("values", [])}
        hit = [v for v in found.get(name, []) if v in denied]
        if not hit:
            continue
        unless = rule.get("unless") or {}
        if unless and all(
            found.get(str(k).lower())
            and all(v in {str(a).lower() for a in allowed} for v in found[str(k).lower()])
            for k, allowed in unless.items()
        ):
            continue
        hint = ""
        if unless:
            hint = f" Allowed only with: {unless}."
        raise ValueError(
            f"Query parameter {name}={hit[0]} is blocked by param_denylist: its "
            f"response contains credentials the proxy cannot redact.{hint} "
            "Use the service's own UI for it."
        )


def _api_query_value(v):
    """Render a query param value the way JSON-minded APIs expect."""
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (list, tuple)):
        return [_api_query_value(x) for x in v]
    return v


def _api_build_request(cfg: dict, path: str, params: dict | None) -> tuple[str, dict, dict, Optional[str]]:
    """Return (url, headers, params_dict, note) with auth injected."""
    base_url = cfg["base_url"].rstrip("/")
    path, note = _api_normalize_path(base_url, path)
    _api_check_denylist(cfg, path)
    _api_check_param_denylist(cfg, path, params)
    url = base_url + path
    headers: dict = {}
    # requests renders a Python bool as "True"/"False", which strict APIs
    # reject (n8n: 'Invalid enum value. Expected 'true' | 'false', received
    # 'True'', 2026-10-07). Send JSON-style lowercase, including inside lists.
    params = {k: _api_query_value(v) for k, v in (params or {}).items()}
    style = cfg.get("auth_style", "header")
    token = cfg["_token"]

    if style == "header":
        headers[cfg["auth_header"]] = token
    elif style == "bearer":
        headers["Authorization"] = f"Bearer {token}"
    elif style == "token":
        headers["Authorization"] = f"Token {token}"
    elif style == "query_param":
        params[cfg["auth_param"]] = token
    elif style == "basic":
        # token is "user:password" — split on first colon so passwords with colons work
        encoded = base64.b64encode(token.encode()).decode()
        headers["Authorization"] = f"Basic {encoded}"
    elif style == "googlelogin":
        headers["Authorization"] = f"GoogleLogin auth={token}"

    return url, headers, params, note


def _api_secrets(cfg: dict) -> list[str]:
    """Return all resolved credential strings for a service config.

    For basic auth, user and password are returned independently so each is
    scrubbed separately.  Empty strings are excluded.
    """
    token = cfg.get("_token", "")
    if cfg.get("auth_style") == "basic":
        parts = token.split(":", 1)
        return [p for p in parts if p]
    return [token] if token else []


# Credential-bearing query parameters inside URLs that appear in a response
# body. _api_secrets() only knows the proxy's OWN transport credential; this
# catches third-party credentials a service stores and echoes back -- e.g.
# Sonarr /history's downloadUrl carries the indexer's key (NZBgeek
# `apikey=...`, Drunken Slug `r=...` -- newznab's getnzb key param). Leaked
# both on 2026-10-04, see holocron incident-2026-10-04-indexer-api-key-spill.
# The separator also matches `\u0026`: .NET's System.Text.Json (the *arr
# apps) escapes `&` that way in raw JSON. Deliberately broad -- a false
# positive just blanks a harmless value in a response Claude reads.
_URL_CRED_PARAM_RE = _re.compile(
    r"(?i)((?:[?&]|\\u0026)"
    r"(?:api_?key|apitoken|access_token|token|x-plex-token|passkey|"
    r"secret|password|passwd|pass|auth|key|r)=)"
    r"([^&\"'\s\\<>]+)"
)


def _redact_url_credentials(text: str) -> tuple[str, int]:
    """Blank credential query params in any URL inside text. Returns (text, count)."""
    return _URL_CRED_PARAM_RE.subn(r"\1[REDACTED-BY-PROXY]", text)


# ---------------------------------------------------------------------------
# Field-level redaction of third-party credentials in structured output.
#
# 2026-11-24: Sportarr GET /downloadclient returned the SABnzbd client's
# password in plaintext -- a credential for ANOTHER service, which neither
# _api_secrets (only knows the proxy's own key) nor _redact_url_credentials
# (only URL query params) could see. See holocron
# incident-2026-11-24-sportarr-downloadclient-password.
#
# Rules, applied to parsed JSON (_redact_json) and to every string in it
# (_redact_text):
#   * key rule -- the key, lowercased with `_`/`-`/`.` removed, is in
#     _SECRET_KEY_EXACT or ends in one of _SECRET_KEY_SUFFIXES, and is not in
#     _SECRET_KEY_ALLOW. `pass` is exact-only (bypass, compass).
#   * name/value rule -- a dict carrying "value" plus a "name"/"key" string
#     (the *arr provider `fields` arrays, Tautulli notifier config, n8n
#     header parameters) has its value redacted when the name passes the key
#     rule, or when the *arr schema's `privacy` says password/apiKey.
#   * only non-empty strings are replaced (also strings inside a list under
#     a secret key). Booleans, numbers, null, "", all-`*` masks and existing
#     redaction markers are left alone -- so `hasPassword: true`,
#     `passwordRequired`, `tokenType` and `apiKey: "********"` stay as-is.
#   * string patterns -- URL userinfo passwords, Apprise token-in-path
#     schemes, Discord/Slack/Teams/Telegram webhook URLs, Bearer and
#     Authorization values, tracker passkeys, and XML elements whose tag
#     passes the key rule. A string that is itself JSON is redacted
#     recursively and re-serialized.
#
# Deliberately broad: a false positive blanks a harmless value Claude reads;
# a false negative puts a credential in a transcript.
# ---------------------------------------------------------------------------
_REDACTED = "[REDACTED-BY-PROXY]"

_SECRET_KEY_EXACT = frozenset({
    "password", "passwd", "pass", "pwd", "secret", "token", "apikey",
    "apitoken", "accesstoken", "refreshtoken", "idtoken", "authtoken",
    "clientsecret", "privatekey", "secretkey", "accesskey", "signingkey",
    "encryptionkey", "cookie", "cookies", "authorization", "bottoken",
    "webhook", "webhookurl", "nzbkey", "passkey", "plextoken", "passphrase",
    "credentials", "sessionid", "sessiontoken",
})
_SECRET_KEY_SUFFIXES = (
    "password", "passwd", "pwd", "secret", "token", "apikey", "privatekey",
    "accesskey", "webhookurl", "passphrase",
)
# Keys that match a suffix but hold no credential and are needed to work
# (pagination cursors -- redacting them breaks paging).
_SECRET_KEY_ALLOW = frozenset({
    "nextpagetoken", "pagetoken", "continuationtoken", "synctoken",
    "cursortoken", "maxtoken", "maxtokens",
})
# *arr provider-schema field privacy levels that mark a secret.
_SECRET_PRIVACY = frozenset({"password", "apikey"})

_ALREADY_MASKED_RE = _re.compile(
    r"^(?:\*+|\[REDACTED[^\]]*\]|\[SCRUBBED[^\]]*\]|<redacted>|redacted)$", _re.I
)


def _secret_key(key) -> bool:
    if not isinstance(key, str):
        return False
    k = _re.sub(r"[-_.\s]", "", key).lower()
    if not k or k in _SECRET_KEY_ALLOW:
        return False
    return k in _SECRET_KEY_EXACT or k.endswith(_SECRET_KEY_SUFFIXES)


# userinfo password: scheme://user:PASS@host
_TXT_USERINFO_RE = _re.compile(
    r"(?i)(\b[a-z][a-z0-9+.-]*://[^\s:/@\"'<>]*:)([^\s@/\"'<>]+)(@)"
)
# Apprise schemes whose path IS the credential (bot tokens, webhook tokens,
# user/app keys). json://, xml://, form://, ntfy:// are not here: their path
# is a hostname/topic, and their credentials are userinfo (caught above).
_TXT_APPRISE_RE = _re.compile(
    r"(?i)\b((?:tgram|discord|slack|pover|pushover|gotifys?|matrixs?|pbul|"
    r"pushbullet|join|ifttt|mailgun|sendgrid|twilio|prowl|mmosts?|rockets?|"
    r"zulip|msteams|wxteams|opsgenie|pagerduty|spush|signals?|lametric|barks?|"
    r"pushed|line|kumulos|apprises?|pushsafer|psafers?|notica|simplepush|"
    r"techulus|push|reddit|twist|guilded|revolt|flock|dapnet|clicksend|"
    r"bulksms|d7sms|kavenegar|msg91|sinch|vonage|nexmo)://)([^\s\"'<>?]+)"
)
_TXT_WEBHOOK_RE = _re.compile(
    r"(?i)(https?://(?:[a-z0-9-]+\.)*(?:discord(?:app)?\.com/api/webhooks|"
    r"hooks\.slack\.com/(?:services|workflows|triggers)|"
    r"[a-z0-9-]+\.webhook\.office\.com/webhookb2|"
    r"api\.telegram\.org/(?:file/)?bot)/?)([^\s\"'<>?]+)"
)
_TXT_BEARER_RE = _re.compile(r"(?i)(\bBearer\s+)([A-Za-z0-9_\-+/=.~]{8,})")
_TXT_AUTHZ_RE = _re.compile(
    r"(?i)(\b(?:Proxy-)?Authorization[\"']?\s*[:=]\s*[\"']?(?:Basic|Token|Bot|Digest)\s+)"
    r"([A-Za-z0-9_\-+/=.~]+)"
)
# Private-tracker passkeys live in the announce PATH, which the query-param
# pass can't see; also in magnet `tr=` (percent-encoded).
_TXT_PASSKEY_RE = _re.compile(r"(?i)(/|%2F)([a-z0-9]{24,64})((?:/|%2F)announce)")
_TXT_XML_RE = _re.compile(r"<([A-Za-z_][\w.-]*)>([^<]+)</\1>")


def _redact_text(text: str) -> tuple[str, int]:
    """Redact credential-shaped substrings in free text. Returns (text, count)."""
    if not isinstance(text, str) or not text:
        return text, 0
    count = 0

    def _sub(m: _re.Match) -> str:
        nonlocal count
        val = m.group(2)
        if _ALREADY_MASKED_RE.match(val) or _REDACTED in val:
            return m.group(0)
        count += 1
        tail = m.group(3) if m.re.groups >= 3 else ""
        return m.group(1) + _REDACTED + (tail or "")

    for rx in (_TXT_USERINFO_RE, _TXT_APPRISE_RE, _TXT_WEBHOOK_RE,
               _TXT_BEARER_RE, _TXT_AUTHZ_RE, _TXT_PASSKEY_RE):
        text = rx.sub(_sub, text)

    def _xml_sub(m: _re.Match) -> str:
        nonlocal count
        val = m.group(2).strip()
        if not _secret_key(m.group(1)) or not val or _ALREADY_MASKED_RE.match(val):
            return m.group(0)
        count += 1
        return f"<{m.group(1)}>{_REDACTED}</{m.group(1)}>"

    text = _TXT_XML_RE.sub(_xml_sub, text)
    return text, count


def _redact_secret_value(value, _text=None) -> tuple[Any, int]:
    """Replace a value held under a secret key. Strings (and strings inside
    a list) are replaced; anything else is walked normally."""
    if isinstance(value, str):
        if not value.strip() or _ALREADY_MASKED_RE.match(value.strip()):
            return value, 0
        return _REDACTED, 1
    if isinstance(value, list):
        out, n = [], 0
        for item in value:
            item, k = _redact_secret_value(item, _text)
            out.append(item)
            n += k
        return out, n
    return _redact_json(value, 0, _text)


def _redact_json(obj, _depth: int = 0, _text=None) -> tuple[Any, int]:
    """Walk parsed JSON, redacting third-party credentials. Returns (obj, count).

    `_text` is applied to plain strings: _redact_text by default;
    _redact_output passes the stricter _redact_output_text."""
    _text = _text or _redact_text
    if _depth > 64:
        return obj, 0
    if isinstance(obj, dict):
        name = obj.get("name") if isinstance(obj.get("name"), str) else obj.get("key")
        privacy = obj.get("privacy")
        nv_secret = "value" in obj and (
            _secret_key(name)
            or (isinstance(name, str) and _secret_key(name.rsplit(".", 1)[-1]))
            or (isinstance(privacy, str) and privacy.lower() in _SECRET_PRIVACY)
        )
        out, n = {}, 0
        for k, v in obj.items():
            if _secret_key(k) or (nv_secret and k == "value"):
                v, c = _redact_secret_value(v, _text)
            else:
                v, c = _redact_json(v, _depth + 1, _text)
            out[k] = v
            n += c
        return out, n
    if isinstance(obj, list):
        out, n = [], 0
        for item in obj:
            item, c = _redact_json(item, _depth + 1, _text)
            out.append(item)
            n += c
        return out, n
    if isinstance(obj, str):
        s = obj.strip()
        if s[:1] in ("{", "[") and len(s) > 1:
            try:
                inner = json.loads(s)
            except Exception:
                inner = None
            if isinstance(inner, (dict, list)):
                inner, c = _redact_json(inner, _depth + 1, _text)
                if c:
                    return json.dumps(inner, separators=(",", ":")), c
        return _text(obj)
    return obj, 0


# `key: value` (YAML, logs) and `KEY=value` (env files, compose, INI) lines
# whose key names a credential. Values that are indirections (${VAR},
# {{ jinja }}, lookup(), vault, file paths), booleans, numbers, null, block
# scalar markers and existing masks are left alone.
_TXT_KV_RE = _re.compile(
    r"(?im)^(?P<pre>[-+ ]?\s*(?:export\s+)?[\"']?(?P<key>[\w.-]*"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"private[_-]?key|nzb[_-]?key|passphrase|webhook[_-]?url)"
    r"[\w.-]*)[\"']?[ \t]*[:=][ \t]*)(?P<value>[^\r\n]*?)[ \t]*$"
)
_TXT_KV_SAFE_RE = _re.compile(
    r"^(?:[\"']?(?:\$\{.*|\{\{.*|lookup\(.*|!vault.*|vault_.*|true|false|yes|no|"
    r"on|off|null|none|~|-?\d+(?:\.\d+)?|\*+|\[REDACTED[^\]]*\].*|\[SCRUBBED[^\]]*\].*|"
    r"/\S*|\./\S*|~/\S*|[|>][-+]?)?[\"',]{0,2})?$",
    _re.I,
)


def _secret_key_allowed(key: str) -> bool:
    """Credential-shaped key names that are flags or cursors, not secrets."""
    k = _re.sub(r"[-_.\s]", "", key).lower()
    return k in _SECRET_KEY_ALLOW or k.startswith(("has", "is", "use", "enable", "require"))


def _redact_output_text(text: str) -> tuple[str, int]:
    """_redact_text plus URL query creds, PEM/AWS keys and credential
    `key: value` / `KEY=value` lines -- for raw tool output (logs, files,
    command output), where secrets aren't in structured JSON."""
    if not isinstance(text, str) or not text:
        return text, 0
    text, n = _redact_text(text)
    text, c = _redact_url_credentials(text)
    n += c
    text, c = _SECRET_PEM_RE.subn("[REDACTED-possible-secret: private key block]", text)
    n += c
    text, c = _SECRET_AWS_KEY_RE.subn("[REDACTED-possible-secret: AWS key]", text)
    n += c

    def _kv(m: _re.Match) -> str:
        nonlocal n
        val = m.group("value")
        if _TXT_KV_SAFE_RE.match(val.strip()) or _secret_key_allowed(m.group("key")):
            return m.group(0)
        n += 1
        return m.group("pre") + _REDACTED

    text = _TXT_KV_RE.sub(_kv, text)
    return text, n


def _redact_output(obj) -> tuple[Any, int]:
    """Redact a tool result (dict/list/str): the JSON rules, with
    _redact_output_text for every string."""
    return _redact_json(obj, 0, _redact_output_text)


_REDACTION_MARKERS = ("[REDACTED-BY-PROXY]", "[REDACTED-possible-secret", "[SCRUBBED:")


def _check_no_redaction_markers(body, what: str = "Request body") -> None:
    """Refuse to send/write content that contains a redaction marker.

    A GET whose secrets were redacted, edited and PUT back, would overwrite the
    stored credential with the literal marker text.
    """
    if body is None:
        return
    text = body if isinstance(body, str) else json.dumps(body, default=str)
    for marker in _REDACTION_MARKERS:
        if marker in text:
            raise ValueError(
                f"{what} contains the redaction marker '{marker}'. Sending it "
                "would overwrite the real stored credential with the marker "
                "text. Send only the fields you are changing (if the API "
                "allows a partial update), or make this change in the "
                "service's own UI."
            )


def _api_parse_response(cfg: dict, resp) -> dict:
    """Parse an upstream HTTP response, scrubbing credentials from the body.

    Some services echo the caller's own API key or token back in their JSON
    response body — even on read-only endpoints (confirmed: Seerr /settings/main,
    ntfy /v1/account).  Scrubbing on the raw text before JSON parsing guarantees
    the live secret never reaches the MCP caller regardless of which endpoint is
    called, present or future.

    Separately, URL query params that look like credentials are blanked
    (_redact_url_credentials) -- those belong to OTHER services the upstream
    app talks to (indexers, download clients), which _api_secrets can't know.
    """
    raw = resp.text
    for secret in _api_secrets(cfg):
        raw = raw.replace(secret, "[REDACTED-BY-PROXY]")
    raw, n_url = _redact_url_credentials(raw)
    n_json = n_text = 0
    try:
        data = json.loads(raw)
    except Exception:
        data = None
        parsed = False
    else:
        parsed = True
    if parsed:
        # Third pass: credentials for OTHER services held in JSON fields
        # (2026-11-24 Sportarr /downloadclient), see _redact_json.
        data, n_json = _redact_json(data)
    else:
        data, n_text = _redact_text(raw)
        data, n_kv = _redact_possible_secrets(data)
        n_text += n_kv
    result = {"ok": resp.ok, "status": resp.status_code, "data": data}
    if n_url:
        result["url_credentials_redacted"] = n_url
    if n_json:
        result["json_fields_redacted"] = n_json
    if n_text:
        result["text_secrets_redacted"] = n_text
    return result


@_tool
def homelab_api_get(service: str, path: str, params: Optional[dict] = None) -> dict:
    """
    Proxy a GET request to a homelab service without exposing credentials.

    ALWAYS use this tool instead of curl or http_get when reading data from any
    configured homelab service (Radarr, Sonarr, Sonarr4K, Radarr4K, Jellyfin,
    SABnzbd, Tautulli, Seerr, Grafana, InfluxDB, Shlink, Ntfy, N8N, Karakeep,
    Changedetection). Credentials are resolved server-side and never appear in
    Claude's context.

    If this tool returns an error, report it — do NOT fall back to curl or http_get.

    Args:
        service: Service name from api_services config (e.g. "radarr", "jellyfin").
        path: API path starting with / (e.g. "/movie", "/api/v2").
        params: Optional query parameters as a dict.
    """
    try:
        cfg = _api_svc_cfg(service)
        url, headers, resolved_params, note = _api_build_request(cfg, path, params)
        resp = _requests.get(url, headers=headers, params=resolved_params, timeout=_api_timeout(cfg), verify=False)
        result = _api_parse_response(cfg, resp)
        if note:
            result["note"] = note
        return result
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


def _post_path_allowed(path: str, entry: str) -> bool:
    """Match one post_allowlist entry.

    Default: exact path or a '/'-bounded prefix (/movie/editor also allows
    /movie/editor/x). An entry ending in '$' is exact-only: '/release$' allows
    POST /release (grab a searched release) but NOT /release/push (inject an
    arbitrary download URL). Added 2026-12-23.
    """
    if entry.endswith("$"):
        return path == entry[:-1]
    return path == entry or path.startswith(entry.rstrip("/") + "/")


@_tool
def homelab_api_post(service: str, path: str, body: Optional[dict] = None) -> dict:
    """
    Proxy a POST request to a homelab service without exposing credentials.

    ALWAYS use this tool instead of curl when POSTing to configured homelab services.
    Only paths listed in the service's post_allowlist are permitted — the tool will
    return a clear error for any unlisted path.

    If this tool returns an error, report it — do NOT fall back to curl.

    Args:
        service: Service name from api_services config.
        path: API path starting with /. Must match a post_allowlist prefix.
        body: Optional JSON request body as a dict.
    """
    try:
        _check_no_redaction_markers(body)
        cfg = _api_svc_cfg(service)
        allowlist: list[str] = cfg.get("post_allowlist", [])
        if not allowlist:
            return {
                "ok": False,
                "error": f"POST is not configured for service '{service}'. No post_allowlist defined.",
            }
        path, note = _api_normalize_path(cfg["base_url"], path)
        if not any(_post_path_allowed(path, entry) for entry in allowlist):
            return {
                "ok": False,
                "error": (
                    f"POST to '{path}' is not permitted for '{service}'. "
                    f"Allowed prefixes: {allowlist}"
                ),
            }
        url, headers, resolved_params, _note = _api_build_request(cfg, path, {})
        headers["Content-Type"] = "application/json"
        resp = _requests.post(
            url, headers=headers, params=resolved_params, json=body or {}, timeout=_api_timeout(cfg), verify=False
        )
        result = _api_parse_response(cfg, resp)
        if note:
            result["note"] = note
        return result
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return _api_write_failure(exc)


@_tool
def homelab_api_mutate(
    service: str,
    method: str,
    path: str,
    body: Optional[dict] = None,
    confirmed: bool = False,
) -> dict:
    """
    Proxy a PUT, PATCH, or DELETE request to a homelab service.

    Only call this tool when the user has explicitly confirmed the specific operation
    in their current message. Do NOT set confirmed=True based on general task context
    or inferred intent — if there is any ambiguity, ask first.

    If confirmed=False (the default), this tool returns an error without making any
    HTTP request. Ask the user to confirm, then call again with confirmed=True.

    Args:
        service: Service name from api_services config.
        method: HTTP method — "PUT", "PATCH", or "DELETE".
        path: API path starting with /.
        body: Optional JSON request body. PUT/PATCH send {} when omitted; DELETE
              sends no body when omitted and the given JSON when provided
              (e.g. *arr bulk endpoints: DELETE /queue/bulk {"ids": [...]}).
        confirmed: Set True only after the user has explicitly confirmed this specific
                   destructive operation in the current conversation.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": (
                "confirmed=False. Describe the operation to the user and ask them to "
                "explicitly confirm before calling this tool with confirmed=True."
            ),
        }
    try:
        method = method.upper()
        if method not in ("PUT", "PATCH", "DELETE"):
            return {"ok": False, "error": f"Method '{method}' not permitted. Use PUT, PATCH, or DELETE."}
        _check_no_redaction_markers(body)
        cfg = _api_svc_cfg(service)
        url, headers, resolved_params, note = _api_build_request(cfg, path, {})
        headers["Content-Type"] = "application/json"
        if method == "DELETE":
            # *arr bulk endpoints (DELETE /queue/bulk, /blocklist/bulk, ...) need a
            # JSON body; other servers reject DELETE with any body, so send none
            # unless one was given (an explicit {} is still sent).
            extra = {"json": body} if body is not None else {}
            if body is None:
                headers.pop("Content-Type", None)
            resp = _requests.delete(
                url, headers=headers, params=resolved_params, timeout=_api_timeout(cfg), verify=False, **extra
            )
        elif method == "PUT":
            resp = _requests.put(
                url, headers=headers, params=resolved_params, json=body or {}, timeout=_api_timeout(cfg), verify=False
            )
        else:
            resp = _requests.patch(
                url, headers=headers, params=resolved_params, json=body or {}, timeout=_api_timeout(cfg), verify=False
            )
        result = _api_parse_response(cfg, resp)
        if note:
            result["note"] = note
        return result
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return _api_write_failure(exc)


# ---------------------------------------------------------------------------
# Tools — Tailscale device summary (hardcoded to the tailscale api_services
# entry, GET-only — same "hardcoded service IS the boundary" idea as _seerr_get
# below, just reshaping one endpoint's response instead of exposing several)
# ---------------------------------------------------------------------------


def _parse_iso8601(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


@_tool
def tailscale_devices_summary(stale_days: int = 3, expiring_soon_days: int = 14) -> dict:
    """
    Summarize tailnet devices for a quick status check (e.g. a weekly sitrep).

    Trims Tailscale's /devices response down to the fields that actually get
    used — last seen, key expiry, update/auth/connection status — and flags
    anything worth a second look, instead of returning the full raw payload
    (which also includes each device's public machine/node/tailnet-lock keys;
    not secrets, but noise for this purpose).

    Read-only — GET only, same credential-proxy path as homelab_api_get.

    Args:
        stale_days: Flag a device "stale" if its last-seen is more than this
                    many days ago (default 3).
        expiring_soon_days: Flag a device's key "expiring soon" if it expires
                    within this many days and key expiry isn't disabled
                    (default 14). Note Tailscale still reports a nominal
                    `expires` date even when keyExpiryDisabled is true — that
                    date is cosmetic in that case, so this tool reports
                    key_expiry as "never" and never flags it for those devices.
    """
    try:
        cfg = _api_svc_cfg("tailscale")
        url, headers, params, _note = _api_build_request(cfg, "/devices", None)
        resp = _requests.get(url, headers=headers, params=params, timeout=15, verify=False)
        result = _api_parse_response(cfg, resp)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}

    if not result["ok"]:
        return {"ok": False, "error": f"Tailscale API returned HTTP {result['status']}",
                "data": result.get("data")}

    data = result.get("data")
    devices_raw = data.get("devices", []) if isinstance(data, dict) else []
    now = datetime.now(timezone.utc)
    devices = []
    attention_needed = []

    for d in devices_raw:
        hostname = d.get("hostname") or d.get("name")
        last_seen = d.get("lastSeen")
        last_seen_dt = _parse_iso8601(last_seen)
        days_since_last_seen = (now - last_seen_dt).days if last_seen_dt else None

        key_disabled = bool(d.get("keyExpiryDisabled"))
        key_expiry_dt = None if key_disabled else _parse_iso8601(d.get("expires"))
        key_expires_in_days = (key_expiry_dt - now).days if key_expiry_dt else None

        flags = []
        if not d.get("connectedToControl", False):
            flags.append("offline")
        if days_since_last_seen is not None and days_since_last_seen > stale_days:
            flags.append(f"stale ({days_since_last_seen}d since last seen)")
        if key_expires_in_days is not None and key_expires_in_days <= expiring_soon_days:
            flags.append(f"key expires in {key_expires_in_days}d")
        if d.get("updateAvailable"):
            flags.append("update available")
        if not d.get("authorized", True):
            flags.append("NOT AUTHORIZED")

        devices.append({
            "hostname": hostname,
            "os": d.get("os"),
            "online": bool(d.get("connectedToControl", False)),
            "last_seen": last_seen,
            "days_since_last_seen": days_since_last_seen,
            "key_expiry": "never" if key_disabled else d.get("expires"),
            "key_expires_in_days": key_expires_in_days,
            "update_available": bool(d.get("updateAvailable")),
            "authorized": bool(d.get("authorized", True)),
            "client_version": d.get("clientVersion"),
            "flags": flags,
        })
        if flags:
            attention_needed.append(hostname)

    devices.sort(key=lambda dev: (dev["hostname"] or "").lower())
    return {
        "ok": True,
        "device_count": len(devices),
        "attention_needed": attention_needed,
        "devices": devices,
    }


# ---------------------------------------------------------------------------
# Tools — Seerr media requests (hardcoded to seerr only, narrow enough for a
# broadly-shared bot — same "hardcoded path IS the boundary" model as
# ha_light_control and the holocron tools below)
# ---------------------------------------------------------------------------


def _seerr_get(path: str, params: Optional[dict] = None) -> dict:
    """Shared GET helper for the seerr_* tools below. Hardcodes service='seerr'.

    Builds the query string manually with percent-encoding (%20 for spaces)
    instead of passing params= to requests.get, which defaults to
    quote_plus (+  for spaces) — Seerr's strict OpenAPI validation rejects
    the literal '+' as an unencoded reserved character. Found while testing
    seerr_search with a multi-word title ("The Bear" 400'd; single-word
    queries didn't, which is what hid this until live-tested).
    """
    cfg = _api_svc_cfg("seerr")
    url, headers, resolved_params, note = _api_build_request(cfg, path, params)
    if resolved_params:
        query = "&".join(f"{k}={_url_quote(str(v), safe='')}" for k, v in resolved_params.items())
        url = f"{url}?{query}"
    resp = _requests.get(url, headers=headers, timeout=15, verify=False)
    result = _api_parse_response(cfg, resp)
    if note:
        result["note"] = note
    return result


@_tool
def seerr_search(query: str) -> dict:
    """
    Search Seerr's media catalog (movies, TV shows, people) by title.

    Args:
        query: Free-text search string, e.g. "The Bear".
    """
    try:
        return _seerr_get("/search", {"query": query})
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def seerr_trending() -> dict:
    """Return currently trending movies and TV shows from Seerr/TMDB."""
    try:
        return _seerr_get("/discover/trending")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def seerr_discover(
    media_type: str,
    genre: Optional[str] = None,
    sort_by: str = "popularity.desc",
) -> dict:
    """
    Browse movies or TV shows with optional genre filtering — for "recommend
    a sci-fi movie" style requests.

    Args:
        media_type: "movie" or "tv".
        genre: Optional comma-separated TMDB genre ID(s), e.g. "878" for
               Sci-Fi. Omit to browse unfiltered.
        sort_by: TMDB sort key, default "popularity.desc".
    """
    mt = (media_type or "").strip().lower()
    if mt not in ("movie", "tv"):
        return {"ok": False, "error": "media_type must be 'movie' or 'tv'."}
    params: dict[str, Any] = {"sortBy": sort_by}
    if genre:
        params["genre"] = genre
    try:
        return _seerr_get(f"/discover/{'movies' if mt == 'movie' else 'tv'}", params)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def seerr_recommendations(media_id: int, media_type: str) -> dict:
    """
    Return recommended titles similar to a given movie or TV show.

    Args:
        media_id: TMDB ID of the reference title (from seerr_search/seerr_discover).
        media_type: "movie" or "tv".
    """
    mt = (media_type or "").strip().lower()
    if mt not in ("movie", "tv"):
        return {"ok": False, "error": "media_type must be 'movie' or 'tv'."}
    try:
        return _seerr_get(f"/{mt}/{media_id}/recommendations")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def seerr_media_details(media_id: int, media_type: str) -> dict:
    """
    Return full detail for one movie or TV show, including season count and
    current availability status.

    Args:
        media_id: TMDB ID (from seerr_search/seerr_discover).
        media_type: "movie" or "tv".
    """
    mt = (media_type or "").strip().lower()
    if mt not in ("movie", "tv"):
        return {"ok": False, "error": "media_type must be 'movie' or 'tv'."}
    try:
        return _seerr_get(f"/{mt}/{media_id}")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


_SEERR_MAX_SEASONS = 4


@_tool
def seerr_request_media(
    media_id: int,
    media_type: str,
    seasons: str = "all",
    confirmed: bool = False,
) -> dict:
    """
    Request a movie or TV show via Seerr. Hardcoded to POST /request on the
    seerr service only.

    Always previews first: with confirmed=False (the default) this returns a
    dry-run summary and submits nothing. Show that summary to the user and
    get an explicit yes, then call again with confirmed=True to actually
    submit. This mirrors holocron_sync_push's confirmed gate below.

    Guardrail: refuses "all" seasons (or an explicit list of more than
    _SEERR_MAX_SEASONS) for a TV show with more seasons than that total, to
    prevent a single request from swamping the download queue. Ask the user
    which specific seasons they want instead.

    Args:
        media_id: TMDB ID (from seerr_search/seerr_discover/seerr_media_details).
        media_type: "movie" or "tv".
        seasons: "all", or a comma-separated list of season numbers (e.g. "1,2").
                 Ignored for movies.
        confirmed: Set True only after the user has explicitly confirmed this
                   specific request in the current conversation.
    """
    mt = (media_type or "").strip().lower()
    if mt not in ("movie", "tv"):
        return {"ok": False, "error": "media_type must be 'movie' or 'tv'."}

    try:
        details = _seerr_get(f"/{mt}/{media_id}")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}
    if not details.get("ok"):
        return details
    info = details.get("data", {}) or {}
    title = info.get("title") or info.get("name") or f"{mt} {media_id}"

    season_list: Optional[list[int]] = None
    if mt == "tv":
        total_seasons = info.get("numberOfSeasons")
        if seasons == "all":
            if isinstance(total_seasons, int) and total_seasons > _SEERR_MAX_SEASONS:
                return {
                    "ok": False,
                    "error": (
                        f"'{title}' has {total_seasons} seasons — refusing to request "
                        f"'all' (cap is {_SEERR_MAX_SEASONS}). Ask which specific "
                        f"seasons to request instead."
                    ),
                }
        else:
            try:
                season_list = [int(s.strip()) for s in seasons.split(",") if s.strip()]
            except ValueError:
                return {"ok": False, "error": f"Could not parse seasons '{seasons}' as numbers."}
            if len(season_list) > _SEERR_MAX_SEASONS:
                return {
                    "ok": False,
                    "error": (
                        f"Requesting {len(season_list)} seasons at once exceeds the "
                        f"cap of {_SEERR_MAX_SEASONS}. Split into smaller requests."
                    ),
                }

    if not confirmed:
        return {
            "ok": True,
            "preview": True,
            "title": title,
            "media_type": mt,
            "seasons": season_list if season_list is not None else ("all" if mt == "tv" else None),
            "already_available": (info.get("mediaInfo") or {}).get("status") == 5,
            "note": (
                "Preview only — nothing submitted. Confirm with the user, then call "
                "again with confirmed=True."
            ),
        }

    body: dict[str, Any] = {"mediaId": media_id, "mediaType": mt, "is4k": False}
    if mt == "tv":
        body["seasons"] = season_list if season_list is not None else "all"

    try:
        cfg = _api_svc_cfg("seerr")
        url, headers, resolved_params, note = _api_build_request(cfg, "/request", {})
        headers["Content-Type"] = "application/json"
        resp = _requests.post(
            url, headers=headers, params=resolved_params, json=body, timeout=15, verify=False
        )
        result = _api_parse_response(cfg, resp)
        if note:
            result["note"] = note
        return result
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


# ---------------------------------------------------------------------------
# Tools — Tautulli Plex status (hardcoded to tautulli only, hardcoded cmd per
# tool rather than a raw passthrough — Tautulli's API has plenty of cmds we
# don't want reachable, e.g. terminate_session, delete_history)
# ---------------------------------------------------------------------------


def _tautulli_cmd(cmd: str) -> dict:
    """Shared GET helper for the tautulli_* tools below. Hardcodes service='tautulli'.

    Same manual query-string encoding as _seerr_get, for consistency — none
    of our hardcoded cmd values contain spaces today, but this avoids the
    same latent bug if that ever changes.
    """
    cfg = _api_svc_cfg("tautulli")
    url, headers, resolved_params, note = _api_build_request(cfg, "/api/v2", {"cmd": cmd})
    if resolved_params:
        query = "&".join(f"{k}={_url_quote(str(v), safe='')}" for k, v in resolved_params.items())
        url = f"{url}?{query}"
    resp = _requests.get(url, headers=headers, timeout=15, verify=False)
    result = _api_parse_response(cfg, resp)
    if note:
        result["note"] = note
    return result


@_tool
def tautulli_activity() -> dict:
    """Return current Plex streaming activity — who's watching what right now."""
    try:
        return _tautulli_cmd("get_activity")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def tautulli_server_info() -> dict:
    """Return Plex server info (version, platform) — success means Plex is reachable."""
    try:
        return _tautulli_cmd("get_server_info")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


@_tool
def tautulli_library_stats() -> dict:
    """Return per-library item counts (Movies, TV Shows, etc.) from Plex via Tautulli."""
    try:
        return _tautulli_cmd("get_libraries")
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    except Exception as exc:
        return {"ok": False, "error": f"Request failed: {exc}"}


# ---------------------------------------------------------------------------
# Tools — Holocron docs repo (git status / sync only, no arbitrary paths)
# ---------------------------------------------------------------------------

# Deliberately hardcoded here rather than read from config.yaml — the fixed
# path+command per host IS the safety boundary for these two tools (same
# model as ha_light_control's entity allowlist). Do not add a path parameter
# to either tool below; that would defeat the point of this table.
_HOLOCRON_HOSTS: dict[str, dict[str, Any]] = {
    "docker-server": {
        "repo": "/home/skip/holocron",
        "sync_script": "/home/skip/bin/holocron-sync.sh",
        "windows": False,
    },
    # No "smavm"/"mimas" entry: Mimas (the 2026-08-30 rebuild of smavm) runs no
    # Claude CLI and deliberately has no holocron clone, so the old entry pointed
    # at a path that doesn't exist (removed 2026-09-27).
    "ganymede": {
        # Dual-boot: repo/sync_script live at different paths depending on
        # which OS is currently booted (confirmed 2026-09-05 — Debian boot
        # uses the same /home/skip layout as docker-server). Resolved
        # at call time via _is_windows_host(); see _resolve_holocron_host.
        "os": "auto",
        "linux": {
            "repo": "/home/skip/holocron",
            "sync_script": "/home/skip/bin/holocron-sync.sh",
        },
        "windows": {
            "repo": r"C:\srv\holocron",
            "sync_script": r"C:\Users\skip\.claude\hooks\holocron-sync.ps1",
        },
    },
}


def _resolve_holocron_host(host: str) -> dict[str, Any]:
    """Return {repo, sync_script, windows} for a holocron host.

    For a static host this is just the configured dict. For an `os: auto`
    host (ganymede), probes the live boot OS via _is_windows_host and
    returns the matching repo/sync_script variant merged with the resolved
    windows bool.
    """
    entry = _HOLOCRON_HOSTS.get(host)
    if entry is None:
        raise ValueError(
            f"Unknown holocron host '{host}'. Valid: {list(_HOLOCRON_HOSTS)}"
        )
    if entry.get("os") == "auto":
        _, host_cfg = _resolve_host(host)
        is_windows = _is_windows_host(host, host_cfg)
        variant = entry["windows"] if is_windows else entry["linux"]
        return {**variant, "windows": is_windows}
    return entry


@_tool
def holocron_git_status(host: str) -> dict:
    """
    Report git status and last-commit age for the holocron docs repo on one host.

    Read-only. Runs a fixed `git status --porcelain` + `git log -1` against a
    hardcoded holocron clone path for the given host. There is no path
    parameter — this can only ever inspect the holocron repo, never any other
    repo (in particular, never the separate .claude/Claude-config repo).

    Args:
        host: One of "docker-server", "ganymede".
    """
    try:
        hc = _resolve_holocron_host(host)
        _, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host}

    repo = hc["repo"]
    if hc["windows"]:
        command = f'git -C "{repo}" status --porcelain && git -C "{repo}" log -1 --format=%cr'
    else:
        quoted = shlex.quote(repo)
        command = f"git -C {quoted} status --porcelain && git -C {quoted} log -1 --format=%cr"

    result = _ssh_exec(host_cfg, command, timeout=20, wrap=not hc["windows"])
    if result["exit_code"] != 0:
        return {
            "ok": False,
            "error": result.get("error") or result["stderr"] or "git command failed",
            "host": host,
        }

    lines = result["stdout"].splitlines()
    last_commit_age = lines[-1] if lines else None
    changed_files = lines[:-1] if lines else []
    return {
        "ok": True,
        "host": host,
        "clean": len(changed_files) == 0,
        "changed_files": changed_files,
        "last_commit_age": last_commit_age,
    }


@_tool
def holocron_sync_push(host: str, confirmed: bool = False) -> dict:
    """
    Run the existing holocron sync script on one host: fetch, fast-forward
    merge, and push commits that ALREADY EXIST. It NEVER commits — since the
    2026-09-21 redesign the script's no-flag mode does no `add`/`commit` at
    all, so uncommitted edits are left in the working tree and NOT published.
    Commit your changes first (explicit paths + a real message), then call
    this. If the result has a "warning" key, files were left uncommitted.

    Never constructs git commands directly — shells out to the same script
    /sync-holocron and holocron-audit's nightly Step 6 already invoke, at a
    hardcoded path per host.

    Requires confirmed=True — only set this after the user has explicitly
    approved syncing (pushing) holocron on this specific host in the current
    conversation. If there is any ambiguity about whether the user confirmed,
    ask — do not infer.

    Args:
        host: One of "docker-server", "ganymede".
        confirmed: Must be True to execute. Default False blocks the action.
    """
    if not confirmed:
        return {
            "ok": False,
            "error": (
                "confirmed=False. Describe what will happen (add/commit/pull "
                "--rebase/push on this host's holocron repo) and ask the user "
                "to explicitly confirm before calling again with confirmed=True."
            ),
            "host": host,
        }
    try:
        hc = _resolve_holocron_host(host)
        _, host_cfg = _resolve_host(host)
    except ValueError as exc:
        return {"ok": False, "error": str(exc), "host": host}

    script = hc["sync_script"]
    if hc["windows"]:
        command = f'powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{script}"'
    else:
        command = shlex.quote(script)

    result = _ssh_exec(host_cfg, command, timeout=90, wrap=not hc["windows"])
    out = {
        "ok": result["exit_code"] == 0,
        "host": host,
        "exit_code": result["exit_code"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }
    # The script never commits, so "Sync complete ... dirty=N" with N > 0 means
    # work was left behind unpublished. Surface that explicitly: on 2026-11-26 a
    # caller read ok=true as "pushed" when the edit was still uncommitted.
    dirty = _sync_dirty_count(result["stdout"])
    if dirty:
        out["dirty"] = dirty
        out["warning"] = (
            f"{dirty} uncommitted file(s) in the holocron working tree were NOT "
            "pushed — this tool never commits. Commit them with explicit paths "
            "and a real message, then sync again."
        )
    return out


def _sync_dirty_count(stdout: str) -> int:
    """Parse dirty=N from the sync script's final summary line (both the .sh
    and .ps1 twins print 'Sync complete - behind=X ahead=Y dirty=N')."""
    matches = _re.findall(r"Sync complete\b.*?\bdirty=(\d+)", stdout or "")
    return int(matches[-1]) if matches else 0


# ---------------------------------------------------------------------------
# Tools — Ansible (read-only: check/diff/list only, never a real apply)
# ---------------------------------------------------------------------------
#
# Deliberately narrow, same model as the holocron tools above: fixed control
# host + repo path from config.yaml (non-secret routing info), and every
# command below has its flags hardcoded server-side (--check --diff,
# --syntax-check, --list-tasks, -m ping) so there is no parameter that lets a
# real `ansible-playbook playbooks/x.yml` apply slip through. playbook names
# are validated against a live directory listing (not a hand-maintained
# allowlist) so this doesn't go stale as playbooks are added/removed, but a
# name must still resolve to an actual file directly inside playbooks/ — no
# path segments, no traversal.

_ANSIBLE_PLAYBOOK_NAME_RE = _re.compile(r"^[A-Za-z0-9_-]+\.ya?ml$")


def _ansible_cfg() -> dict:
    cfg = _load_config().get("ansible") or {}
    if not cfg.get("control_host") or not cfg.get("repo_path"):
        raise ValueError(
            "ansible.control_host / ansible.repo_path not configured in config.yaml"
        )
    return cfg


def _ansible_run(command: str, timeout: int = 60) -> dict:
    """Run a fixed ansible command in the repo directory on the control host.

    _run wraps everything in `sh -c`, which — unlike an interactive login
    shell — never sources .bashrc/.profile, so a pipx-installed ansible
    (~/.local/bin, not on sh's default PATH) would otherwise 404 as "command
    not found". ansible.bin_dir in config.yaml (optional) is prepended to
    PATH for just this one command if set — see config.yaml's ansible block.
    """
    acfg = _ansible_cfg()
    repo = acfg["repo_path"]
    bin_dir = acfg.get("bin_dir")
    env_prefix = f"PATH={shlex.quote(bin_dir)}:$PATH " if bin_dir else ""
    full_command = f"cd {shlex.quote(repo)} && {env_prefix}{command}"
    result = _run(acfg["control_host"], full_command, timeout=timeout)
    result["command"] = full_command
    return result


def _ansible_playbook_names() -> list[str]:
    acfg = _ansible_cfg()
    playbooks_dir = f"{acfg['repo_path'].rstrip('/')}/playbooks"
    result = _run(acfg["control_host"], f"ls -1 {shlex.quote(playbooks_dir)}")
    if result["exit_code"] != 0:
        raise ValueError(
            f"Could not list playbooks directory '{playbooks_dir}': "
            f"{result.get('error') or result['stderr']}"
        )
    return sorted(
        line for line in result["stdout"].splitlines()
        if _ANSIBLE_PLAYBOOK_NAME_RE.match(line)
    )


def _resolve_ansible_playbook(playbook: str) -> str:
    """Validate playbook is a bare filename that actually exists in
    playbooks/ right now. Raises ValueError otherwise."""
    if not _ANSIBLE_PLAYBOOK_NAME_RE.match(playbook) or "/" in playbook:
        raise ValueError(
            f"Invalid playbook name '{playbook}' — must be a bare filename "
            "like 'baseline-packages.yml', no path segments."
        )
    names = _ansible_playbook_names()
    if playbook not in names:
        raise ValueError(f"Unknown playbook '{playbook}'. Available: {names}")
    return playbook


# Heuristic backstop, not a guarantee — see _redact_possible_secrets.
_SECRET_PEM_RE = _re.compile(
    r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
    _re.DOTALL,
)
_SECRET_AWS_KEY_RE = _re.compile(r"\bAKIA[0-9A-Z]{16}\b")
_SECRET_KV_RE = _re.compile(
    # indent allows an optional leading +/- so this still matches inside a
    # unified diff (--diff's whole point is showing the *new*, +-prefixed
    # value — a pattern anchored to plain whitespace would silently miss it).
    r"(?im)^(?P<indent>[-+ ]?\s*)(?P<key>[\w.-]*"
    r"(?:password|passwd|pwd|secret|token|api[_-]?key|access[_-]?key)"
    r"[\w.-]*)\s*:\s*(?P<value>\S.*)$"
)
# Values already parameterized this way are the safe form these playbooks are
# moving toward (env-var/vault-backed), not a literal secret — don't flag them.
_SECRET_SAFE_VALUE_RE = _re.compile(r"\{\{|lookup\(|vault_|ansible_env|\$\{")


def _redact_possible_secrets(text: str) -> tuple[str, int]:
    """Best-effort scan for secret-shaped content in ansible --diff output.

    Heuristic backstop, NOT a guarantee — matches PEM private-key blocks, AWS
    access key IDs, and `<key containing password/secret/token/...>: <literal
    value>` lines, skipping values that already look parameterized (Jinja
    `{{ }}`, `lookup(...)`, `vault_*`, `ansible_env`, `${...}`). Callers must
    treat a nonzero count as a hard stop: report the redaction to the user
    and let them inspect the real diff directly — do not try to infer or
    reconstruct the underlying value from context.
    """
    count = 0
    text, n = _SECRET_PEM_RE.subn("[REDACTED-possible-secret: private key block]", text)
    count += n

    def _kv_sub(m: _re.Match) -> str:
        nonlocal count
        if _SECRET_SAFE_VALUE_RE.search(m.group("value")):
            return m.group(0)
        count += 1
        return f'{m.group("indent")}{m.group("key")}: [REDACTED-possible-secret]'

    text = _SECRET_KV_RE.sub(_kv_sub, text)
    text, n = _SECRET_AWS_KEY_RE.subn("[REDACTED-possible-secret: AWS key]", text)
    count += n
    return text, count


def _ansible_result(result: dict, redact: bool = False, max_lines: int = 200) -> dict:
    """Shared result shaping for every ansible_* tool.

    Order matters: redact against the FULL output first, then truncate —
    truncating first could throw away a secret before it's ever scanned,
    defeating the point. Truncation itself matches ssh_exec's convention
    (keep the tail, since a playbook run's most useful summary — PLAY RECAP,
    or the end of a long diff — is usually there; set truncated=True so the
    caller knows lines were dropped). max_lines=0 disables truncation.
    """
    out = {
        "ok": result["exit_code"] == 0,
        "host": result["host"],
        "exit_code": result["exit_code"],
        "stdout": result["stdout"],
        "stderr": result["stderr"],
    }
    if redact:
        out["stdout"], n_out = _redact_possible_secrets(out["stdout"])
        out["stderr"], n_err = _redact_possible_secrets(out["stderr"])
        if n_out + n_err:
            out["possible_secrets_redacted"] = n_out + n_err
            out["warning"] = (
                "Output looked like it contained secret-shaped content and "
                "was redacted. Do not try to guess the underlying value — "
                "tell the user directly and let them inspect the real output "
                "themselves (cd into the ansible repo and re-run the same "
                "command locally)."
            )
    if max_lines and out["stdout"]:
        lines = out["stdout"].splitlines()
        if len(lines) > max_lines:
            out["stdout"] = "\n".join(lines[-max_lines:])
            out["truncated"] = True
    return out


@_tool
def ansible_list_playbooks() -> dict:
    """
    List the playbooks available in the homelab-ansible repo's playbooks/ dir.

    Read-only. Use this to discover valid names for the `playbook` argument
    of ansible_playbook_syntax_check / ansible_playbook_list_tasks /
    ansible_playbook_check.
    """
    try:
        return {"ok": True, "playbooks": _ansible_playbook_names()}
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}


@_tool
def ansible_playbook_syntax_check(playbook: str) -> dict:
    """
    Run `ansible-playbook <playbook> --syntax-check`. Parses the playbook
    without contacting any managed host or evaluating any task — the
    cheapest possible sanity check before a real check/diff run.

    Args:
        playbook: Bare filename from ansible_list_playbooks(), e.g.
                  "baseline-packages.yml".
    """
    try:
        name = _resolve_ansible_playbook(playbook)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    result = _ansible_run(f"ansible-playbook playbooks/{shlex.quote(name)} --syntax-check")
    return _ansible_result(result)


@_tool
def ansible_playbook_list_tasks(playbook: str, limit: Optional[str] = None,
                                 max_lines: int = 200) -> dict:
    """
    Run `ansible-playbook <playbook> --list-tasks`. Shows which tasks and
    which hosts a playbook would touch, without evaluating or running any of
    them.

    Args:
        playbook: Bare filename from ansible_list_playbooks().
        limit: Optional ansible host/group pattern to restrict to (passed to
               --limit), e.g. "mimas".
        max_lines: Truncate stdout to this many lines, keeping the tail
                   (default 200). Use 0 for unlimited.
    """
    try:
        name = _resolve_ansible_playbook(playbook)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    command = f"ansible-playbook playbooks/{shlex.quote(name)} --list-tasks"
    if limit:
        command += f" --limit {shlex.quote(limit)}"
    result = _ansible_run(command)
    return _ansible_result(result, max_lines=max_lines)


@_tool
def ansible_playbook_check(playbook: str, limit: Optional[str] = None,
                            max_lines: int = 400) -> dict:
    """
    Run `ansible-playbook <playbook> --check --diff` — a dry run. Always
    forces --check --diff server-side; there is no way to make this tool
    apply for real.

    CAVEAT — check mode is not a full simulation: a task using a module that
    doesn't support check mode (notably ansible.builtin.git, and
    ansible.builtin.copy with remote_src: true — both used in
    mimas-service-provisioning.yml) is SKIPPED, not simulated. A clean diff
    for those tasks means "not evaluated," not "no changes would occur."

    Output is scanned for secret-shaped content (see possible_secrets_redacted
    in the result) and redacted before being returned — if that flag is set,
    stop and hand it to the user rather than trying to work around it. That
    scan runs on the FULL output before truncation, so a secret can't hide in
    a part that gets cut off.

    Args:
        playbook: Bare filename from ansible_list_playbooks().
        limit: Optional ansible host/group pattern to restrict to (passed to
               --limit), e.g. "mimas".
        max_lines: Truncate stdout to this many lines, keeping the tail —
                   where PLAY RECAP and the end of a long diff live (default
                   400; a check/diff run tends to produce more output than a
                   plain command, hence the higher default than the other
                   ansible_* tools). Use 0 for unlimited.
    """
    try:
        name = _resolve_ansible_playbook(playbook)
    except ValueError as exc:
        return {"ok": False, "error": str(exc)}
    command = f"ansible-playbook playbooks/{shlex.quote(name)} --check --diff"
    if limit:
        command += f" --limit {shlex.quote(limit)}"
    result = _ansible_run(command, timeout=90)
    return _ansible_result(result, redact=True, max_lines=max_lines)


@_tool
def ansible_inventory(group: str = "all") -> dict:
    """
    Run `ansible-inventory --graph <group>` — show hosts/groups from the
    homelab-ansible inventory. Read-only.

    Args:
        group: Inventory group to root the graph at. Default "all".
    """
    result = _ansible_run(f"ansible-inventory --graph {shlex.quote(group)}")
    return _ansible_result(result)


@_tool
def ansible_ping(pattern: str = "all") -> dict:
    """
    Run `ansible <pattern> -m ping` — confirm managed hosts are reachable
    and accept the control node's SSH key. Read-only, no state touched.

    Args:
        pattern: Ansible host/group pattern, e.g. "all", "mimas",
                 "docker_hosts". Default "all".
    """
    result = _ansible_run(f"ansible {shlex.quote(pattern)} -m ping")
    return _ansible_result(result)


@_tool
def ansible_collections_list() -> dict:
    """
    Run `ansible-galaxy collection list` on the control host. Read-only —
    useful when a playbook fails with a "module not found" error, to check
    whether the collection is actually installed before assuming it's a
    playbook bug.
    """
    result = _ansible_run("ansible-galaxy collection list", timeout=30)
    return _ansible_result(result)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import uvicorn
    from starlette.applications import Starlette
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.responses import JSONResponse
    from starlette.routing import Mount

    class BearerAuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            path = request.url.path
            if path.startswith("/.well-known/oauth-"):
                return JSONResponse({"error": "Not Found"}, status_code=404)
            # Tell OAuth clients that dynamic registration is not supported.
            if path == "/register":
                return JSONResponse(
                    {"error": "invalid_client_metadata",
                     "error_description": "Dynamic client registration is not supported. Use a pre-configured bearer token."},
                    status_code=400,
                )

            token = os.environ.get("MCP_AUTH_TOKEN")
            if token:
                auth = request.headers.get("authorization", "")
                if auth != f"Bearer {token}":
                    return JSONResponse(
                        {"error": "Unauthorized"},
                        status_code=401,
                        headers={"WWW-Authenticate": 'Bearer realm="MCP"'},
                    )
            return await call_next(request)

    class StripAuthMiddleware(BaseHTTPMiddleware):
        async def dispatch(self, request, call_next):
            log.debug("http request", extra={"method": request.method, "path": request.url.path})
            scope = request.scope
            scope["headers"] = [
                (k, v) for k, v in scope.get("headers", [])
                if k.lower() != b"authorization"
            ]
            return await call_next(request)

    # Do not advertise OAuth. Claude Code should use the configured bearer header.
    from contextlib import asynccontextmanager

    mcp_app = mcp.streamable_http_app()

    @asynccontextmanager
    async def lifespan(app):
        async with mcp_app.router.lifespan_context(app):
            yield

    app = Starlette(
        routes=[Mount("/", app=mcp_app)],
        lifespan=lifespan
    )
    app.add_middleware(StripAuthMiddleware)
    app.add_middleware(BearerAuthMiddleware)

    log.info("server starting", extra={
        "host": HOST, "port": PORT, "transport": "streamable_http",
        "tool_filter": sorted(_ENABLED_TOOLS) if _ENABLED_TOOLS is not None else "all",
    })
    uvicorn.run(app, host=HOST, port=PORT)