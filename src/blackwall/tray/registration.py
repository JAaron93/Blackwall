"""One-click MCP registration for supported macOS developer tools (FR-11)."""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

DEFAULT_ENDPOINT = "http://127.0.0.1:9229/mcp"
SERVER_NAME = "blackwall"


@dataclass(frozen=True)
class ToolTarget:
    key: str
    label: str
    config_path: Path
    mcp_key: str = "mcpServers"


KNOWN_TARGETS = (
    ToolTarget(
        "antigravity",
        "Google Antigravity",
        Path(".gemini/antigravity/mcp_config.json"),
    ),
    ToolTarget(
        "warp",
        "Warp Terminal",
        Path("Library/Application Support/dev.warp.Warp-Stable/mcp_config.json"),
    ),
    ToolTarget(
        "claude-desktop",
        "Claude Desktop",
        Path("Library/Application Support/Claude/claude_desktop_config.json"),
    ),
    ToolTarget("cursor", "Cursor", Path(".cursor/mcp.json")),
)


def find_target(key: str) -> ToolTarget:
    for target in KNOWN_TARGETS:
        if target.key == key:
            return target
    raise ValueError(f"Unsupported tool: {key}")


def register_tool(
    target: ToolTarget,
    endpoint: str = DEFAULT_ENDPOINT,
    home: Path | None = None,
) -> Path:
    """Add the Blackwall HTTP MCP endpoint without dropping existing config keys."""
    base = Path(home).expanduser().resolve() if home is not None else Path.home().resolve()
    path = target.config_path if target.config_path.is_absolute() else base / target.config_path
    data: dict[str, object] = {}
    if path.is_file():
        loaded = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Expected a JSON object in {path}")
        data = loaded

    servers = data.get(target.mcp_key)
    servers = dict(servers) if isinstance(servers, dict) else {}
    servers[SERVER_NAME] = {"url": endpoint}
    data[target.mcp_key] = servers

    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=".blackwall-mcp-", dir=str(path.parent))
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(data, handle, indent=2, sort_keys=True)
            handle.write("\n")
        os.replace(tmp_name, path)
    finally:
        if os.path.exists(tmp_name):
            os.unlink(tmp_name)
    os.chmod(path, 0o600)
    return path
