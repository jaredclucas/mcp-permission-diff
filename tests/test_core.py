import json
from pathlib import Path

from mcp_permission_diff.core import diff_configs, load_config, render_markdown


def test_new_server_with_private_host_flag_and_env_is_high_risk():
    old = {"mcpServers": {}}
    new = {
        "mcpServers": {
            "browser": {
                "command": "npx",
                "args": ["@example/browser-server", "--allow-private-hosts"],
                "env": {"API_TOKEN": "${API_TOKEN}", "HOME": "/Users/someone"},
            }
        }
    }

    report = diff_configs(old, new)
    rendered = render_markdown(report)

    assert report.summary["highest_severity"] == "high"
    assert any(item.code == "server_added" for item in report.items)
    assert any(item.code == "dangerous_arg_added" for item in report.items)
    assert "API_TOKEN" in rendered
    assert "${API_TOKEN}" not in rendered
    assert "/Users/someone" not in rendered


def test_private_url_and_command_change_are_reported():
    old = {"mcpServers": {"search": {"command": "uvx", "args": ["safe-server"]}}}
    new = {
        "mcpServers": {
            "search": {
                "command": "node",
                "args": ["server.js"],
                "url": "http://127.0.0.1:8123/mcp",
            }
        }
    }

    report = diff_configs(old, new)

    codes = {item.code for item in report.items}
    assert "command_changed" in codes
    assert "private_url_added" in codes
    assert report.summary["highest_severity"] == "high"


def test_load_config_accepts_top_level_server_map(tmp_path: Path):
    config = tmp_path / "mcp.json"
    config.write_text(json.dumps({"alpha": {"command": "python", "args": ["server.py"]}}))

    loaded = load_config(config)

    assert "alpha" in loaded.servers
    assert loaded.servers["alpha"].command == "python"


def test_sensitive_env_and_header_values_are_redacted():
    sensitive = "plain-secret-1234567890"
    old = {"mcpServers": {}}
    new = {
        "mcpServers": {
            "api": {
                "command": "python",
                "args": ["server.py"],
                "env": {"API_TOKEN": sensitive},
                "headers": {"Authorization": sensitive},
            }
        }
    }

    rendered = render_markdown(diff_configs(old, new))

    assert sensitive not in rendered
    assert "[REDACTED]" in rendered
