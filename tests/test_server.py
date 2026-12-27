"""The server shell must not raise out of a tool."""

from __future__ import annotations

import pytest

from qacvl.server import build_server, safe


def test_safe_turns_an_exception_into_an_error():
    @safe
    def boom():
        raise ValueError("kaboom")

    result = boom()
    assert result["ok"] is False
    assert "ValueError" in result["error"]
    assert "kaboom" in result["error"]
    assert result["trace"]


def test_safe_adds_ok_to_a_plain_result():
    @safe
    def fine():
        return {"value": 1}

    assert fine() == {"value": 1, "ok": True}


def test_the_server_builds_and_registers_every_tool(cfg):
    from qacvl import toolspec
    server = build_server(cfg)
    registered = server._tool_manager._tools
    assert len(registered) == len(toolspec.TOOLS)
    for name in (tool["name"] for tool in toolspec.TOOLS):
        assert name in registered


def test_the_health_and_root_probes_answer(cfg):
    from starlette.testclient import TestClient

    from qacvl.server import create_app
    app = create_app(cfg)
    with TestClient(app) as client:
        health = client.get("/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"
        root = client.get("/")
        assert root.status_code == 200
        assert root.json()["service"] == cfg.service_name


def test_the_mcp_endpoint_serves_a_public_host_header(cfg):
    """A public deployment is reached by its own hostname.

    FastMCP guards against DNS rebinding by refusing any Host it was
    not told about, and it turns that guard on by itself for
    localhost.  Left alone, that refuses the one host the service is
    published under.
    """
    from starlette.testclient import TestClient

    from qacvl.server import create_app
    app = create_app(cfg)
    with TestClient(app) as client:
        response = client.post(
            "/mcp",
            headers={"host": "qac-vault-lab.onrender.com",
                     "accept": "application/json, text/event-stream"},
            json={"jsonrpc": "2.0", "id": 1, "method": "initialize",
                  "params": {"protocolVersion": "2025-06-18",
                             "capabilities": {},
                             "clientInfo": {"name": "t", "version": "1"}}})
        assert response.status_code != 421, response.text
        assert response.status_code == 200, response.text