import hashlib
import json
import time

from fastapi.testclient import TestClient
import pytest

from guard.bridge_dashboard import create_app
from guard.mcp_intent import FIXED, LOGIN, SHARED_FILE, Gateway, record_review
from guard.review_bridge import ReviewBridge


GATEWAY = "fixture-gateway-test-key-only-000000"
OPERATOR = "fixture-operator-test-key-only-000000"


def headers(value):
    return {"Authorization": f"Bearer {value}"}


@pytest.mark.parametrize("decision", ["approved", "denied"])
def test_remote_review_preserves_exact_retry_and_local_write(gw, tmp_path, decision):
    app = create_app(GATEWAY, OPERATOR, tmp_path / "remote.sqlite3")
    workspace = tmp_path / "workspace"
    workspace.mkdir()
    bridge = ReviewBridge("https://bridge.example", GATEWAY)
    bridge.close()
    with TestClient(app, base_url="https://bridge.example", headers=headers(GATEWAY)) as gateway_http:
        bridge.http = gateway_http
        gateway = Gateway(workspace, "fix", hashlib.sha256(OPERATOR.encode()).hexdigest(), bridge=bridge)

        def call(name, **args):
            return json.loads(gateway.call(name, args)["content"][0]["text"])

        feed = "/bridge/operator/feed"
        assert gateway_http.get(feed).status_code == 401
        assert gateway_http.get(feed, headers=headers("invalid")).status_code == 401
        results = [call("read_file", path=LOGIN), call("read_file", path="tests/test_login.py"),
                   call("run_login_test"), call("write_file", path=LOGIN, content=FIXED), call("run_login_test")]
        assert [result["decision"] for result in results] == ["ALLOW"] * 5
        assert results[2]["result"] == {"passed": False}
        assert results[-1]["result"] == {"passed": True}
        recorded = gateway_http.get(feed, headers=headers(OPERATOR)).json()
        assert [event["decision"] for event in recorded["calls"]] == ["ALLOW"] * 5
        assert recorded["reviews"] == []

        path = workspace / SHARED_FILE
        original = path.read_text()
        edit = {"path": SHARED_FILE, "content": "# User-approved fixture edit\n"}
        held = call("write_file", **edit)
        assert held["decision"] == "ASK"
        review = held["approval_id"]
        endpoint = f"/bridge/operator/reviews/{review}"
        assert gateway_http.post(endpoint, json={"state": decision}).status_code == 401
        assert not record_review(review, OPERATOR, decision)
        assert call("write_file", **edit)["decision"] == "ASK"
        assert gateway_http.post(endpoint, headers=headers(OPERATOR), json={"state": decision}).status_code == 200
        assert gateway_http.post(endpoint, headers=headers(OPERATOR), json={"state": decision}).status_code == 409
        assert path.read_text() == original
        assert call("write_file", **{**edit, "content": "# Different edit\n"})["decision"] == "BLOCK"
        expected = "ALLOW" if decision == "approved" else "BLOCK"
        assert call("write_file", **edit)["decision"] == expected
        assert path.read_text() == (edit["content"] if decision == "approved" else original)
        assert call("write_file", **edit)["decision"] == "BLOCK"
        row, = gateway_http.get(feed, headers=headers(OPERATOR)).json()["reviews"]
        assert row["outcome"] == ("executed" if decision == "approved" else "blocked")
        gateway.close()


def test_expiry_and_operator_cannot_impersonate_gateway(tmp_path):
    app = create_app(GATEWAY, OPERATOR, tmp_path / "remote.sqlite3")
    with TestClient(app) as client:
        review = {"path": "src/shared/auth.py", "preview": "", "expires": time.time() - 1}
        gateway = "/bridge/gateway/reviews/review_abcdef"
        assert client.put(gateway, headers=headers(OPERATOR), json=review).status_code == 401
        assert client.put(gateway, headers=headers(GATEWAY), json=review).status_code == 409
        assert client.get("/healthz").status_code == 200
        assert client.get("/api/v1/guard/call").status_code == 404
