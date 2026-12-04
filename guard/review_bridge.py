"""Outbound client for the hosted review dashboard. Tool execution stays local."""
import os
import re

import httpx


class ReviewBridge:
    def __init__(self, url: str, key: str):
        origin = httpx.URL(url)
        if (origin.scheme != "https" or not origin.host or origin.userinfo
                or origin.path not in ("", "/") or origin.query or origin.fragment):
            raise ValueError("The review bridge URL must be an HTTPS origin.")
        if not re.fullmatch(r"[!-~]{32,256}", key):
            raise ValueError("The review bridge requires a high-entropy gateway token.")
        self.http = httpx.Client(base_url=origin, headers={"Authorization": f"Bearer {key}"},
                                 timeout=2.0, trust_env=False)

    @classmethod
    def from_env(cls):
        url = os.environ.get("SHADOWRUN_BRIDGE_URL")
        key = os.environ.get("SHADOWRUN_BRIDGE_GATEWAY_KEY")
        return cls(url or "", key or "") if url or key else None

    def _request(self, method, path, **kwargs):
        try:
            response = self.http.request(method, f"/bridge/gateway/{path}", **kwargs)
            response.raise_for_status()
            return response.json()
        except (httpx.HTTPError, ValueError):
            return None

    def review(self, approval_id, path, preview, expires):
        result = self._request("PUT", f"reviews/{approval_id}", json={
            "path": path, "preview": preview, "expires": expires,
        })
        return result.get("state") if isinstance(result, dict) else None

    def finish(self, approval_id, state):
        self._request("PUT", f"reviews/{approval_id}/outcome", json={"state": state})

    def event(self, tool, decision):
        self._request("POST", "events", json={"tool": tool, "decision": decision})

    def close(self):
        self.http.close()
