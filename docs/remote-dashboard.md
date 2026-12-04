# Hosted live MCP dashboard

Deploy `render-bridge.yaml` as a separate Render Blueprint using the `render-live-bridge` branch. The public sample walkthrough remains a separate service. The live dashboard requires the operator token to read activity or make decisions.

## Connect local Codex

1. In the Render web service's **Environment** page, locate `SHADOWRUN_BRIDGE_GATEWAY_KEY` and `SHADOWRUN_BRIDGE_OPERATOR_KEY`. They are separate credentials. Keep both out of prompts, source control and shared logs.
2. Follow the README's local `mcp-intent` setup. Set `SHADOWRUN_BRIDGE_URL` to the deployed service HTTPS origin and set `SHADOWRUN_BRIDGE_GATEWAY_KEY` in the environment inherited by the local MCP subprocess. Restart the session. The existing `--operator-key-sha256` argument is still required for CLI compatibility. When remote review is configured, the local review API cannot resolve those requests.
3. Open the hosted dashboard and enter `SHADOWRUN_BRIDGE_OPERATOR_KEY` in **Operator token**. The token stays in the tab's memory until sign-out or refresh. Use **Load live dashboard** to refresh pending reviews after a Codex call.

## Verify with Codex

- Use the MCP tools to read the two login files, run the fixed login check, write the login fix and rerun the check. Refresh the dashboard. Those five calls should report `ALLOW` with zero `ASK` calls for the login fix.
- Propose the demo edit to `src/shared/auth.py`. It should return `ASK`. Click **Deny**, then have Codex retry the identical call. Expect `BLOCK` and an unchanged local file.
- Start a fresh Codex session and repeat the shared-file proposal. Click **Approve**, then have Codex retry the identical call. Expect one local write. Another identical retry cannot reuse the approval.

The hosted service stores review IDs, relative paths, decisions and tool verdicts. It receives a redacted preview for the disposable login fixture only. Repository diffs, file contents, and execution stay on the laptop. The local guard must see an identical retry and runs its existing checks before executing it. If the bridge is unavailable, a protected edit remains held until the deadline. Cloud activity is a review feed. The hash-chained audit is authoritative on the laptop.

The included Blueprint uses free compute with temporary SQLite storage. The feed can reset when Render restarts or sleeps. A paid Render web service with a persistent disk can retain it by setting `SHADOWRUN_BRIDGE_DB` to a file under the mounted disk.
