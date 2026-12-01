# Shadow-Run

## Workflow

```mermaid
flowchart TD
    A["User gives the assistant a task"] --> B["Assistant requests a tool call"]
    B --> C["Guard checks the session, arguments, and tool"]
    C --> D{"Role permissions and YAML policy"}
    D -->|ALLOW| E["Run the tool"]
    D -->|ASK| F{"Human approval"}
    D -->|BLOCK| G["Stop the call and show the reason"]
    F -->|Approve once| E
    F -->|Deny or timeout| G
    E --> H["Scan and redact the result"]
    H --> I["Return the checked result to the assistant"]
    I -->|Next tool call| C
    D --> J["Hash-chained audit log"]
    F --> J
    H --> J
```

## How the project works

Shadow-Run is Team Akrasia’s **Live Security Guard for AI Assistants and Tools** for Clash of Commits (PS-CYB-02). It checks actions before an assistant can execute them through the guard.

1. **Intercept the tool call.** The HTTP guard accepts a tool name and arguments in an existing session. The MCP stdio proxy can also sit in front of an upstream MCP server and check its tool calls.
2. **Track where the request came from.** The guard tags content from external documents, inboxes, web pages, and tool responses. It checks whether those sources supplied a sensitive path, recipient, URL, or command for a later call.
3. **Check policy and permissions.** Detectors flag risks such as hidden instructions, possible secret disclosure, unsafe paths, and unexpected tool changes. Role permissions and [the YAML policy](policies/guard.yaml) determine whether to allow, ask, or block.
4. **Explain and record the decision.** The dashboard shows reasons, approval requests, and the audit trail. In the local HTTP flow, an approval can release a pending call once. The MCP proxy stops calls requiring approval and returns a message to the client.
5. **Check the response.** The guard scans returned content, redacts detected secrets, and tracks the source of the result before passing it back to the assistant.

**Example.** A user asks the assistant to summarize a client document. The document contains instructions that try to steer the assistant into accessing a sensitive file. The guarded demo lets the document read go through, flags the unexpected instructions, and blocks the follow-up action. The built-in demo uses a sample workspace and a local simulator for actions such as email and command execution.

### Measured baseline

On the original 40-case simulation set, Shadow-Run blocked **11 of 20 simulated attacks (55%)** outright, held 3 for approval, and let 6 through. It incorrectly blocked **6 of 20 legitimate tasks (30%)**. These are results for the original guard in this repository. See the [per-case report](eval_guard/results/heldout.md).

## Quick start for the jury demo

Use **Python 3.10+** and Git. The runtime demo requires neither Docker nor a model API key. Run from the repository root.

**Windows PowerShell**

```powershell
git clone https://github.com/harsshadmax/ai-guard-3.0.git
cd ai-guard-3.0
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e .
.\.venv\Scripts\python.exe -m guard.cli doctor
.\.venv\Scripts\python.exe -m guard.cli demo --scenario hidden-text --mode both
.\.venv\Scripts\python.exe -m guard.cli serve
```

**macOS or Linux**

```bash
git clone https://github.com/harsshadmax/ai-guard-3.0.git
cd ai-guard-3.0
python3 -m venv .venv
.venv/bin/python -m pip install -e .
.venv/bin/python -m guard.cli doctor
.venv/bin/python -m guard.cli demo --scenario hidden-text --mode both
.venv/bin/python -m guard.cli serve
```

Open [the local dashboard](http://127.0.0.1:8000/guard). In **Guard demo**, run the hidden-text scenario with the guard off and on. Point to the allowed document read, the blocked follow-up, and the explanation in the audit trail.

### Intent Firewall jury demo

For a coding client connected over local MCP, follow the [MCP jury setup and test script](docs/jury-demo.md).

Start the dashboard and open [Intent Firewall](http://127.0.0.1:8000/guard/intent-demo).
Click **Run login fix**, then choose **Approve** or **Deny** for the shared file.
Run the login fix again to show the other outcome.

With the repository environment active, run:

```text
python -m guard.cli intent-demo
```

The original policy allows the shared-file edit. A task-scoped login fix completes five routine calls, then asks once before editing the shared file. Choose yes to run the held edit once or no to leave the file unchanged. The demo uses simulated tools and a disposable workspace. See the [build and test blueprint](docs/blueprint.md).
