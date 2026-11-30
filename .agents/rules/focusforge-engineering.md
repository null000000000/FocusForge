# FocusForge Engineering & Verification Guardrails

1. **Single Source of Truth (No Duplicate Modules):**
   - `focusforge/service/api_server.py` is the only loopback HTTP server. Never create parallel duplicates (e.g., `local_api.py`).
   - `focusforge/service/ipc.py` (`IPCCommandDispatcher`) is the sole mutation gateway for the UI. Never bypass IPC with direct SQLite writes from `focusforge/ui/`.

2. **Contract-First IPC & Repository Calls:**
   - Before calling any method on `IPCCommandDispatcher` or a repository, inspect its exact command name, argument keys, and response envelope (`{"ok": bool, "data": dict}`).
   - Always unwrap `res["data"]` and propagate `res["error"]` cleanly to the UI.

3. **Runtime Probe Before Claiming Done:**
   - Static edits and `--smoke-check` alone are insufficient. After any change to `focusforge/ui/app.py` or `focusforge/service/ipc.py`, run a live end-to-end probe invoking every `FocusForgeBridge` method against an isolated `FocusForgeDaemon` instance.

4. **Strict Monochrome Invariant:**
   - Only `#000000`, `#111111`, `#242424`, `#808080`, `#D1D1D1`, and `#FFFFFF` are permitted across both `focusforge/ui/web/` and `extension/blocked.css`.
