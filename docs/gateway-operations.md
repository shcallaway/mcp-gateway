# Gateway operations

## Managing the gateway over MCP

Tokens created with the **manage** scope (a checkbox on the Access tokens page) see a built-in `gateway` server in `search` with eight operations: `gateway:list_servers`, `add_server`, `update_server`, `remove_server`, `test_server`, `get_notes`/`set_notes` (per-server usage notes), and `connect_oauth` (which returns an authorize URL for a signed-in human to open). Token creation can independently enable hosted MCP execution, local-agent connections, a server allowlist, and read-only enforcement. New tokens expire after 90 days; existing unexpired tokens retain their prior access until explicitly narrowed or revoked. Note that adding a bearer-auth server over MCP means the upstream token transits the conversation transcript; use the dashboard when that matters. The `gateway` slug is reserved.

#### Approval-gated management (`manage_gated`)

The **Manage servers with approval** checkbox (on token creation, or on an existing token in the Access tokens list) grants `manage_gated`: management for agents that shouldn't hold the real `manage` power. Unlike `manage`, it is allowed on long-lived tokens.

- **Reads run directly:** `list_servers`, `test_server`, `get_notes`, `get_tailnet` (and `gateway:status`).
- **Every change is held for your approval:** `add_server`, `update_server`, `remove_server`, `set_notes`, `set_tailnet`, `connect_oauth` return `{status: "pending_approval", id, approval_url}`; the agent sends you the link and polls `gateway:approval_result` (or `gateway:batch_result`). This hold is built in: no approval policy (not even a `gateway` policy of `never`) can exempt it.
- **Strong (passkey) approval** for `remove_server`, `set_tailnet`, and `update_server` when it changes an existing server's URL, bearer token, OAuth client, redirect mode, tailnet routing or approval policy. Other changes take a normal approval.
- **Enforcement required:** with `APPROVALS_MODE` other than `enforce`, or before you've registered a passkey, gated changes are refused (never run unapproved).
- **Approval card:** shows slug, name, URL, auth type, tailnet, description and notes, and a `was`/`becomes` diff for updates. Bearer tokens, OAuth client secrets, tailnet auth keys and secret-looking URL parts (passwords, `api_key=` values) are masked; the card never shows them.
- **Batches:** several changes go in one `gateway:execute_batch` (one link, one tap). `connect_oauth` may follow an `add_server` for the same slug in the same batch; after approval its result carries the `authorize_url` (loopback/paste-back servers return `next_step` as usual).
- **Approval policies:** `update_server {slug, patch: {approval}}` (alone or as a `gateway:execute_batch` item) proposes a new policy, or `null` to remove one. The policy is validated before anything is queued, the request is always strong (passkey) whatever the current policies say, and the card shows a line-by-line before/after diff (`- tools["*"]: …` / `+ tools["*"]: …`) plus the full old and new JSON. The change takes effect only after you approve it with your passkey; an agent can never change a policy without that tap. A real `manage` token keeps the old rule: once a server has a policy and you have a passkey, it can't replace or remove that policy (edit it on the approvals page). `add_server` may set an initial policy, which only adds gating.
- **Audit:** each queued change is logged as `manage` + `approval_requested`, and each approved change as `manage` with the approval id.

Typical agent flow: `gateway:add_server` (oauth) → you approve → `gateway:connect_oauth` → you approve and open the returned sign-in link → the agent runs `gateway:test_server`. Batch the first two to approve once.

#### New-recipient approvals

A tool rule `{"when": "new_recipient"}` asks for approval only on the first send to a recipient the server hasn't reached before: replies in conversations you already approved run straight through. Recipient keys come from the rule (`{"when": {"new_recipient": {"keys": ["channel_id"]}}}`, optionally with a read-only `lookup` such as Superhuman's `get_draft`) or from built-in keys for known send tools. Known recipients are stored per server as keyed hashes only; anything unknown, missing or unresolvable asks (fail closed), and approved sends that succeed are remembered. Existing approved sends are backfilled at boot. `gateway:explain_approval` dry-runs the decision for a call.
