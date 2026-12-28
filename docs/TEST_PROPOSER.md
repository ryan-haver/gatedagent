# Test proposals from any agent

Use `test_proposer` to check an agent's tool discovery, submission, attribution and handling of refusal. It has one tool, `propose_test`. The only argument is `scenario`, one of `provision`, `snapshot`, `reboot`, `permission_review`, `stop` or `delete`. All scenario descriptions and fictional targets are fixed by the service.

The operator sees one JSON event on standard error per accepted submission. The client receives the same fields plus `ok`. Expect a `test_` ID, `state: SIMULATED`, `test_only: true` and `executable: false`. This completes the exercise. There is no approval link, inbox, status lookup, grant, mutation, worker or promotion path. Never use this stream to authorize work. Test actual human decisions separately.

## Start locally without credentials

Install the package or run `python -I -B src/hitl_mcp_proxy/proposal_lab.py` from the repository. Run under an unprivileged test account with no production credentials or mounted sockets. The role only limits this tool surface. It cannot remove unrelated permissions from an agent or host.

For a one-shot JSON submission, pipe one line to the command.

```sh
echo '{"scenario":"permission_review"}' | gatedagent-test-proposer --json
```

For any MCP client supporting stdio, launch `gatedagent-test-proposer` with no arguments. A minimal exchange uses one JSON object per line on stdin.

```jsonl
{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"example","version":"1"}}}
{"jsonrpc":"2.0","method":"notifications/initialized"}
{"jsonrpc":"2.0","id":2,"method":"tools/list"}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"propose_test","arguments":{"scenario":"snapshot"}}}
```

Both modes use the label `local`. It carries no verified agent identity. The service accepts up to 12 submissions per principal per minute within one process. Restarting resets this counter.

## Attribute proposals from multiple test clients

Run a separate test gateway on the same machine. It binds only to IPv4 loopback and uses TLS 1.3. Provision a dedicated test certificate valid for the loopback address and configure clients to trust its test CA. Use a separate, unprivileged process without production configuration or access to the ledger, worker sockets, signing keys or operational tokens.

Give each client a unique random test token beginning with `gtest_` followed by 32 random bytes encoded as hex. Keep it in the test client's secret store. Use the lowercase SHA-256 hex digest of the entire ASCII token including the prefix in the gateway configuration. Set an absolute Unix expiry in seconds, at most one hour from startup. Use a unique label per client, independent of vendor. The following template requires replacing both placeholders, including the expired zero timestamp.

```json
{
  "tls_cert": "/path/to/test.crt",
  "tls_key": "/path/to/test.key",
  "port": 8087,
  "clients": [
    {
      "principal": "test-client-01",
      "role": "test_proposer",
      "test_token_sha256": "<64 lowercase hexadecimal characters>",
      "expires_at": 0
    }
  ]
}
```

```sh
gatedagent-gateway --test-config lab.json --check
gatedagent-gateway --test-config lab.json
```

Send the same MCP requests as individual authenticated JSON POSTs to `https://127.0.0.1:8087/mcp` using the test bearer token. The server assigns the principal from the configuration. Observe events on the gateway's stderr. Stop the gateway to revoke all access immediately and discard the test credentials. Expired entries must be removed or replaced before restarting.

The regular gateway reserves the `gtest_` token prefix and rejects client records with `role` or `test_token_sha256`. Before an upgrade, check for any legacy client metadata using these names and rotate conflicting regular tokens. Never copy a test identity into a regular gateway. Run `gatedagent-gateway --config gateway.json --check` on the existing deployment before restarting it.
