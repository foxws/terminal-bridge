---
name: terminal-contract
description: The contract between the bridge, foxws/laravel-terminal and the browser - the ticket token and its claims, the WebSocket frames, and the signed callback when a session ends. Use when verifying tokens, reading claims, changing frames or close codes, sending the callback, or checking a change against what Laravel and Pods expect.
---

# The terminal contract

Laravel ([foxws/laravel-terminal](https://github.com/foxws/laravel-terminal)) authorizes a user, logs the session in `terminal_sessions` and signs a ticket. The browser opens a WebSocket to the bridge with the ticket's token. The bridge verifies it, opens an SSH session with a PTY, streams it, and reports to Laravel when it ends. The bridge has no database, and nothing in a token is trusted until its signature is.

The token and the callback are defined by laravel-terminal (`src/Terminal.php`, README "The bridge contract", tests in `tests/Feature`). Change the two together: a change to either side updates the other, its tests and this skill.

## Where the bridge implements it

| Part | Code | Tested by |
|---|---|---|
| The token, its claims and the `jti` once only | `internal/token` (`Verify`, `Seen`) | `testdata/laravel-terminal.token` |
| Running a command, the PTY, the reasons and exit code | `internal/session` (`Dial`, `Command`, `Run`) | `internal/sshtest`, with `sh`, `bash`, `fish` and `zsh` as the login shell |
| The frames, the refusals before the upgrade, shutdown | `internal/server` | The bridge on `httptest` with a `coder/websocket` client and `internal/sshtest` |
| The callback | `internal/callback` | |

`testdata/laravel-terminal.token` isn't copied from laravel-terminal: its `IssueTicketTest` decodes the token rather than asserting a literal one. The fixture is built the way `Terminal::issue` builds a token (claim order, `JSON_UNESCAPED_SLASHES`, unpadded base64url, lower-case hex HMAC), with the test's secret and time, and signed with `openssl`. So a change on the Laravel side doesn't fail here yet. When laravel-terminal's test pins the ULID and user and asserts the exact token, copy it in.

## The token

`GET /?token=TOKEN`, upgraded to a WebSocket, on any path but `/healthz`, so a proxy may forward `/terminal` with or without its prefix. The token is:

```
base64url(claims) "." hex(hmac_sha256(secret, base64url(claims)))
```

- base64url without padding. The MAC is lower-case hex, over the base64url text, not the decoded JSON.
- Compare MACs with `hmac.Equal`, before decoding the claims.
- `secret` is the same `TERMINAL_SECRET` as Laravel's, at least 32 bytes.

Claims (JSON):

| Claim | Type | Check |
|---|---|---|
| `v` | int | Must be `1`. Refuse any other version. |
| `jti` | string (ULID) | The session's ID. Accept each once: remember it until `exp`, in memory. |
| `sub` | string | The user's ID. Counts towards the sessions per user. |
| `iat`, `exp` | int (Unix seconds) | Refuse after `exp`, with at most a few seconds of clock skew. |
| `target.host`, `target.port`, `target.user` | string, int, string | Where to SSH to. |
| `target.host_key` | string | The host's public key in `authorized_keys` format (`ssh-ed25519 AAAA…`). The only key the bridge accepts: `ssh.FixedHostKey`, never `InsecureIgnoreHostKey`. |
| `target.command` | list of strings | Empty: start the login shell (`session.Shell()`). Otherwise run it, see below. |
| `idle_timeout`, `max_duration` | int (seconds) | Close after that long without input or output, and after `max_duration` in any case. |
| `callback` | string (URL) | Where to report the end of the session. Signed with the rest, so trusted. |

A refused token is answered before the upgrade: 401 for a bad, expired or reused token, 403 for an origin that isn't allowed, 429 for too many sessions, and 503 once the bridge is shutting down. The body says which, and the bridge logs `jti` (never the token). A token refused with 429 or 503 isn't spent.

## Running a command

sshd hands a command to the user's login shell, which may be fish or zsh. Pods sends commands the same way for that reason (`SshHostRunner::RemoteWrapper`): quote each argument for POSIX sh, join them with spaces, base64 the result, and run

```
sh -c 'eval "$(printf %s "$1" | base64 -d)"' pods BASE64
```

Every common shell parses that wrapper the same way. Request the PTY (`xterm-256color`, the size from the first resize or 80x24) before `Start`.

## Frames

| Direction | Frame | Content |
|---|---|---|
| browser → bridge | binary | Keystrokes, written to the session's stdin as they are. |
| browser → bridge | text | JSON control: `{"type":"resize","cols":120,"rows":40}`. Ignore unknown types. |
| bridge → browser | binary | The PTY's output (stdout; stderr is the same stream with a PTY). |
| bridge → browser | text | JSON control: `{"type":"exit","reason":"exited","exit_code":0}`, once, just before the bridge closes the WebSocket. |

- Send a resize first: the bridge waits up to a second for it, and opens the PTY at 80x24 otherwise. Sizes outside 1–1000 are ignored.
- A message is at most 64 KiB; a bigger one closes the WebSocket (1009) and ends the session as `disconnected`. Split large pastes.
- After `exit`, the WebSocket closes with 1000 and the reason. Without an `exit` message, the session ended because the browser went away.
- `exit_code` is `null` when there is none (a timeout, an error, a signal).

The browser glues xterm.js to these frames itself: `term.onData` sends a binary frame (UTF-8), and `term.onResize` sends a resize. `@xterm/addon-attach` sends keystrokes as text frames, so it doesn't fit.

## The callback

When a session ends, for any reason, POST to `callback`:

```
Content-Type: application/json
X-Terminal-Signature: hex(hmac_sha256(secret, jti + "." + body))

{"reason":"exited","exit_code":0}
```

- `reason` is one of `exited`, `disconnected` (the browser went away), `idle_timeout`, `max_duration`, `error`. `exit_code` is the remote exit status, or `null` when there is none.
- Laravel answers 204, and keeps the first report, so retry on a network error or a 5xx with backoff (a few times, within a minute), and stop on any 4xx.
- The callback must not hold up closing the SSH session or the WebSocket.
