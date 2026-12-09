# terminal-bridge

terminal-bridge runs browser terminals for [foxws/laravel-terminal](https://github.com/foxws/laravel-terminal), and so for [Pods](https://github.com/foxws/pods): a shell on a host, or in a container with `podman exec -it`. Laravel authorizes the user, logs the session and signs a short-lived ticket. The browser opens a WebSocket here with it, and the bridge opens an SSH session with a PTY and streams it. Laravel never holds a terminal open, because Octane workers shouldn't.

The contract (the token, the frames and the callback) is in the `terminal-contract` skill. Read it before changing any of them.

## Layout

- `cmd/terminal-bridge`: `main`, which reads the configuration and starts the server.
- `internal/token`: verifies a token and decodes its claims, and remembers the `jti`s it has seen.
- `internal/server`: the HTTP server, the origin check, the limits and the WebSocket upgrade.
- `internal/session`: the SSH connection and its PTY, copying between it and the WebSocket, resizing, and the timeouts.
- `internal/callback`: reports the end of a session to Laravel, signed, with retries.
- `deploy/terminal-bridge.container`: the Quadlet unit Pods and laravel-terminal start from.
- `stubs/devcontainer`: the development container, copied to `.devcontainer/` (ignored) to use it.
- `Containerfile`: the image, a static binary on a minimal base, as a non-root user.

## Configuration

From the environment, read once at start:

| Variable | Default | Meaning |
|---|---|---|
| `TERMINAL_SECRET` | (required) | The same secret as Laravel's, at least 32 bytes. |
| `TERMINAL_SECRET_FILE` | | Read the secret from this file instead, for a Podman secret. |
| `TERMINAL_SSH_KEY_FILE` | `/run/secrets/terminal-ssh-key` | The private key the bridge signs in with. |
| `TERMINAL_LISTEN` | `:8080` | Where to listen. |
| `TERMINAL_ALLOWED_ORIGINS` | (required) | Comma-separated origins the browser may connect from, such as `https://pods.example.com`. |
| `TERMINAL_MAX_SESSIONS` | `20` | Sessions at once, in all. |
| `TERMINAL_MAX_SESSIONS_PER_USER` | `3` | Sessions at once, per `sub`. |

`/healthz` answers 200 for the container's health check.

## Go

- Build without cgo (`CGO_ENABLED=0`), so the binary is static. Releases set the version with `-ldflags "-X main.version=…"`.
- Prefer well-maintained modules over code of our own: `golang.org/x/crypto/ssh` for SSH and `github.com/coder/websocket` for WebSockets. A module added to `go.mod` is listed in `THIRD_PARTY_LICENSES.md` with its license.
- Use the standard library for the rest: `log/slog` for logs (JSON), `net/http`, `crypto/hmac`, `context` for every timeout and shutdown.
- Shut down on SIGTERM: stop accepting, close every session with reason `error` and send its callback, within systemd's stop timeout.
- **Checks:** `gofmt`, `go vet`, golangci-lint (`.golangci.yml`), `govulncheck` and `go test -race ./...` all run in CI.
- **Tests** run the real thing in the process: an SSH server from `golang.org/x/crypto/ssh` with a PTY handler, the bridge on `httptest`, and a `coder/websocket` client. Cover the refusals as well as a session: a bad MAC, an expired or reused token, a wrong origin, the wrong host key, too many sessions, the idle timeout, resizing, and the callback's signature and retries.

## Security

Everything a browser sends is untrusted, and so is a token until its MAC checks out.

- Verify the MAC with `hmac.Equal` before anything reads the claims. Then check `v`, `exp` and the `jti` (once only).
- Check `Origin` against `TERMINAL_ALLOWED_ORIGINS` exactly, and refuse a connection without one.
- Pin the host key from the token. Never `ssh.InsecureIgnoreHostKey`.
- Never log a token, a secret, a key or what goes through a terminal. Log the `jti`, `sub`, target host, reason and duration.
- Limit a WebSocket message's size, and the number of sessions, in all and per user.
- Run as a non-root user, with the key and the secret as Podman secrets, read-only.

## Git

Conventional commits, as in lpod: `feat: …`, `fix: …`, `chore(deps): …`. Tags are `v*`, and a tag with a `-` is a pre-release.
