# terminal-bridge

Browser terminals over SSH for [foxws/laravel-terminal](https://github.com/foxws/laravel-terminal): a WebSocket in, an SSH PTY out.

Laravel authorizes the user, logs the session and signs a short-lived, single-use ticket. The browser opens a WebSocket to the bridge with it, and the bridge opens a shell on the host, or in a container with `podman exec -it`, and streams it. When the session ends, the bridge reports why to Laravel. The bridge has no database and trusts nothing in a ticket until its signature checks out.

> This is being built. See [#1](https://github.com/foxws/terminal-bridge/issues/1) for the plan, and the [contract](.claude/skills/terminal-contract/SKILL.md) for the token, the frames and the callback.

## Development

The [development container](stubs/devcontainer) has Go, golangci-lint and gh. Copy it to `.devcontainer/`, which Git ignores, so you can uncomment the mounts you want without committing them, and open the repository in it:

```bash
cp -r stubs/devcontainer .devcontainer
```

Then:

```bash
go test -race ./...
CGO_ENABLED=0 go build -trimpath -o dist/terminal-bridge ./cmd/terminal-bridge
```

## License

MIT, see [LICENSE](LICENSE). The Go modules the binary includes are listed in [THIRD_PARTY_LICENSES.md](THIRD_PARTY_LICENSES.md).
