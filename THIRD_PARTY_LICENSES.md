# Third-party licenses

terminal-bridge is MIT licensed (see [LICENSE](LICENSE)). This file lists the code in this repository that comes from other projects, with the license it's under.

## Copied code

Code copied or adapted from another project keeps that project's copyright and license notice in a comment at the top of the file. Each file is listed here, with the project, the commit it came from and its license.

| File | From | Commit | License |
| --- | --- | --- | --- |

## Go modules

The release binaries and the image include the Go modules in [go.mod](go.mod). Each module's license is in its own source, which `go mod download` fetches. A module added to `go.mod` is listed here with its license.

| Module | License |
| --- | --- |
| [github.com/coder/websocket](https://pkg.go.dev/github.com/coder/websocket) | ISC |
| [golang.org/x/crypto](https://pkg.go.dev/golang.org/x/crypto) | BSD-3-Clause |
| [golang.org/x/sys](https://pkg.go.dev/golang.org/x/sys) | BSD-3-Clause |
