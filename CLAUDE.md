# tls-client

Go HTTP client that imitates the TLS, HTTP/2 and HTTP/3 fingerprints of real browsers and apps. Module
`github.com/bogdanfinn/tls-client`, default branch `master`, tags `vX.Y.Z`.

Built on `github.com/bogdanfinn/utls`, `fhttp`, `quic-go-utls` and `websocket`. A change in one of them only reaches
this repo after a release there and a version bump in `go.mod`. For local work across repos, uncomment the
`replace` directives at the bottom of `go.mod`; comment them out again before a release. The root `go.mod` never
ships an active `replace`. Exception: `cffi_dist/go.mod` keeps `replace github.com/bogdanfinn/tls-client => ..`
active, so the shared library is always built from the same checkout. After every change to the root `go.mod`
(version bumps, new dependencies), run `go mod tidy` in `cffi_dist` too; CI builds it with `-mod=readonly` and
fails otherwise.

## Layout

- Root package: `client.go` (`HttpClient` interface), `client_options.go` (`With…` options), `roundtripper.go`,
  `connect.go`, `racer.go` (protocol racing HTTP/2 vs HTTP/3), `websocket.go`, `jar.go` (cookie jar), `pinner.go`
  (certificate pinning), `ja3.go` (JA3 string to ClientHello spec), `socks5_udp.go` (HTTP/3 over SOCKS5)
- `profiles/`: client profiles. `internal_*` are maintained by the project, `contributed_*` come from the
  community. `profiles.DefaultClientProfile` is the default.
- `bandwidth/`: bandwidth tracking of connections
- `trust_anchors/`: trust anchor data used by the ClientHello
- `tests/`: integration tests as separate package `tests`. Most hit real remote endpoints and need network
  access; some need the env var `SOCKS_5_PROXY` (required by `mise.toml`, value in `mise.local.toml`)
- `example/`: runnable examples, one folder per topic
- `cffi_src/`: shared code for the shared library and for `tls-client-api`: JSON types (`types.go`), client
  creation from a request payload (`factory.go`), websocket and bandwidth handling
- `cffi_dist/`: own Go module, built with `-buildmode=c-shared` via `build.sh <version>`; exports in `main.go`
  (`request`, `getCookiesFromSession`, `addCookiesToSession`, `destroySession`, `destroyAll`, `freeMemory`,
  `ws*`). Examples for Node, Python, TypeScript and C#. `build.sh` was written on macOS and needs cross compilers
  and the Docker images from `Dockerfile.*.compile`.

## Commands

- Build and vet: `go build ./... && go vet ./...`
- Offline tests in the root package: `go test . -run <Test>`
- Integration tests: `go test ./tests -run <Test>` (network, partly `SOCKS_5_PROXY`)
- CI (`.github/workflows/test.yml`) runs `go test ./...` on push and pull request.

## Rules

- New behaviour is an option in `client_options.go`; changing the default behaviour needs a good reason.
- New options are usually exposed in `cffi_src/types.go` and `cffi_src/factory.go` as well, which affects the
  shared library and `tls-client-api`.
- The exported Go API and the JSON contract in `cffi_src/types.go` are used by many downstream projects; keep them
  backwards compatible.
- Profiles are captured from the real browser or app; check a changed profile against a fingerprint echo service.
- User-facing changes need a matching update in the documentation repo `tls-client-docs`.
