# Local sing-mux patch

sing-box v1.15.0-beta.5 pins `github.com/sagernet/sing-mux` at **v0.3.10-0.20261223024355-29cb9368ad34**.
Local changes cover the HTTP/2 client and server lifecycle and their regression tests.

The VLESS TCP multiplex / UDP flow coexistence regression exposed a race
between `httpClientConn.setup`, `Read`, and `Close`. `Read` now waits for response
publication; `Close` serializes with setup, unblocks a pending reader, and
disposes of a response body that arrives after closure. No protocol changes.

The CI coexistence test also caught concurrent explicit/session-reader closes
of the HTTP/2 server session panicking on its `done` channel. `sync.Once` now
closes that channel and the transport together, returning the same result to
all callers. Closing also releases an HTTP handler whose stream has not yet
been accepted, instead of leaving it blocked on the inbound channel.
`h2mux_test.go` covers concurrent closes and an unaccepted stream.

Upstream now closes the server's `done` channel once and releases an unaccepted
stream. The fork additionally closes the underlying connection once and shares
its result across callers. The response publication fix remains local, and
upstream's new protocol input validation is retained unchanged. The local
module replacement lets regular Go, gomobile, and CI builds use the same fix
without modifying the module cache or adding build-time patch commands.
The separate `test/` module repeats the replacement because Go does not inherit
replacement directives from dependencies.
CI checks both modules' required versions against `UPSTREAM_VERSION`, so an
upstream dependency update requires rebasing this patch before publishing.
Remove the replacement and this directory when an upstream release includes
the fix, keeping the regressions in `protocol/vless`.

Alpha.10's test module pins the earlier `0257b84c582a` snapshot while the core
requires `caf09fe32475`. Their difference is limited to the protocol input checks
and HTTP/2 server-close fixes described above. After reviewing those changes,
both fork modules use the core version. Automatic synchronization still rejects
new, unreviewed disagreements between upstream's core and test module pins.

Alpha.14 also serializes HTTP/2 response setup with close. The fork wakes a
pending reader immediately on close and disposes of a later response body.

Beta.5 separates client and server connections. A client close also cancels
its context, so close listeners and pending reads both unblock even if the
response has yet to arrive.
