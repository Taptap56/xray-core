# NOTICE — vendored MasterDnsVPN client

`proxy/masterdns/internal/` is a vendored copy of the client-side
packages of **MasterDnsVPN** by Amin Mahmoudi (MasterkinG32),
<https://github.com/masterking32/MasterDnsVPN>, at commit `7198b45b`
("Bump github.com/klauspost/compress (#219)"), used under the MIT
License. The original license text is in `proxy/masterdns/LICENSE`
(Copyright (c) 2026 Amin Mahmoudi).

Only the import closure of `internal/client` + `internal/config` +
`internal/security` + `internal/logger` was copied (17 packages:
arq, basecodec, client, client/handlers, compression, config,
dnscache, dnsparser, enums, fragmentstore, logger, mlq, netutil,
security, sockprotect, version, vpnproto). Server-only / cmd-only
packages (domainmatcher, inflight, runtimepath, socksproto,
udpserver, and the server/cmd trees) were not copied. Note
`internal/config` also carries the server config types because the
client and server config share one package upstream.

Upstream test files that import (or use mock-server helpers from)
non-copied server-only packages were dropped:
`internal/client/fast_start_test.go`,
`internal/client/micro_burst_test.go`,
`internal/client/resolver_manager_acceptance_test.go`,
`internal/client/empirical_challenge_test.go`,
`internal/client/ranked_persistence_test.go`,
`internal/client/resolver_review_regression_test.go` (three small
test helpers used by remaining tests — `createTestFastStartClient`,
`candidateSnapshotForTest`, `admitPoolTestBatch` — were moved
verbatim into `test_helpers_test.go`).

## Changes relative to upstream (all marked `TAPTAP-FORK` in code)

1. Import path rewrite: `masterdnsvpn-go/internal/X` →
   `github.com/xtls/xray-core/proxy/masterdns/internal/X`.
2. `internal/config/client.go`: added
   `FinalizeClientConfigWithResolvers(cfg, resolverLines)` plus an
   unexported `resolversPreset` field, so an in-process embedder can
   finalize a client config with resolver endpoints supplied in
   memory instead of reading `client_resolvers.txt`. The file-based
   loaders are unchanged.
3. `internal/client/client.go` + `internal/client/async_runtime.go`:
   added `Client.SocksAddr()` (backed by an `atomic.Value` field)
   publishing the SOCKS5 listener's actual address once the async
   runtime starts it, and clearing it when the runtime stops. This
   lets the embedder use `ListenPort: 0` (ephemeral loopback port)
   instead of a fixed port. Listener behaviour is otherwise
   unchanged.

4. `internal/logger/logger.go`: added `SetConsoleWriter` so the
   embedder can redirect client log lines into the xray log instead
   of stdout (invisible inside an Android app); colours are disabled
   when a writer is set. Log content/format unchanged.

5. `internal/dnsparser/transport.go` (fix24, extended fix26):
   SVCB/HTTPS (1F/1FT2) transport — tunnel payload in SvcParam
   key `0xff00`. Since fix26 the whole raw frame rides in one RR
   / one SvcParam with no 255-byte TXT chunking (base64 whole
   when base-encoded); old multi-RR chunked answers still
   assemble, and TXT answers keep the upstream chunking. The
   identical change (modulo import path) is in the server tree
   `~/workspace/build/masterdnsvpn-1ft2`.
6. `internal/client/ping_manager.go` (fix26): ping/pull burst —
   while non-ping/non-pong traffic is <500ms old, pings go out
   every 30ms (never slower than the aggressive interval);
   `lastPingSentAt` is stamped when the ping is queued, the loop
   timer wakes when the next ping is due (10ms floor, 1s cap),
   and wake throttling is 20ms (was 100ms).
7. `internal/client/balancer.go` (fix26): single-target stream
   pull packets (data/resend/ACK/NACK) select the stream's
   sticky preferred resolver instead of dynamic balancing;
   multi-target selection keeps the upstream data-like gate.

8. `internal/config/client.go` (fix27, from Claude's patched
   source): upstream client defaults for ARQ data NACK are
   0.05s initial delay / 0.4s repeat (was 0.1/1.0), matching
   the embedded handler's tuning defaults; the handler still
   overrides nackdelay to 0.03. Server tree default
   `ARQ_DATA_NACK_REPEAT_SECONDS` is 0.3.

Everything else — `proxy/masterdns/masterdns.go`, `udp.go`,
`cmd/udprelay/` (server-side UDP-over-TCP relay, original fork code),
`config.proto`, `infra/conf/masterdns.go` — is original xray-core
fork code, not part of MasterDnsVPN.

Six upstream tests were removed from the vendored copies because they
fail identically in the unmodified MasterDnsVPN tree in this
environment (UDP mock exchange / session-init i/o timeouts):
`TestExchangeUDPQueryWithConn{ReturnsMatchingResponseAfterMismatches,
FailsAfterTooManyMismatches,DrainsStaleResponsesBeforeSending}` in
`tunnel_runtime_test.go` (file dropped, it held only those) and
`TestInitializeSessionRequest{AfterResetReadsRequestedReplyMode,
RacersDoNotRaceWithAppliedAnswer}`,
`TestLateSessionInitRacerDoesNotRaceWithClientPolicySync` in
`session_init_test.go`.
