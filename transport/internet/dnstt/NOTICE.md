# DNSTT transport — provenance

The wire code in this directory (DNS name encoding, TXT downstream,
Noise_NK handshake, KCP/smux framing, packet queues) is adapted from the
public DNSTT library:

- Upstream: https://www.bamsoftware.com/git/dnstt.git (also mirrored on
  GitHub), licence GPL-3.0.
- Ported verbatim from the mihomo fork's `transport/dnstt/` (TaptapClash
  v1.0.12 behaviour), changing only the package path (it now lives under
  `protocol/slowdns/dnstt/` in this sing-box fork). No logic was changed.

DNSTT alone forwards every stream to ONE fixed TCP port on the server.
Arbitrary destinations therefore require an inner protocol on each
stream: SOCKS5 handshake (default), SSH (inner mode "ssh"), or nothing
(inner mode "fixed", stream goes straight to the server's fixed port).
UDP is NOT native to DNSTT: for inner "ssh" only, UDP is carried with
the open BadVPN udpgw framing over an SSH channel to the server's udpgw
daemon (default 127.0.0.1:7300 on the server, field "udpgw-addr").
For inner "socks"/"fixed" ListenPacket returns a clear error: there is
no spec'd UDP-over-TCP endpoint there.

## fix12 — 1FTunnel alignment (Taptap56/v2rayNG v7-fix12)

The DoH/DoT transports (`http.go`, `tls.go`) are ported from the
same upstream dnstt-client (`dnstt-client/http.go`,
`dnstt-client/tls.go`, GPL-3.0): same POST of
application/dns-message, same 429/Retry-After backoff, same
length-prefixed DoT framing and redial loop. Adapted: package
`dnstt`, log lines dropped, and Close now stops the loops (upstream
runs them until process exit; the fork opens and closes transports
per session attempt).

Three behaviours come from 1FTunnel v0.7.23 (decompiled with the
user's explicit permission, 2026-12-02) and are NOT in stock dnstt
(verified absent from both the 2022 mirror and current
v1.20260501.0), so their exact engine semantics are unverified and
the fork documents its chosen equivalent in code:

- Multi-resolver: 1FTunnel "auto" passes every device DNS at once
  (`-udp dns1,dns2,...`). The fork fans each query out to all
  configured UDP resolvers and takes the first response
  (`multiresolver.go`); duplicates are deduped by KCP.
- Reply timeout: 1FTunnel passes `-reply-timeout 8s` for UDP +
  AAAA/SVCB/HTTPS. The fork bounds the Noise-handshake wait to 8 s
  for those cases (and for every AUTO-probe attempt); the handshake
  is the only place a reply wait is bounded here.
- AUTO record type: 1FTunnel tries types in order (f6271d typed,
  f6272e auto) and remembers the working type per config for 10
  minutes. The fork probes the same ladders restricted to the
  carriers it can send and decode (TXT/NULL/SVCB/HTTPS);
  NS/CNAME/MX/SRV/A/AAAA are not probed (no downstream decoder;
  the AutoSC server's RDATA encoding for them is unverified).

