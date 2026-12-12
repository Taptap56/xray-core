# NOTICE

`proxy/taptapdns/internal/...` is the TaptapDNS client engine,
vendored from our standalone `taptapdns` module (2026-12-12) with
import paths rewritten to
`github.com/xtls/xray-core/proxy/taptapdns/internal/...`. The
server half is not vendored; it runs on the VPS behind the DNS
demux (zone `mdns.*`).

TaptapDNS is built on ideas and adapted code from MasterDnsVPN
(https://github.com/masterking32/MasterDnsVPN, MIT License, see
LICENSE in this directory):

- `internal/basecodec/lowerbase36.go` — lower-base36 label encoding,
  copied from MasterDnsVPN with its header retained.
- `internal/crypto` — encryption method set (NONE/XOR/ChaCha20/
  AES-128/192/256-GCM), key derivation, and the multi-method
  trial-decryption approach, adapted from MasterDnsVPN's
  `internal/security` (including our fork's multi-method extension).
- `internal/dnsx` — DNS query/response construction and the
  SVCB/HTTPS (1F/1FT2) SvcParam 0xff00 transport, adapted from
  MasterDnsVPN's `internal/dnsparser` (including our fork's 1F/1FT2
  transport).

The reliability layer is KCP + smux + FEC from
github.com/xtaci/kcp-go (v5.6.21) and github.com/xtaci/smux
(v1.5.34), the same versions the DNSTT transport already uses.
No FluxDNS code is used; only the public design lessons (FEC,
worker count, long-poll).

Delta from the standalone client: `Session.DialUDP` was added in
`internal/client/client.go` so the outbound handler can open a
server-side SOCKS5 UDP ASSOCIATE directly (upstream exposes UDP
only through its local SOCKS5 listener). Everything else is
byte-identical apart from import paths.

This outbound replaces `proxy/masterdns` (the vendored
MasterDnsVPN client) in full: protocol id `taptapdns` instead of
`masterdns`, same JSON settings fields minus `relay` (general UDP
now uses the server's native SOCKS5 UDP ASSOCIATE, no relay).
