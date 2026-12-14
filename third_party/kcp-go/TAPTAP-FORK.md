# Taptap fork of xtaci/kcp-go v5.6.21

Vendored unchanged from the module cache except one addition, after
Tomato Tunnel's kcp-go fork (dudul19/luci-app-tomato-tunnel):

- `KCP.noEarlyRetrans` + `UDPSession.SetEarlyRetransmit(bool)`:
  early retransmit can be switched off. It resends a segment as soon
  as a later one is acknowledged while no new segments were sent; on
  paths that reorder packets (several DNS source ports/sockets) that
  resends segments that were not lost. Default on = stock behaviour.

Wired via `replace github.com/xtaci/kcp-go/v5 => ./third_party/kcp-go`
in this repo's go.mod (local builds/tests) and in AndroidLibXrayLite's
go.mod (the APK core build; replace directives of dependencies are
ignored, so both places need it, with identical vendored copies).
