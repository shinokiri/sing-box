# Snell options in this fork

## udp_flow

Enable the experimental sing-tun UDP flow adapter. Each UDP five-tuple is independently resolved and DNATed, while selectors reuse one Snell UDP packet connection whenever possible. A `resolve` route action must run before routing Fake-IP UDP traffic to this outbound.

## hello_framing

Private Hello carrier for version 6 in `default` mode. Requires the paired
Hello decoder at the receiver. This is not TLS and is not supported by an
unmodified official Snell server.

## cellular_tfo_compat

Enable the paired relay's SYN-ACK compatibility on Android cellular networks.
Requires version 6, `hello_framing`, `tcp_fast_open`, and a direct outbound
(no `detour`). Disabled by default. Install and verify the
[relay adapter](../../../contrib/snell-tfo-compat/README.md) before enabling it.

The first Hello marks the compatibility request only when the selected Android
NetworkHandle is cellular. Framing and socket binding use the same immutable
network selection. Wi-Fi retains native TFO; an unknown network keeps the
ordinary TCP fallback. Non-Android platforms retain their existing TFO policy.
The setting does not change established connections or Snell session reuse.

The relay changes only the marked connection's SYN-ACK acknowledgment. The
client resends the SYN prefix as ordinary data, which the receiver's TCP stack
deduplicates. This adds a small bandwidth cost and may affect congestion-window
use; it is not a promise of zero overhead or universal carrier compatibility.

[Dial options in this fork](../shared/dial.md)
