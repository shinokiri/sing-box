# Android dialing in this fork

## inet4_bind_address and inet6_bind_address

A literal address selects a fixed source. With a CIDR prefix, such as
`192.0.2.0/24` or `2001:db8::/64`, sing-box selects a matching local address.
A missing match causes a dial error. A deferred TCP Fast Open (TFO) connection
checks the prefix again when preparing the first payload. Once prepared, the
source address, Android network and TFO choice stay together for that socket.

## tcp_fast_open

When enabled, TFO follows the selected Android network. Known non-cellular
networks use the configured behavior. Cellular networks use ordinary TCP by
default, with an [opt-in Snell exception](../outbound/snell.md#cellular_tfo_compat).
Unclassified networks, custom routing marks and network namespaces use ordinary
TCP. An explicit `false` keeps TFO disabled.

Network events update an immutable policy snapshot. The cached selection
avoids interface enumeration on each connection. Connections started before
Android delivers a change notification can briefly use the preceding policy.
