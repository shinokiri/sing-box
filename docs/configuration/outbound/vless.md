# VLESS options in this fork

## udp_flow

Enable the experimental sing-tun UDP flow adapter. This makes each UDP five-tuple run through PreMatch/resolve/DNAT independently while reusing one XUDP connection per selector when possible.

Requires `packet_encoding` to be `xudp` (the default) and cannot currently be combined with outbound `multiplex`. A `resolve` route action must run before routing Fake-IP UDP traffic to this outbound.

[Dial options in this fork](../shared/dial.md)
