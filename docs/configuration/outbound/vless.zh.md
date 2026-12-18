# VLESS 在本分支的扩展字段

## udp_flow

启用实验性的 sing-tun UDP Flow 适配器。它会让每个 UDP 五元组分别执行 PreMatch、解析与 DNAT，并在条件允许时让同一 selector 复用一条 XUDP 连接。

要求 `packet_encoding` 为 `xudp`（默认值），且目前不能与出站 `multiplex` 同时启用。Fake-IP UDP 流量在路由到该出站前必须先经过 `resolve` 路由动作。

[本分支的拨号选项](../shared/dial.zh.md)
