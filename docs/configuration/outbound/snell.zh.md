# Snell 在本分支的扩展字段

## udp_flow

启用实验性的 sing-tun UDP Flow 适配器。它会让每个 UDP 五元组分别解析并执行 DNAT，并在条件允许时让同一 selector 复用一条 Snell UDP packet connection。Fake-IP UDP 流量在路由到该出站前必须先经过 `resolve` 路由动作。

## hello_framing

仅适用于 Snell v6 的 `default` 模式。该项使用私有 Hello 封装，需要配套的接收端解码器。原版 Snell 服务端无法直接接收，封装本身不提供 TLS。

## cellular_tfo_compat

默认关闭。启用前须部署并验证[配套中转适配器](../../../contrib/snell-tfo-compat/README.md)，同时启用 `hello_framing` 和 `tcp_fast_open`。仅支持直连中转的 Snell v6 节点，不支持 `detour`。

只有 Android 选定蜂窝网络时才标记首个 Hello。首包和套接字使用同一个网络选择。Wi-Fi 按配置使用原生 TFO，未识别的网络使用普通 TCP。已建立的连接、会话复用和其他平台的策略保持原样。

中转仅调整带标记连接的 SYN-ACK 确认号。客户端会补发一次首段，由接收端 TCP 去重。这会增加少量流量，可能影响拥塞窗口的使用，效果取决于实际网络。

[本分支的拨号选项](../shared/dial.zh.md)
