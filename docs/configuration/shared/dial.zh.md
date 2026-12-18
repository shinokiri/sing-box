# 本分支的 Android 拨号选项

## inet4_bind_address 和 inet6_bind_address

填写单个 IP 时使用固定源地址。填写 CIDR 网段（如 `192.0.2.0/24` 或 `2001:db8::/64`）时，从本机选择匹配的地址。没有匹配地址时拨号会报错。延迟建连的 TCP Fast Open（TFO）会在准备首包时重新检查网段。首包准备好后，该套接字的源地址、Android 网络和 TFO 选择会一起固定。

## tcp_fast_open

启用后，TFO 跟随选定的 Android 网络。已识别的非蜂窝网络按节点配置使用 TFO。蜂窝网络默认使用普通 TCP，可按需启用 [Snell 专用兼容选项](../outbound/snell.zh.md#cellular_tfo_compat)。未识别的网络、自定义路由标记或网络命名空间使用普通 TCP。显式关闭的 TFO 不会自动开启。

切网事件更新只读策略，缓存的网络选择避免逐连接枚举接口。系统通知送达前开始的连接可能短暂使用前一个网络的策略。
