"""Follow published testing releases while preserving local patches and release gates."""

import json
import os
from pathlib import Path
import subprocess
import sys

from udpflow_release import CLIENT, MANIFEST, UPSTREAM, api, git, output, properties
import udpflow_testing_sync as sync

BRANCH = "udpflow-testing"


def snapshot():
    source = json.loads(MANIFEST.read_text())
    return source, sync.validate_source(source)


def plan():
    current, _ = snapshot()
    event = os.environ["GITHUB_EVENT_NAME"]
    if event == "pull_request":
        output(build=False, publish=False, source=json.dumps(current), reason="pull-request")
        return
    if event == "workflow_dispatch" and os.environ["GITHUB_REF"] != f"refs/heads/{BRANCH}":
        # Maintainers can validate a pinned branch if PR event delivery is delayed.
        # Keep publication and automatic upstream selection exclusive to BRANCH.
        output(build=True, publish=False, source=json.dumps(current), reason="manual-branch-validation")
        return
    if os.environ["GITHUB_REF"] != f"refs/heads/{BRANCH}":
        raise ValueError("Testing snapshots must be published from udpflow-testing")
    auto_sync = event == "schedule" or os.environ.get("SYNC_UPSTREAM") == "true"
    source = sync.select_source(current) if auto_sync else current
    version = sync.validate_source(source)
    if not auto_sync:
        recorded = api(f"repos/{UPSTREAM}/commits/{source['upstream_commit']}")
        if recorded["sha"] != source["upstream_commit"]:
            raise ValueError("Upstream did not return the pinned commit")
    release = api(f"repos/{os.environ['GITHUB_REPOSITORY']}/releases/tags/v{version}", missing_ok=True)
    published = release is not None and not release["draft"]
    if published and not release["prerelease"]:
        raise ValueError("Testing release must be marked as a prerelease")
    if published and source != current:
        raise ValueError("A newer fork release is already public but its source manifest is not adopted; reconcile the branch before publishing")
    build = not published or (event == "workflow_dispatch" and os.environ.get("FORCE_BUILD") == "true")
    reason = "new-upstream-release" if source != current else "unpublished-fork-revision" if not published else "verify-current-source" if build else "already-published"
    output(build=build, publish=not published, source=json.dumps(source), reason=reason)
    print(f"{reason}: {version}")
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as stream:
            stream.write(f"Testing update: **{reason}** — `{version}`\n\nCore: `{source['upstream_commit']}`; Android: `{source['android_client_commit']}`.\n")


def prepare():
    current, _ = snapshot()
    source = json.loads(os.environ["TESTING_SOURCE"]) if os.environ.get("TESTING_SOURCE") else current
    version = sync.validate_source(source)
    base = git("rev-parse", "HEAD")
    git("diff", "--quiet")
    git("diff", "--cached", "--quiet")
    git("fetch", "--no-tags", f"https://github.com/{UPSTREAM}.git", source["upstream_commit"])
    if git("rev-parse", "FETCH_HEAD^{commit}") != source["upstream_commit"]:
        raise ValueError("Fetched a different upstream commit")
    git("merge-base", "--is-ancestor", current["upstream_commit"], base)
    if source != current:
        # Recheck the release tag after planning, before merging any source.
        git("fetch", "--no-tags", f"https://github.com/{UPSTREAM}.git", f"refs/tags/v{source['upstream_version']}")
        if git("rev-parse", "FETCH_HEAD^{commit}") != source["upstream_commit"]:
            raise ValueError("Upstream release tag changed after planning")
    git("submodule", "update", "--init", "--recursive", str(CLIENT))
    commit = sync.synchronize(current, source, base) if source != current else base
    if git("rev-parse", "HEAD", cwd=CLIENT) != source["android_client_commit"]:
        raise ValueError("Android client does not match the reviewed pin")
    props = properties(CLIENT / "version.properties")
    if props["VERSION_NAME"] != source["upstream_version"]:
        raise ValueError("Android client does not match the upstream development version")
    git("apply", "--check", "../../.github/android-udpflow.patch", cwd=CLIENT)
    git("apply", "../../.github/android-udpflow.patch", cwd=CLIENT)
    if os.environ["PUBLISH_RELEASE"] != "true":
        version += ".g" + commit[:7]
    props["VERSION_NAME"] = version
    props["VERSION_CODE"] = str(1000000 + int(os.environ["GITHUB_RUN_NUMBER"]))
    (CLIENT / "version.properties").write_text("".join(f"{key}={value}\n" for key, value in props.items()))
    tag = "v" + version
    existing = subprocess.run(["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"], capture_output=True, text=True)
    if existing.returncode == 0:
        if existing.stdout.strip() != commit:
            raise ValueError("Existing build tag belongs to a different commit")
    else:
        git("tag", tag)
    state = {"base": base, "commit": commit, "tag": tag, "version": version, **source}
    (Path(os.environ["RUNNER_TEMP"]) / "udpflow-source.json").write_text(json.dumps(state))
    output(go_version=props["GO_VERSION"].removeprefix("go"))


def publish():
    if os.environ["GITHUB_REF"] != f"refs/heads/{BRANCH}":
        raise ValueError("Testing snapshots must be published from udpflow-testing")
    repository = os.environ["GITHUB_REPOSITORY"]
    state = json.loads((Path(os.environ["RUNNER_TEMP"]) / "udpflow-source.json").read_text())
    metadata = json.loads(Path("dist/android/SFA-version-metadata.json").read_text())
    from egress_release import check
    check(Path("dist/android"))
    expected = {"core_commit": state["commit"], "version_name": state["version"], "upstream_commit": state["upstream_commit"], "android_client_commit": state["android_client_commit"]}
    if any(metadata.get(key) != value for key, value in expected.items()):
        raise ValueError("Release metadata does not describe the tested snapshot")
    release = api(f"repos/{repository}/releases/tags/{state['tag']}", missing_ok=True)
    if release and not release["draft"]:
        raise ValueError("Published releases cannot be overwritten")
    remote = git("ls-remote", "origin", f"refs/heads/{BRANCH}").split()[0]
    if remote not in {state["base"], state["commit"]}:
        raise ValueError("Testing branch changed during the build")
    git("push", "--atomic", "origin", f"{state['commit']}:refs/heads/{BRANCH}", f"{state['commit']}:refs/tags/{state['tag']}")
    notes = Path(os.environ["RUNNER_TEMP"]) / "udpflow-testing-notes.md"
    notes.write_text(
        f"基于上游 [`v{state['upstream_version']}`（{state['upstream_commit'][:7]}）](https://github.com/{UPSTREAM}/commit/{state['upstream_commit']}) 的开发快照，包含现有 UDP flow 修复。\n\n"
        "Android 16+（API 36）ARM64 APK，沿用本仓库签名，递增版本号，可覆盖安装。此 Release 标记为预发布，客户端可选择测试更新通道。\n\n"
        "## 应用路由保护\n\n"
        "应用路由保护仍为可选功能。未启用时沿用现有分流。已经使用 `1.15.0-beta.4-udpflow.2.preview` 的用户可从测试通道覆盖升级，保留原来的应用和中转选择。无需卸载或清除数据。\n\n"
        "如需启用，停止 VPN 后在应用设置中选择应用和允许的 Snell v6 中转，保存并重新连接。升级后请检查保护状态。选择只保存在本机。中转地址、端口或应用身份改变后，请重新选择。保护限于进入 VPN 的流量，缺少可用中转或解析器时会阻止受保护流量。\n\n"
        "## 各版本变更与验证记录\n\n"
        "[beta.8](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.8) 修复了自动重定向转发 TCP 连接超时、WireGuard 重新绑定后恢复失败等问题。启动时沿用上游的网络变化判断，同时保留 Android 网络绑定和 TCP Fast Open 策略。\n\n"
        "本仓库保留了验证版的[只读分流核对接口](https://github.com/shinokiri/sing-box/blob/udpflow-testing/.github/ANDROID_EGRESS.md#read-only-route-samples)。本机诊断工具可为已选应用检查指定域名的 DNS 和 443 端口路由判定。核对不发起实际连接，也不会修改规则。应用路由保护仍使用 API 2。\n\n"
        "[beta.7](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.7) 新增 NetBird 端点和 DNS 服务器。DNS 规则可用 `ip_match_ptr` 匹配反向查询中的 IP 地址。应用路由保护仍要求单一 TUN 入站且不含端点，含 NetBird 端点的配置不能同时启用该保护。\n\n"
        "适配上游的 UDP 接口选择、测速定时器、QUIC 拥塞控制和 Go TUN 收包逻辑。保留 Android 网络绑定、逐节点测速进度和建立连接时的取消处理。\n\n"
        "beta.5 支持用对象引用出站和端点，原有字符串写法仍然有效。现在可以在路由规则或选择器中指定 WireGuard 的 `peer` 或 Tailscale 的 `exit_node`。WireGuard 的 `allowed_ips` 已弃用，上游计划在 1.17.0 移除。\n\n"
        "Tailscale 可自定义 DERP，并为中继与直连分别配置拨号器。OpenConnect 新增 F5 SAML 登录。MASQUE 服务端默认不接受客户端通告的路由，需按用户配置 `allowed_routes`。使用 MASQUE 客户端或 Tailcat 的用户请查看[上游配置迁移说明](https://github.com/SagerNet/sing-box/releases/tag/v1.15.0-beta.5)。\n\n"
        "本版保留 UDP flow、Snell 会话复用和测速逻辑，适配上游的连接关闭通知。新增对象式选择器、Snell 读取交接和 WebSocket 双向关闭的回归测试。\n\n"
        "beta.4 更新了 HTTP/2 隧道客户端，HTTP/2 和 HTTP/3 支持按时间轮换连接。NaiveProxy 出站在 Android 上默认每 10 分钟轮换一次。HTTP/2 的 `stream_receive_window` 现在只控制单条流，连接级窗口请使用 `connection_receive_window`。旧的 `quic_session_receive_window` 已弃用。\n\n"
        "新增 WireGuard 和 Tailscale 协议嗅探。`resolve` 规则启用 `route_only` 后，可以用 IP 匹配路由，同时让支持域名的代理收到原始域名。Snell 和 VLESS 的 FakeIP UDP flow 仍会使用对应地址族的解析结果。\n\n"
        "beta.3 修复了并发 DNS 查询相互干扰、UDP 目的地址缺失和空数据报丢失等问题。\n\n"
        "beta.2 迁移到上游 sing-ffi 的 Kotlin 绑定，保留 Android 网络绑定、自动启动、节点测速进度和本仓库更新通道。拨号支持通过 CIDR 选择本地源地址，延迟建连时按选定源地址匹配 Android 网络。Go TUN 转发采用路径 MTU，端口暂时耗尽时只拒绝当前批次，后续连接可重新尝试。\n\n"
        "alpha.18 将 HTTP/2、V2Ray HTTP 和轻量 gRPC 客户端切换到共享的 HTTP/2 会话。等待响应时关闭流会立即唤醒读取方，并回收迟到的响应体。Go TUN 栈支持对已接受的 TCP、UDP 会话执行双向检查，异步首包路由会传递对应的检查器。\n\n"
        "alpha.17 更新 Tailscale 至 v1.106.3，支持为现有端点重新认证。Android 平台自动重定向接管路由范围，客户端在应用安装、替换或卸载时清除应用查询缓存。等待首次路由判定的单个流最多可暂存 128 个包，同时保留每个调度器 4 MiB 的总限额。\n\n"
        "alpha.16 同步核心、Android 客户端及四个本地 Go 依赖。FakeIP 新分配的映射在写盘成功后返回，并发写入按提交顺序更新双向索引。DNS 连接池结合上游的空闲连接回收与延迟拨号的上下文管理。Android 保留逐节点测速状态，并采用新版界面配色。\n\n"
        "alpha.14 更新了核心、Android 客户端和四个本地 Go 依赖。Go TUN 在两个协议栈之间转发时保留源地址，按原接收队列批量写回，并在切换路由时丢弃待写的旧回包。Snell v6 保留会话复用并接入上游的半关闭行为。\n\n"
        "新增可选的 Snell v6 蜂窝 TFO 兼容模式 cellular_tfo_compat，默认关闭。仅供已部署配套内核适配器的直连中转节点使用，同时要求 default 模式、hello_framing=true 和 tcp_fast_open=true。实际 Android NetworkHandle、TFO 策略、Hello 标记与按网络隔离的首包容量使用同一次网络选择；Wi-Fi 保留原生 TFO，未启用兼容模式的蜂窝节点继续使用普通 TCP。\n\n"
        "中转配套程序及测试位于 contrib/snell-tfo-compat：它只调整对应握手的 SYN-ACK 确认号，客户端随后补发一次首段，由服务器 TCP 去重。现有 Hello 接收端和 Snell 会话复用保持；每条新物理连接有一次首段补发成本，普通报文也有内核判断成本。该模式针对已测蜂窝路径，不代表通用运营商修复或零开销；没有新增自动退避、业务请求重放或周期探测。\n\n"
        "alpha.13-udpflow.4 候选版曾通过 Wi-Fi → 蜂窝 → Wi-Fi 实机检查：37 个热 Cookie 蜂窝兼容握手、3 个冷 Cookie 普通握手，三阶段 48 次验证 TLS 的 HTTPS 请求，以及 8 次 1 MiB 上传/下载均通过；切回 Wi-Fi 后恢复原生 TFO。配套中转另通过 92 项真实内核报文检查、23 项加载器生命周期检查和 13 项 systemd/切换检查。该版将相同实现纳入日常测试更新通道，不将这些样本外推为所有网络或所有应用的保证。\n\n"
        "修复 Snell v6 复用已经失效的 TCP 连接：区分底层连接意外断开与 Snell 会话的正常结束；Linux/Android 在取用空闲连接时检查内核 TCP 状态，淘汰已关闭连接并按需重新建连，避免把下一次 TLS 握手发到失效连接上。检查覆盖连接跟踪、已建连的延迟 TFO 和流量计数包装，健康连接继续正常复用。\n\n"
        "新增物理 EOF、空闲连接被对端关闭以及多层连接包装的回归测试。Android 定向对照中，修复前连续 3 次在空闲连接收到 FIN 后出现 TLS 握手 EOF；修复后连续 3 次通过正常证书和主机名校验，健康连接的 3 次对照仍正常复用。这验证了该故障机制，不能据此认定所有应用的“证书异常”都由此引起。\n\n"
        "连接池仍最多保留 10 条空闲连接，按需建连，不自动补满，不增加网络探测、保活或周期任务。此前漏检的包装连接现在会执行 TCP_INFO 查询；手机定向基准中，池内 1～10 条连接的一轮取用/归还增加约 6～55 微秒处理时间。该结果不是外网延迟或吞吐提升承诺。\n\n"
        "修复 Android 同时开启 Wi-Fi 与蜂窝时，代理连接实际出口与 TCP Fast Open 策略所用网络不一致的问题：建连前显式绑定选定的 Android Network，首次发送时共同确定网络与 TFO 策略；未显式启用配套兼容模式的蜂窝节点使用普通 TCP，Wi-Fi 按配置使用 TFO，绑定失败直接返回错误。真机保持双网开启和原有蜂窝目的路由，三轮 Lake Forest 测速的 IPv4/IPv6 连接均经 Wi-Fi；此前 IPv4 首批后续数据的 7–8 秒停顿未再出现。已覆盖延迟写入、网络变化、绑定失败与 IPv4/IPv6 回归测试；长期运行与切网仍需观察。\n\n"
        "alpha.13 更新了核心、Android 客户端、sing 和 sing-tun，统一核心与测试模块的依赖基线。保留有界异步路由、回复归属、FakeIP 隔离和连接回收，并纳入上游的关闭流量重建、TCP 判定缓存清理、NAT 会话回收及 Go TUN 回环批量发送修复。\n\n"
        "合入手机已使用的可选 Snell hello carrier：保留首包编码、首包容量、复用会话生命周期和 TLS 测速关闭处理。该封装需要配套接收端；未启用时继续使用普通 Snell。已有手机配置与配套接收端可继续使用。\n\n"
        "优化 Go TUN 的持续 TCP 上传：沿用约 512 KB 的批量切换门槛，每次最多取 8 份已经到达的数据，经已有的批量写入通道发送；不等待凑满，也不添加定时器。仅有一份数据时继续走原来的单份写入路径，避免小消息为批量发送额外分配记录列表。覆盖 IPv4/IPv6、超时、关闭、缓冲区寿命以及大段上传后的小消息；独立 ARM64/x86 对照显示积压数据的处理耗时下降，不能直接换算为外网提速。\n\n"
        "优化 Snell v6 默认模式的 TCP 接收：公共缓冲库支持有边界、独立释放的共享视图；接收端按数据占用情况选择共享、整块交接或紧凑复制，减少连续小消息的读取开销，避免少量数据长期占住大块内存。收完整条消息即返回，不等待填满接收块。补齐连接关闭、后台读取、会话复用、延迟释放与 Go TCP 发送缓存的集成测试。真机本机对照显示连续小帧处理的 CPU 开销下降，大帧接近持平；逐次响应仍有取舍，不能直接换算为网络提速。持续小帧接收可能额外保留 64 KiB 工作区；同时保留 32 条最大尺寸消息的底层缓冲占用为 2.25 MiB，与原实现相同。\n\n"
        "进一步改进 Snell 空闲连接复用：Linux/Android 根据连接自己的 TCP 接收窗口增长门限选择已就绪连接，同等门限下优先最近归还者；满池时优先保留门限较大的连接，避免并发短请求挤掉大下载已养大的连接。该门限是选择依据，不等于当前实际通告窗口或带宽。读取失败或不支持时保留原有回退行为。连接池仍最多保留十条，过期时间不变，不增加预热流量或保活任务；全新连接仍需由手机内核逐步增大接收窗口。\n\n"
        "改进节点测速显示：手动测速立即隐藏本轮旧延迟，区分等待、测试中、成功和失败；整批任务完成后再恢复按钮，重复请求复用正在进行的任务。内部历史记录继续用于自动选择节点。覆盖排队、部分完成、重复请求、后台测速交接和界面状态回归测试。\n\n"
        "保留 Android 蜂窝网络默认停用 TCP Fast Open 的行为：tcp_fast_open 仍使用布尔值；未显式启用 cellular_tfo_compat 的蜂窝节点使用普通 TCP，已识别的非蜂窝网络按配置恢复。新兼容选项仅适用于已部署配套中转的 Snell v6 Hello 节点。\n\n"
        "修复 FakeIP 元数据缺失时的缓存重置、跨写缓冲层的正反向映射错配，以及地址重分配时误删已迁移域名的问题。真正的存储重置错误会阻止启动，避免继续使用不一致映射。\n\n"
        "优化 FakeIP 查询：正常数据库命中只读一次，数据库等待移到共享锁外；查询跨越刷盘批次切换时再校验地址归属。新增刷盘交接、数据库等待期间继续缓冲写入的回归测试，以及读事务计数和混合读写基准。\n\n"
        "补齐并发重置边界：数据库删除成功后再清理 FakeIP 缓冲并更换批次身份，避免查询返回重置前已失效的地址。删除失败保留缓冲映射，DNS/RDRC 等其他缓存继续保留；正常查询仍使用现有短锁路径。\n\n"
        "进一步减少 FakeIP 管理与首次分配开销：重置和元数据读取使用同步写事务，省去批处理聚合等待；成功重置后、首次地址映射刷盘前，跳过已知空库的正反向读取。保留事务、失败处理和已有并发保护，并覆盖首次刷盘交接、失败重置及 IPv4/IPv6 新域名分配。\n\n"
        "优化 FakeIP 刷盘：优先复用当前写事务内已有的 bucket，缺失时再创建，减少重复桶名复制。已有桶写入基准每条减少两次分配、32 字节；空库首次建桶会多一次查找，批量刷盘耗时仍受 I/O 影响。补齐混合 IPv4/IPv6 迁移和事务回滚回归，并记录事务内写入、首次刷盘与重分配刷盘基准。\n\n"
        "已迁移本地 sing-tun / sing-mux 补丁，并适配上游新增的默认 Go TUN 栈。发布流程执行核心测试、两套竞态检查、转发基准、客户端更新测试，以及 APK 签名、ABI、版本、最低 API 和 16 KB 对齐检查。\n\n"
        "修复 UDP DNS 经 Snell 与 TCP Fast Open 转发时，在首包发送前提前取消建连上下文、导致解析超时的问题。连接上下文保留至连接退役，关闭、失效、重置与失败时仍释放资源；覆盖真实 Snell UDP 解析、连接复用及重置、上下文清理和进行中建连的取消。\n\n"
        "修复 Android 自动启动 VPN 时与内核初始化之间的竞态：启动入口共同等待一次后台初始化完成，避免提前使用未设置的控制接口目录；在等待前及时建立前台通知，启动失败原因同步写入系统日志。覆盖初始化等待、并发启动、失败传播及等待者取消的回归测试。\n\n"
        f"Core: `{state['commit']}`\n\nAndroid client: `{state['android_client_commit']}`（含本仓库更新补丁）\n\n"
        "这是上游 testing 开发版本。此前的 Snell 连接池选择与共享接收改动在当时的候选版上经过 Android 真机定向对照测试；共享接收候选 APK 安装后，大小响应、并发请求和连接复用的实际 VPN 收发检查通过。长期运行、日常应用性能、切网和耗电仍需继续观察。\n"
    )
    assets = sorted(str(path) for path in Path("dist/android").iterdir() if path.is_file())
    if release:
        subprocess.run(["gh", "release", "upload", state["tag"], *assets, "--clobber"], check=True)
    else:
        subprocess.run(["gh", "release", "create", state["tag"], *assets, "--verify-tag", "--draft", "--prerelease", "--title", state["version"], "--notes-file", str(notes)], check=True)
    subprocess.run(["gh", "release", "edit", state["tag"], "--draft=false", "--prerelease=true", "--latest=false", "--notes-file", str(notes)], check=True)


if __name__ == "__main__":
    try:
        {"plan": plan, "prepare": prepare, "publish": publish}[sys.argv[1]]()
    except (ValueError, subprocess.CalledProcessError) as error:
        if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
            with open(summary, "a") as stream:
                stream.write(f"\nTesting update stopped; the existing public release is retained.\n\n```text\n{error}\n```\n")
        raise
