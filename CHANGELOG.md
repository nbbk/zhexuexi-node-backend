# CHANGELOG（zhexuexi-node-backend）

版本记录。当前版见 README 顶部的“版本现状”块；安装脚本里的 `VERSION`
与 `cmd/node-backend/main.go` 的 `Version` 常量是同一版本号的三个落点。

## 0.1.22（2026-12-18）

审计命中记录（配面板 1.4.113，须先升面板再升 agent），与一键安装
Xray-core 镜像同版发布：

- 60 秒流量上报顶层新增可选字段 `audit_hits`：连接目标域名命中当前
  生效的审计规则时记一条命中，每条 `{user_key, rule_name, domain,
  count, first_seen_at, last_seen_at}`（unix 秒）；同一（用户、规则、
  域名）在上报窗口内合并计数并保留首次／末次时间。连接带用户身份时
  归属该用户，无身份时 `user_key` 为空串（未归属）。无命中不发该字段。
  面板须先升 1.4.113：旧面板严格解码会整单拒绝带 `audit_hits` 的上报。
- 观测复用既有连接日志链，不新增轮询与核心设置：sing-box INFO 入站
  目标行（带身份归属用户、无身份记未归属）、Xray access 日志 accepted
  行目标域名（email 归属、无 email 记未归属）。只记命中域名，正常访问
  不记，纯 IP 目标不记；命中域名不进 agent 日志／journald 与
  `health.logs`（sing-box 被拦连接的 ERROR 行在命中时一并抑制）。
- 命中匹配与拦截渲染共用同一规则校验（坏规则逐条跳过），正则预编译、
  规则变更时重建；配置应用成功后匹配口径才跟随新规则，应用失败保持
  与核心一致的旧口径。多条规则同时命中时归属面板顺序中的第一条。
- 聚合防刷：窗口内不同（身份、规则、域名）键上限 1024，超限丢新、
  已有键继续计数，丢弃数节流记日志（不带域名／规则／用户）；单报
  上限 500 条。随流量上报节拍 drain，上报失败命中丢弃、不进 spool
  积压重放。

一键安装的 Xray-core 改走自家 Release 镜像并加校验：

- Xray-core v26.11.9 两架构资产（`Xray-linux-64.zip`、
  `Xray-linux-arm64-v8a.zip`，上游 Release 原样镜像、未改动）随 agent
  Release 分发，与 sing-box 同款；安装脚本的 Xray 下载地址由上游仓库
  改为本仓库 Release（`releases/download/v<版本>/<资产名>`），节点安装
  不再依赖上游仓库可用性。
- 安装脚本内写死两架构资产的 SHA-256，下载后先校验再安装：校验用系统
  自带的 `sha256sum`（缺失时依次用 `shasum`、`openssl`，不新增依赖
  安装），三样都没有时明确报错停下；哈希对不上拒绝安装并打印期望与
  实际哈希；Xray 与 sing-box 下载失败均明确报错、不安装。已装且版本
  正确时仍跳过下载，干跑输出同步打印下载地址与校验哈希。
- Xray-core 以 MPL-2.0 发布，镜像 zip 内自带 LICENSE，Release 同时附
  许可副本与 `.sha256` 校验文件。

## 0.1.21（2026-12-18）

审计拦截：

- 节点配置新增可选字段 `audit_rules`：每条 `{name, kind, pattern}`，
  `kind=domain` 为域名后缀（该域名及其全部子域名），`kind=regexp` 为
  匹配目标域名的正则。字段缺失或为空时无审计拦截，两个核心的渲染与
  此前逐字节一致，旧面板下发不受影响。
- 拦截规则渲染为两个核心路由的第一条规则：Xray 为一条 `field` 规则
  （`domain:<后缀>`／`regexp:<正则>` → `block`），sing-box 为
  `domain_suffix`／`domain_regex` → `block`。规则不限制入站，排在
  IP 版本拦截与上游出口规则之前，全部入站统一拦截，配了上游的入站
  不经上游放行。
- 规则校验：最多 200 条、pattern 最多 512 字节；超限、空 pattern、
  正则编译不过、域名格式不对或 kind 不认识的规则逐条跳过并记日志，
  其余规则照常生效，核心与整份配置不受影响。
- 规则变化随配置版本／ETag 下发：渲染内容变化使 Xray 结构哈希与
  sing-box 配置 SHA 变化，两个核心在下一次拉取时重载生效。

## 0.1.20（2026-12-14）

连接来源统计（配面板 1.4.108）：

- 60 秒流量上报顶层新增可选字段 `connections`：本窗口每用户的连接来源
  清单 `{user_key, source_ip, protocol, inbound_tag}`，按四元组去重、稳定
  排序、最多 1000 条，无连接时不发该字段。它是连接来源清单、不是设备
  数：一台设备换网会出现多个来源，多台设备共用同一出口也只是一个来源；
  经中转的连接来源为中转机 IP，由面板侧识别标记。
- sing-box 侧采集：渲染日志级别 warn→info，agent 按连接 id 配对入站 INFO
  行（来源 IP／协议／入站与用户身份，TCP 与 UDP 形态均收）；INFO 行不再
  转发到 agent 日志／journald，WARN／ERROR 照常转发，错误环形缓冲与
  `health.logs` 口径不变，连接来源只进 `connections` 字段。待配对表与
  聚合集均有界，超时自动清理。
- Xray 侧采集：渲染 `log.access` 指向 access 日志文件（默认与 spool 同
  目录的 `xray-access.log`，config.json 的 `xray_access_log_path` 可改，
  0600）；上报周期增量读取（单次有界，文件超阈值原地截断），解析
  accepted 且带 email 的行，协议按入站 tag 从下发配置映射。access 文件
  建不出来或不可读时不渲染该键、连接统计只剩 sing-box 部分，核心与
  上报不受影响。新增 access 键会改变配置 SHA，升级后首次应用重启一次
  Xray（sing-box 日志级别变化同理），属预期。
- shadowsocks 共享密码与 SOCKS 单账号的连接没有用户归属，不纳入统计；
  其余协议（VLESS／Trojan／Hysteria2／TUIC／AnyTLS 等带用户身份的入站）
  均统计。采集任何失败只让 `connections` 变空，流量记账与健康上报照常。
- 发版顺序约束：面板须 ≥1.4.108（已接受 `connections` 字段）。旧面板的
  严格解码会整单 400 拒绝带该字段的上报。

## 0.1.19（2026-12-10）

修 0.1.18 的两个真 bug（0.1.18 已发版升机后暴露）：

- `upstream_caps` 嵌错位置：0.1.18 把它放在上报的 `health` 对象里，面板
  1.4.99 却在上报顶层读它（`nodeTrafficReport`；health 结构里没有这个字
  段），面板 `decodeJSON` 全局 `DisallowUnknownFields` 见 health 里多出未
  知字段就整单 400。配了上游的节点（美国01）每分钟上报失败、spool 在涨、
  面板标它离线；没配上游的节点不带这个字段，上报正常。修法：`upstream_caps`
  挪到上报顶层（与面板一致），从 health 里去掉；`omitempty` 保留（无上游不
  发该键）；capsSnapshot／rev 逻辑不动。spool 里已攒的旧格式窗口会继续失
  败、24 小时后过期丢弃，不用修 spool、不动面板。
- v6 探测是假阳性：`probeUpstreamIPv6` 只看 SOCKS CONNECT 回包就判
  IPv6=true，从不发数据。这条上游现在 CONNECT 成功但一发数据就被 reset
  （经上游向 IPv6 目标发请求得 ConnectionResetError，IPv4 同法立刻回包），
  于是自动档不写 `::/0` 拦断，客户端仍先撞 v6 再回落 v4（谷歌 1.78 秒、
  YouTube 2.56 秒）。修法：CONNECT 成功后完成一次 TLS 握手（Cloudflare
  DNS over TLS，SNI one.one.one.one，证书不校验——只看握手能不能完成），
  reset／超时／无回包即 false；保持 3 秒超时与每上游每轮一次的频率。UDP
  探测已是往返验证，不动。

## 0.1.18（2026-12-10，已发版）

上游出口控制（配面板 1.4.99、客户端 0.1.60 一起上）：

- 入站 IP 版本路由：面板下发入站字段 `egress_ip_version`（auto/v4/v6，缺失按
  auto），Xray 与 sing-box 两路渲染器都按档位出规则——不合版本的目标拦掉
  （失败闭合），任何模式、任何失败都不把上游入站流量路由到 direct；无上游的
  入站配置字节级不变。
- 上游能力探测：健康检查每轮对每个不同上游（host:port）探测 IPv6（经上游
  CONNECT 已知 IPv6 目标）与 UDP（ASSOCIATE 后发一包 DNS 查询看回包），结果
  随 60 秒上报以 `upstream_caps`（`{host, port, ipv6, udp}` 列表）发给面板；
  未探测到/失败按 false；探测结果变化才触发核心重渲染。
- UDP 本地 SOCKS 中继：agent 在本机起中继（只绑 127.0.0.1，每个上游一个临
  时端口），核心的 UDP 走中继、TCP 仍直连上游；上游回的中继地址若是回环
  （127.0.0.0/8）、未指定（0.0.0.0/::）或内网地址，改写成上游公网 IP（Host
  字段值，端口不变）再回给核心；上游拒绝 ASSOCIATE 或改写后仍不可用则关联
  失败闭合，绝不直连泄漏。
- 发版顺序约束：面板 1.4.99 须先接受 `upstream_caps`，否则每份流量上报都会
  被面板的严格解码 400 拒绝（与 0.1.16 的 `health.ipv6` 同款约束）。

## 0.1.17（2026-12-09）

修 apply 盲区：入站 Flow 单改时 agent 当无变化（结构哈希先清空 clients、
用户比较只比 UUID），面板 1.4.96 的 Flow 回填到不了 Xray；现 Flow 进每入站
用户集比较，单改走热更新（删了重加、带新 Flow），磁盘配置同步写盘。
