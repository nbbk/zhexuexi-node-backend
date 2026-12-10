# CHANGELOG（zhexuexi-node-backend）

版本记录。当前版见 README 顶部的“版本现状”块；安装脚本里的 `VERSION`
与 `cmd/node-backend/main.go` 的 `Version` 常量是同一版本号的三个落点。

## 0.1.18（2026-12-10，未发版，dry-run）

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
