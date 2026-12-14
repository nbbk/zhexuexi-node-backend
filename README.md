# zhexuexi-node-backend

轻量节点后端 agent：跑在落地机（节点机）上的静态 Go 二进制。面板是唯一的
事实来源；agent 只做拉取（每 60 秒向面板拉一次配置），不做面板推送。

当前版 **v0.1.20**。本仓库同时装 agent、Xray-core v26.11.9 与 sing-box 1.14.4
（自编译版，带 V2Ray API）。agent 监管 Xray（主核心）与 sing-box（第二核心）
两个子进程，协议在节点机上终止、流量在节点机上按人计量。

> **先讲为什么：** 节点机只跑 agent 一个对外入口。面板改了入站、用户、证书、
> 上游、看门狗、跳跃段，agent 下一个 60 秒周期就拉下来、渲染成两个核心的
> 配置并应用；你不用 SSH 上节点机改任何配置文件。凡是本文说“在面板里改”的
> 地方，都是因为改动要走面板下发才生效——直接改节点机上的生成文件没有用，
> 下次拉配置会被覆盖掉。
>
> **版本现状：** 本文档以 agent **0.1.20** 为准。代码里的版本号常量在
> `cmd/node-backend/main.go:20`（`Version = "0.1.20"`），安装脚本里的
> `VERSION="0.1.20"`。0.1.20 新增连接来源统计：60 秒上报顶层加
> `connections`（每用户本窗口的连接来源 IP／协议／入站，去重后上报；是连接
> 来源清单、不是设备数），sing-box 侧由 INFO 日志按连接 id 配对采集（INFO
> 行不再转发到 journald），Xray 侧增量读 access 日志文件（默认与 spool 同
> 目录的 `xray-access.log`，`xray_access_log_path` 可改）；无用户归属的
> shadowsocks／SOCKS 连接不统计。**须面板 ≥1.4.108**：旧面板严格解码会整单
> 400 拒绝带 `connections` 的上报。0.1.18 新增上游出口控制（入站 IP 版本
> 路由失败闭合、`upstream_caps` 能力探测、UDP 本地 SOCKS 中继），0.1.19 修
> `upstream_caps` 位置与 v6 探测假阳性，细节见 CHANGELOG.md。
> 0.1.17 的 Flow 单改热更新（见 CHANGELOG.md）仍在。
> 历史说明：上游 SOCKS5 功能是在 **0.1.10** 引入的，
> 第 9 章标题旁标注了这个历史引入版本；除此之外本文档不以 0.1.10 称当前版。

**适用范围：** 本文档只讲后端节点这一仓——agent 本身的安装、入网、配置、
运行、升级、备份、排查。面板的操作界面、客户端的使用、订阅网关、中转
（realm）配置，各自由面板与客户端的文档讲；本文只在必须交代衔接处用一两
句话说明“在面板里点哪里”，步骤本身都在本仓写全，不甩给别的文档。

**示例值约定：** 本文档示例一律用 `example.com`、`sub.example.com` 与
TEST-NET 地址（`203.0.113.1`、`198.51.100.1`），不写真实域名与真实服务器
IP。凡是写着“填你自己的值”的地方，留空位给你填自己的。

**文档与代码不一致时：** 以代码与脚本为准。发现不一致请反馈给仓库。

---

## 1 快速上手

### 新手必看

**为什么先读这一章：** 后端节点、面板、中转机是三样不同的东西，第一次接触
最容易把它们混成一团。先分清谁管谁，后面每一步都知道自己在动哪台机器。

**这是什么：** 一套“面板＋后端节点＋客户端”体系里负责落地的一环。手机先连
节点机，协议在节点机上终止；面板是控制面，只改配置、不碰流量，面板挂了
节点照常跑；客户端是手机／电脑上用的 App，订阅一导入就能用。

**准备什么：**

- 一台节点服务器：Ubuntu／Debian，root 权限，x86_64 或 arm64 架构，
  有 curl／unzip／systemd，能连到面板地址。
- 一个面板地址：例如 `https://example.com:11111`（填你自己的面板地址，
  端口按你面板的实际端口填）。
- 一个域名（可选但建议有）：先 A 记录解析到节点机，装节点、签证书用。
  没有域名也能跑 REALITY 入站做测试，长期运营建议上域名＋TLS。
- 一台能打开浏览器的电脑或手机：用来开面板、生成安装命令。

**总流程（照这个顺序做，一步都不要跳）：**

1. 面板里登记节点，拿到一行安装命令（见第 2 章）。
2. 把安装命令复制到节点服务器上用 root 跑，装完节点自动上线（见第 2 章）。
3. 面板给节点下发默认入站，确认节点在线、核心在跑（见第 4 章、第 6 章）。
4. 面板里建订阅用户、发订阅链接，客户端导入订阅（订阅链接本身由面板
   生成，本文只讲节点侧怎么确认订阅能拿到节点——见第 7 章）。
5. 客户端连节点测一次，再测一次直连与中转（如有），两条都留着，互为备份。

**看到什么算好：** 面板里节点显示在线、agent 版本是 0.1.20、Xray 与
sing-box 的版本与重启次数有数字；节点机上 `curl 127.0.0.1:18081/health`
返回 `"ok":true`（见第 6 章）；客户端导入订阅后节点列表不为空，选一个
节点能连上、能打开网页。

**常见错法：**

- 在节点机上手动改 `xray.json`／`sing-box.json`：这两个文件是 agent
  渲染出来的，下次拉配置（60 秒内）就被覆盖。改入站一律走面板。
- 中转机本机那个 agent 当后端节点用：中转机本机也有一个 agent，但它只供
  面板调接口代写 realm 配置，不要给它加任何入站（见第 6 章）。
- 入网令牌过期了还跑旧命令：面板生成的入网令牌 30 分钟内用，过期了在
  面板里重新生成一行命令再跑。

### 进阶

**三件套分工：**

| 仓库 | 管什么 | 装在哪 |
|---|---|---|
| relay-node（面板＋中转） | 中转转发＋可视化面板 | 中转机／面板机 |
| zhexuexi-node-backend（本仓库） | 节点：agent 管 Xray＋sing-box 两个核心，协议在节点机上终止、流量按人计量 | 落地机（节点机） |
| zhexuexi-client（哲学系客户端） | 客户端：Win＋安卓，订阅导入、节点连接、测速、更新 | 手机／电脑 |

**landing-node 是什么：** landing-node 是早期停更的老一代落地路线，只留
最早那台老落地仍跑它那套，不动它、不删仓。**新落地一律走本仓库的后端
节点**，不要再用 landing-node 装新落地。

> 💡 **专业建议——新节点一律用后端节点，不要混用老路线。**
> 同一台节点机上不要同时装 landing-node 那套与本 agent：两套都会抢
> 443 端口、都会写自己的核心配置，最后一定是其中一套起不来，排查时
> 两边的日志互相干扰。老落地保持原样不动；新机器只走第 2 章的一行安装
> 命令。依据：安装脚本与 agent 都默认独占入站端口（见第 4 章端口冲突
> 规则）；用户已定新落地走后端节点、landing-node 只留最早那台老落地。

---

## 2 部署安装

### 新手必看

**为什么按这章装：** 节点机是流量的终止点，装错一步后面全是连不上。照顺序
做：先确认前置条件，再跑安装脚本，最后核对自检输出。

**准备什么：**

- 节点服务器：Ubuntu／Debian，root 权限；先确认架构是 x86_64 还是
  arm64，装错包跑不起来（`uname -m` 输出 `x86_64` 或 `aarch64`）。
- 面板地址、节点 ID、入网令牌：面板里登记节点后生成，令牌 30 分钟内用。
- 云厂商安全组：节点机放行入站端口，**TCP 和 UDP 分开算**：放了 443／TCP
  不等于放了 443／UDP；HY2／TUIC 走 UDP，UDP 没放行时 VLESS 能连、
  HY2／TUIC 连不上。两边（安全组与本机防火墙）都要放。

**一步一步：**

1. **在面板里登记节点、拿到安装命令。** 面板节点页点“入网”（或“添加
   节点”），面板生成一行安装命令，形如下面这样（填你自己的值）：
   ```bash
   curl -fsSL https://raw.githubusercontent.com/nbbk/zhexuexi-node-backend/main/install-node-backend.sh \
     | bash -s -- --panel https://example.com:11111 \
                  --token join_11111111111111111111111111111111 \
                  --node-id 1
   ```
   `--panel` 后面填面板地址（含端口），`--token` 后面填入网令牌，
   `--node-id` 后面填面板里这个节点的数字 ID。令牌只显示一次，不要
   记下来、不要发给别人。
2. **在节点服务器上用 root 跑这行命令。** 脚本自己下载 agent＋Xray＋
   sing-box、装 systemd 服务、拿令牌换长期证书入网、启动自检。
   也可以先下载脚本再跑，或用环境变量：
   ```bash
   PANEL_URL=https://example.com:11111 \
   JOIN_TOKEN=join_11111111111111111111111111111111 \
   NODE_ID=1 ./install-node-backend.sh
   ```
   `--insecure`：跳过面板证书校验，**仅开发期用**，正式节点不要加。
3. **等脚本跑完，看最后一行。** 看到 `done: node-backend 0.1.20 installed
   and running` 才算装好。装完只打印 done，不输出节点链接／二维码；
   单条链接和二维码在面板节点页入站卡片上拿，订阅链接在面板订阅页拿。
4. **核对版本。** 节点机上跑：
   ```bash
   node-backend version
   # node-backend 0.1.20
   systemctl is-active node-backend
   # active
   curl -s 127.0.0.1:18081/health
   # {"ok":true,"version":"0.1.20", ...}
   ```
   三处都对才算好（`version` 输出 0.1.20、`is-active` 输出 `active`、
   `/health` 返回 `"ok":true`）。

**干跑（只打印要做的事，不改系统）：**

```bash
DRY_RUN=1 ./install-node-backend.sh --panel https://example.com:11111 \
  --token join_11111111111111111111111111111111 --node-id 1
```

干跑时脚本只打印每一步会做什么，不下载、不写文件、不启动服务。先干跑
看一遍、确认面板地址与节点 ID 没填错，再真跑。

**安装脚本内部在做什么（不用你动手，但出问题时按这个顺序查）：**

1. 前置检查（见下）。
2. 按架构下载 agent 二进制（优先 GitHub Release
   `releases/download/v0.1.20/node-backend-<amd64|arm64>`，下不到则改走
   源码编译兜底：`git clone` 仓库，缺 Go 时下载 Go 1.22.2 装到
   `/usr/local/go`，`CGO_ENABLED=0 go build`；兜底需要 git，缺了脚本会
   明说并停下）。
3. 下载 Xray-core v26.11.9 与 sing-box 1.14.4 自编译二进制（资产名
   `sing-box-1.14.4-with-v2ray-api-<amd64|arm64>`，带 V2Ray API，装到
   `/usr/local/bin/sing-box`；已装且版本是 1.14.4 就跳过，装完校验版本，
   自检里再验一次）。
4. 装 systemd 单元、建目录、join 入网、启动服务、自检。

**前置依赖（脚本在任何下载／安装之前先检查）：**

- 必须有的工具：curl、unzip、tar 与 systemd（须 `systemctl` 在且
  PID 1 是 systemd）。缺 curl／unzip／tar 时先按检测到的包管理器
  （按 apt-get／dnf／yum／apk 顺序取第一个找到的）自动装；装不上、或
  没检测到包管理器，就停下、不动任何东西，并一次性列出缺了什么与每样
  对应的安装命令（按检测到的包管理器给，能直接复制跑；检测不到包管理
  器就明说让用户用自家包管理器装）。
- 缺 systemd 时直接停下并明说需要支持 systemd 的系统，不自动装、不做
  非 systemd 保活。
- 端口跳跃需要 nft 或 iptables 至少有一个（见第 8 章）：缺了先自动装
  nftables，再缺 iptables，装不上则停下并打印安装命令。
- 脚本内部下载只用 curl，不加 wget 回退。

**看到什么算好：** 最后一行是 `done: node-backend 0.1.20 installed and
running`；`node-backend version` 输出 `0.1.20`；`systemctl is-active
node-backend` 输出 `active`；面板里这个节点显示在线。

**常见错法：**

- 不是 root 就跑安装：脚本会直接报错停下（干跑除外）。用 root 跑，或
  `sudo -i` 切到 root 再跑。
- 令牌过期：安装命令里的令牌 30 分钟内用，过期了重新生成一行命令再跑，
  不要反复跑旧命令。
- 面板地址填错：脚本 join 那步会失败，并提示服务没有启动（见第 3 章）。
  面板地址里的端口不要漏，面板是 `https://example.com:11111` 这种带端口
  的地址就原样填。
- 443 端口被占：节点机上已有别的程序占了 443，agent 的入站起不来。先停
  掉占用的程序或换服务器，不要在同一台机器上装两个节点。

> 💡 **专业建议——装节点前先确认三件事，再跑安装命令。**
> ① 架构：`uname -m` 先看一眼，x86_64 与 arm64 的二进制不一样，装错
> 架构服务起不来；② 端口独占：443（TCP 与 UDP 各算一个）与你要用的
> 入站端口没有别的程序占着，一台机器只装一个节点；③ 面板可达：节点机
> 上先 `curl -k https://example.com:11111`（填你自己的面板地址）看能
> 不能通，不通时先修网络／防火墙，不要直接跑安装命令——join 失败时
> agent 已装好、但服务没有启动，还要再手动 join 一次。依据：安装脚本
> 前置检查与 join 失败分支（`install-node-backend.sh`）；端口独占是
> agent 渲染时的冲突规则（见第 4 章）。

### 进阶

**重装同一台节点：** 不要手动下载二进制、手动装 agent。面板里重新生成
一行安装命令再跑，脚本会覆盖旧节点、生成一套新的入网证书；旧的节点
配置随即失效，按新命令走完再核对版本与在线状态。

**低配机器：** 节点机可能是 1GB 内存的低配机，安装与运行都要能在这种
机器上跑。实测 agent＋两个核心待机总计约 47MB，1GB 够跑；不要在节点
机上再装别的大服务抢内存（见第 10 章看门狗）。

---

## 3 入网（join）与证书

### 新手必看

**为什么要有入网这一步：** agent 与面板之间用 mTLS（双向证书）说话：面板
只认持有入网证书的 agent，agent 也只认面板。join 就是拿着一次性令牌去
面板换这张长期证书，换完令牌就作废了。

**一步一步（安装脚本已自动做过，手动 join 只在 join 失败后补做）：**

```bash
node-backend join --panel https://example.com:11111 \
  --token join_11111111111111111111111111111111 --node-id 1
# [--insecure] [--config-dir DIR]，默认配置目录 /etc/node-backend
```

join 向面板发 `POST /api/v1/node-backend/join`，成功后写三个东西（均为
0600，只有 root 能读）：

| 写到哪里 | 是什么 |
|---|---|
| `<config-dir>/certs/node.crt` | 入网换来的客户端证书，ECDSA P-256，CN=`node-<id>` |
| `<config-dir>/certs/node.key` | 客户端证书私钥 |
| `<config-dir>/config.json` | 面板地址、节点 ID、证书路径、`insecure` 标志 |

**看到什么算好：** join 成功不报错退出；上面三个文件都在，权限是 0600；
随后 `node-backend run` 能拉到配置（见第 6 章）。

**常见错法：**

- join 失败还以为装好了：join 失败时安装脚本会明确说“agent 已安装但
  未入网、服务没有启动”，并给出手动 join 的命令。按那条命令重跑，
  不要直接 `systemctl start`——没证书的 agent 启动后也拉不到配置。
- 令牌重复使用：入网令牌一次性的，成功后就作废；失败重跑要用面板重新
  生成的令牌。

### 进阶

**join 失败怎么看（按实际代码，没有按状态码区分的映射）：**

- join 失败时 agent 只做通用失败处理：报错退出，不写半截配置。报错
  信息分两种——面板返回了错误文字时原样显示面板的错误（例如令牌不对、
  节点不存在这类面板侧原因）；面板没给错误文字时显示面板返回的状态码
  （例如 `panel returned status 404`）；连不上时显示连接错误。不要按
  “400＝令牌不对、404＝节点不存在”去对号入座——`join.go:86–91` 只有
  通用非 200 处理，没有 400／404 的区分分支，状态码数字本身不是诊断
  依据，看报错文字里的面板原因。
- 写盘前 agent 会先校验证书与私钥能不能配对：配不上对就报错、不写盘，
  不会留下一对不能用的证书。
- 写私钥那步失败时，已写入的证书会被删掉，不留半截。

**入站证书与入网证书是两回事，不要混：**

- 入网证书（`certs/node.crt`／`node.key`）：agent 自己的身份，join 时
  一次换来，长期有效。
- 入站证书（`certs/<ref>.crt`／`certs/<ref>.key`）：面板签发给各个 TLS
  入站用的证书，随每次拉配置一起下发（见下）。两个证书的目录相同、
  文件名不同。

**入站证书现在怎么来（证书走 join 下发，不是切片 7 的待办）：**

- 面板在每次 `GET /api/v1/node/config` 里把证书数组一起下发
  （`certs` 数组，每项 `{ref, crt, key}` 两段 PEM）。
- agent 的 `syncCerts`（`certs.go`）把每项写成
  `<config-dir>/certs/<ref>.crt` 与 `<ref>.key`（0600，原子写盘），
  写前校验 PEM 证书与私钥能配对，配不上对就报错、这次配置不应用、
  下次拉取再试。
- 渲染时 Xray 与 sing-box 按入站的 `cert_ref` 找到对应证书文件
  （`singbox.go:129` 附近的 `certFiles`，Xray 同理）。证书还没下发
  到位时，对应入站会被跳过、记一条日志，**不是整个节点报错**；证书
  下发到位后下次拉配置自动补上。证书内容变了、且变了的证书正被已启用
  的入站使用时，agent 触发对应核心重载；没被使用的证书变了不触发
  重载。
- 旧证书文件 agent 不主动删：删掉一个入站后它的证书文件还留在磁盘上，
  不影响运行，也不要手动去删——下次面板下发时按 `ref` 对上号就复用。

> 💡 **专业建议——证书出问题时，先分清是哪张证书。**
> 节点离线／拉不到配置，先查入网证书（`certs/node.crt` 在不在、join
> 有没有成功）；单个 TLS 入站连不上、其他入站正常，先查入站证书
> （面板里那个入站的证书签发了没有、agent 日志里有没有“证书还没到”
> 的跳过记录）。不要手动往 `certs/` 里拷证书：入站证书由面板随配置
> 下发、按 `ref` 编号管理，手动放的文件没有对应的 `ref`、不会被渲染
> 用上，还可能在面板轮换证书后留下过期文件添乱。依据：
> `certs.go` 的 `syncCerts`（只写面板下发的 `ref` 项、旧文件故意不删）、
> `singbox.go`／`xray.go` 的缺证书跳过入站逻辑。

---

## 4 节点与入站

### 新手必看

**为什么走后端节点：** 后端节点是面板从零建出来的节点：面板是控制面，
节点机上跑 agent（每 60 秒向面板拉一次配置），agent 管 Xray（主核心）
＋ sing-box（第二核心）两个子进程，协议在节点机上终止、流量在节点机
上按人计量。

**准备什么：** 节点已入网在线（第 2、3 章）；面板里已建好分组（如需）。

**一步一步（入站都在面板里建，agent 只负责渲染与运行）：**

1. **确认默认入站。** 面板给新节点下发默认三条入站：

   | 入站 tag | 协议 | 端口 | 说明 |
   |---|---|---|---|
   | reality-443 | VLESS＋REALITY＋Vision | TCP 443 | 默认主力，不用证书 |
   | xhttp-443 | VLESS＋REALITY＋XHTTP | TCP 8443 | 服务端 fallback，只给 REALITY 握手失败时兜底；**不进订阅、不给客户端直连** |
   | hy2-443 | Hysteria2 | UDP 443 | 有真实域名时才生成，没有域名就不建 |

2. **看节点详情。** 面板节点详情里看状态（在线／离线／尚未上报，按最后
   上报时间算）、配置版本、Xray／sing-box 版本与重启次数、CPU／内存、
   本期与累计流量。
3. **拿订阅链接。** 节点进订阅后，客户端刷新订阅就能看到新节点；测速前
   先把客户端开关拨一次（刷新订阅只更新列表，测速用的核心配置要开关
   拨一次才按新订阅重新生成），拨一次开关后新节点就能测了。

**看到什么算好：** 节点行显示在线、agent 版本与目标版本一致；订阅里出现
该节点的直连链接；客户端连上能用。

**常见错法：**

- XHTTP 当客户端入站加：XHTTP 只作服务端 fallback，不进订阅。不要当
  客户端入站加。
- 入站端口冲突：两个已启用的 Xray 入站占同一个 TCP 端口、或两个已启用的
  sing-box 入站占同一个 UDP／TCP 端口时，agent 渲染直接报错、这次配置
  不应用。停用的入站不占端口。面板侧已有防冲突检查，agent 是最后一道。
- HY2 与 TUIC 同时开在 UDP 443 上：UDP 443 上 HY2 和 TUIC 同时只能开
  一个，二选一。

### 进阶

**两个核心各渲染哪些协议（agent 代码的实际分工）：**

| 核心 | 渲染的协议 | 备注 |
|---|---|---|
| Xray | VLESS＋REALITY（＋Vision）、VLESS＋REALITY＋XHTTP（服务端）、VLESS＋TLS＋Vision、Trojan、Shadowsocks、Shadowsocks 2022、SOCKS5 | api／stats／policy／dokodemo-door（127.0.0.1:10085）常驻 |
| sing-box | Hysteria2、TUIC、AnyTLS | QUIC（HY2／TUIC）走 UDP，AnyTLS 走 TCP＋TLS |

渲染前先校验（Xray 是 `xray run -test`），校验不过不应用，正在跑的核心
不动，下次配置变化时再试。缺证书的 TLS 入站会被跳过（见第 3 章），不是
报错。

**字段默认值（agent 侧不自造值）：**

- 监听地址：入站没填 `listen` 时默认 `0.0.0.0`（监听全部网卡）；面板
  下发 `listen "::"` 时原样返回（双栈），Xray 与 sing-box 共用。
- SS／SS2022 的默认端口、SOCKS5 的默认端口来自面板模板，agent 从不
  自造端口；面板没给端口、agent 也没默认值时，渲染直接报错。
- REALITY 入站不写 `minClientVer`：第三方客户端版本不受限。
- SS／SS2022 是**共用密码的入站**：整个入站一个密码，不按人区分，订阅里
  是同一条链接，流量只按入站总量计、不进按人账。SS2022 的密码须是
  base64 定长密钥，不是随便填的口令。
- SOCKS5 是用户名＋密码认证的入站，**不进订阅**，面板节点详情里给手动
  配置卡与单条链接，客户端手动填。
- 每个 VLESS 入站的用户都应用：REALITY 入站的用户带该入站的 flow
  （`xtls-rprx-vision`），XHTTP 入站的用户不带 flow（XHTTP＋Vision
  在 Xray 里是非法的组合）。

**入站级指派：** 节点配置下发时每个用户可带 `inbounds` 字段（该用户被指
派的入站 tag 列表）；字段缺失或空＝全部入站。渲染时只把指派了该入站的
用户放进该入站的 `clients`，热增删也按入站差分。

> 💡 **专业建议——协议怎么选。**
> 默认组合就够大多数场景：**REALITY-443（VLESS＋REALITY）当主力**，
> 它不用证书、部署最快；有真实域名后再加 **HY2 或 TUIC（二选一，占
> UDP 443）** 当第二条路，UDP 路径与 TCP 主力互为备份；需要标准 TLS
> 指纹或兼容只认 TLS 的客户端时，再加 **VLESS＋TLS／Trojan／AnyTLS**
>（都要真实域名＋面板签发的证书）。SS 与 SOCKS5 是备用协议：SS 适合
> 老客户端兼容，SOCKS5 适合手动配置、不进订阅的场景；两者都不应当前
> 两条主力用——SS 是共用密码、不按人计流量，SOCKS5 不进订阅、管起来
> 费事。依据：两个核心的渲染分工（`xray.go`／`singbox.go`）、TLS 入站
> 必须有面板下发的证书（第 3 章）、SS／SOCKS5 的共用密码与不进订阅
> 特性（`xray.go` 的 SS／SOCKS5 渲染注释）。
>
> 💡 **专业建议——端口怎么定。**
> 主力固定 443：TCP 443 给 VLESS＋REALITY，UDP 443 给 HY2／TUIC（二
> 选一），不要为了“换个端口躲一下”把主力改到高位端口——443 是最像
> 普通网站流量的端口，也是客户端与订阅默认期望的端口。SS 默认走
> 8388、SOCKS5 默认走 1080（面板模板的默认值），没有特殊原因不要改；
> 改了就要同步改防火墙放行与订阅，否则客户端按旧端口连不上。TCP 与
> UDP 分开算：放行 443／TCP 不等于放行 443／UDP，HY2／TUIC 只走 UDP，
> UDP 没放行时它们连不上、VLESS 却正常，这个错法最常见。依据：
> agent 渲染时的端口冲突检查（同核心同端口直接报错、停用的不占）、
> `inboundListen` 默认 `0.0.0.0`、面板模板端口（agent 不自造端口，
> `xray.go:334–335`）。
>
> 💡 **专业建议——REALITY 与 TLS，二选一的判断。**
> 没有真实域名：只用 REALITY，不要硬上 TLS——TLS 入站没有证书时
> agent 会直接跳过这个入站，你看到的是“入站建了却连不上”，不是“配
> 置错了”。有真实域名：REALITY 仍可留作主力，TLS 类入站作为补充，
> 不要把全部入站都换成 TLS——证书到期、续签失败会同时影响所有 TLS
> 入站，而 REALITY 不依赖证书。证书由面板统一签发、到期前 30 天自动
> 续签，失败时面板发提醒（agent 不直接管证书续签）。依据：缺证书跳
> 过入站的 fail-closed 逻辑（`xray.go`／`singbox.go`）、证书随配置下
> 发（第 3 章）。
>
> 💡 **专业建议——XHTTP fallback 开着别动。**
> `xhttp-443` 是服务端 fallback：REALITY 握手失败时兜底用，平时不走
> 流量、不进订阅、不给客户端直连。保持默认开启，不要删、不要改成客户
> 端入站、不要给它配用户 flow（XHTTP＋Vision 在 Xray 里是非法的）。
> 删了它不会让节点变快，只会让握手失败时少一条兜底路。依据：
> `xray.go:72–73`（XHTTP 服务端专用、不进订阅、无 flow）与
> `alter.go`（XHTTP 入站用户不带 flow）。

---

## 5 配置参考（config.json 全字段）

### 新手必看

**为什么要有这一章：** agent 的本地配置只有一个文件
`/etc/node-backend/config.json`（0600）。join 写好它之后，正常使用不
需要你手动改；但排障、备份、迁移时要知道每个字段是什么意思、缺了会
怎样。

**字段表（join 写入＋可配项，缺失时自动补默认值）：**

| 字段 | 填什么 | 默认值 | 留空会怎样 |
|---|---|---|---|
| `panel_url` | 面板地址，例如 `https://example.com:11111` | 无，必须有 | 启动失败：读配置就报错 |
| `node_id` | 面板里这个节点的数字 ID | 无，必须有 | 启动失败 |
| `cert_file` | 入网证书路径 | `<config-dir>/certs/node.crt` | 启动失败（读不到证书） |
| `key_file` | 入网私钥路径 | `<config-dir>/certs/node.key` | 启动失败 |
| `insecure` | 是否跳过面板证书校验 | `false` | 正常校验；只在开发期设 `true` |
| `xray_path` | Xray 二进制路径 | `/usr/local/bin/xray` | 用默认值 |
| `xray_config_path` | 渲染出的 Xray 配置路径 | `<config-dir>/xray.json` | 用默认值 |
| `control_addr` | 回环控制接口监听地址 | `127.0.0.1:18081` | 用默认值 |
| `api_port` | Xray gRPC API 端口（回环） | `10085` | 用默认值 |
| `spool_path` | 未确认流量窗口的 spool 文件 | `<config-dir>/spool.json` | 用默认值 |
| `xray_access_log_path` | Xray access 日志（连接来源采集读它，0.1.20） | spool 同目录的 `xray-access.log` | 用默认值；文件建不出来时连接统计只剩 sing-box 部分，核心照常跑 |
| `singbox_path` | sing-box 二进制路径 | `/usr/local/bin/sing-box` | 用默认值 |
| `singbox_config_path` | 渲染出的 sing-box 配置路径 | `<config-dir>/sing-box.json` | 用默认值 |
| `realm_config_path` | realm 的 config.toml 路径 | `/etc/realm/config.toml` | 用默认值（只在同机有 realm 时用） |
| `realm_bin` | realm 二进制路径 | `/usr/local/bin/realm` | 用默认值（只在同机有 realm 时用） |

字段来源：`config.go` 的 `Config` 结构与 `applyDefaults`。0.1.0 写出的
旧配置文件缺这些字段时，启动时自动补默认值，不用手动补。

**变量原则：** 随部署变化的值（域名、IP、端口、路径）从一开始就走变量／
配置，换值只改配置，不改代码。入站的域名／SNI／dest／监听地址来自面板
入站配置（`domain`、`sni`、`reality_dest`、`listen`）。

**安全不变量（不要改、也改不动）：** 只有回环绑定（127.0.0.1）是安全
不变量，不进配置：Xray gRPC API 与控制接口只绑回环，非回环地址拒绝
启动（见第 6 章）。

**看到什么算好：** `cat /etc/node-backend/config.json` 里 `panel_url` 与
`node_id` 与面板里登记的一致；`ls -l` 显示文件权限是 0600。

**常见错法：**

- 手动改 `config.json` 里的 `panel_url` 想“换面板”：换面板要重新
  join（新面板、新令牌、新证书），只改地址不换证书，mTLS 握手会失败。
- 把 `control_addr` 改成 `0.0.0.0:18081` 想远程调接口：启动直接拒绝，
  控制接口只允许回环地址。

> 💡 **专业建议——config.json 平时不要手动改。**
> 唯一需要手动看它的场景是排障（确认面板地址与节点 ID 对不对）与备份
> （见第 12 章）。改入站、改用户、改上游、改看门狗、改跳跃段，一律走
> 面板下发；本地文件改了也会在 60 秒内被拉下来的配置覆盖。例外只有
> 二进制路径这类本机路径：换了 Xray／sing-box 的安装位置才改
> `xray_path`／`singbox_path`，改完重启 agent 生效。依据：
> `config.go` 的 `applyDefaults`（缺字段自动补默认值）与第 6 章的
> 60 秒拉取覆盖逻辑。

---

## 6 运行、控制接口与日志

### 新手必看

**为什么是 60 秒一拉：** agent 不监听面板推送，面板改了配置不会主动通知
agent；agent 每 60 秒去面板拉一次（`GET /api/v1/node/config`，mTLS 出示
入网证书，带 `If-None-Match` 与 `X-Node-Backend-Version: 0.1.20`）。60 秒
是固定值，不可配。面板改完配置，最多等 60 秒就生效，不用重启 agent。

**子命令：**

```bash
node-backend version
# node-backend 0.1.20

node-backend join --panel https://example.com:11111 \
  --token join_11111111111111111111111111111111 --node-id 1
# [--insecure] [--config-dir DIR]，默认 /etc/node-backend

node-backend run [--config-dir DIR] [--state-dir DIR]
# 默认配置 /etc/node-backend，状态 /var/lib/node-backend
```

**每次拉取会发生什么：**

- 200 非删除：把 `config_version`／`etag`／`last_pull` 写状态文件，再把
  配置渲染成 Xray 配置并应用（见第 4 章）。
- 304：配置没变，但 agent 仍要确保 Xray 在跑（旧版直接返回、Xray 永远
  不起来，这个启动 bug 在 0.1.3 修过：agent／服务器重启后第一次拉取常
  是 304）；同时从磁盘 `xray.json` 恢复已应用的用户集。若 304 时 Xray
  是刚起来的（之前没跑），磁盘配置可能落后于热应用过的用户变更，agent
  会强制再拉一次全量配置补齐差量，删掉的用户重启后也连不上。
- 200 且 `deleted: true`：停 Xray，记一条日志，exit(0) 自停（systemd
  `Restart=on-failure` 不重启正常退出）。面板里删了节点，agent 自己
  停掉，不用你手动停。
- 拉取出错（连不上、非 2xx／304）：记日志，下个周期再试，不退出。
- 应用出错（渲染失败、Xray 校验不过）：记日志，正在跑的 Xray 不动，
  下次配置变化时再试。

**日志只走标准输出**（systemd journald 接管），不写自己的日志文件。看
日志用：

```bash
# 下面这条命令的作用是查看 agent 服务的最近日志（只看，不动服务）：
journalctl -u node-backend --no-pager -n 100
# 下面这条命令的作用是实时跟随 agent 服务的日志输出（只看，不动服务）：
journalctl -u node-backend -f
```

**用户热同步（只变用户时不重启 Xray）：**

- 只变用户（新增／删除／轮换 UUID、用户在入站之间移动）时不重启 Xray：
  agent 比较新旧用户集（按 email、逐入站），差量走 Xray gRPC API 热应用；
  热应用成功后把渲染结果写盘，磁盘 `xray.json` 与运行态一致，写盘失败
  只记日志、不影响已应用的运行态。
- 实现走 Xray 自带的 `xray api adu`／`xray api rmu` 子命令（与监管器用
  同一个二进制）：`adu` 一次加一个入站的全部新增用户，`rmu` 一次删一个
  入站的全部待删 email；API 不通时子命令非零退出，agent 记日志并回退到
  重写＋重启，保证最终一致。
- 结构判断：比较新旧渲染时忽略用户列表（渲染结果去掉各 VLESS 入站的
  `clients` 再算 SHA）；只有用户变了才走热应用，入站结构／端口／REALITY
  等变了照旧重写＋重启（用户随新配置一起进）。
- 已应用的用户集存在内存里（以最后一次成功应用的配置为准）；agent 重启
  后从磁盘 `xray.json` 里渲染的用户集恢复。

**核心监管：** 每个核心各有一个监管器（supervisor）：子进程退出后看护
循环会拉起它；10 秒内快速退出累计超过 3 次则退避 60 秒并记最近错误
（`supervisor.go`：`quickExitWindow` 10 秒、`maxQuickExits` 3、
`backoffDelay` 60 秒）。`Start()` 在看护循环活着时是 no-op（看护循环
自己负责重启，避免双 Xray）；`Stop()` 后的监管器不再复用。

### 控制接口（只绑回环）

控制接口默认 `127.0.0.1:18081`，只绑回环地址，非回环地址拒绝启动。
面板不能直接调它（面板读的是 60 秒上报里的数据）；它是给本机排障与
中转代写用的。

| 接口 | 方法 | 用途 |
|---|---|---|
| `GET /health` | GET | agent 版本、已应用配置版本、两个核心的运行状态（在跑／PID／运行时长／重启次数／最近错误）。安装自检与排障用 |
| `POST /reload` | POST | 立即拉一次配置（不等 60 秒）。Xray 没跑时先把它起起来，而不是报错 |
| `POST /restart-core` | POST | 重启一个核心（请求里指定 `core`：`xray` 或 `sing-box`）。Xray 没跑时先把它起起来 |
| `POST /relay-config` | POST | 供面板代写 realm 配置：收面板渲染好的完整 config.toml（请求体 `{"config_toml": "..."}`），校验、原子写盘、重启 realm 生效。只在同机装了 realm 时可用，没装 realm 时直接拒绝 |
| `GET /logs` | GET | 供本机调试拉日志：`?core=xray\|sing-box&n=200`（默认 xray，`n` 钳在 1–200）。每核心最近 200 行、只存错误行（见第 10 章） |

用 `curl` 调接口的例子（都在节点机本机上跑）：

```bash
curl -s 127.0.0.1:18081/health
curl -s -X POST 127.0.0.1:18081/reload
curl -s "127.0.0.1:18081/logs?core=sing-box&n=50"
```

`/health` 返回里 `singbox_running` 为 `false` 不一定是故障：sing-box
没有入站时本来就不跑；只有“应该跑却没跑”时才同时带上最近错误。

**中转代写（`POST /relay-config`，切片 8）：** 中转机与节点后端同机时，
面板不直接写 realm 的 `config.toml`，改走本 agent 的本地控制面：收面板
渲染好的完整 config.toml，校验（方括号／引号配对、必须含 `[[endpoints]]`
段）、原子写盘（0644）、重启 realm 生效。校验不过不写盘、不重启；
realm 没装在这台机上时直接拒绝，不凭空建 config.toml。

**看到什么算好：** `/health` 返回 `"ok":true`、`"version":"0.1.20"`，
`xray_running` 为 `true`；`journalctl` 里最近一次拉取没有报错。

**常见错法：**

- 从别的机器调 `127.0.0.1:18081`：回环地址只在本机有效，远程调不到
  是正常的，不是故障。远程看状态走面板节点详情。
- `POST /reload` 后立刻看面板：reload 只是立即拉一次，面板的状态仍要
  等下一次 60 秒上报才刷新。
- 服务停了反复 `systemctl start`：先看日志里的最近错误（见第 14 章），
  找到原因再启动；配置渲染报错时启动了也会在下个周期再失败。

> 💡 **专业建议——控制接口只在本机用，不要把它暴露出去。**
> `control_addr` 保持默认 `127.0.0.1:18081`，不要改成 `0.0.0.0`——
> agent 启动时直接拒绝非回环地址，这是有意的，不是 bug。`/reload` 与
> `/restart-core` 是排障工具：改了面板配置想立刻生效时调一次
> `/reload`，不要写定时任务每分钟调它——正常拉取本来就是 60 秒一次，
> 高频调接口只会让日志变多、看不出区别。依据：`control.go` 的回环
> 校验（非回环拒绝启动）与 `run.go` 的 60 秒固定拉取间隔。

---

## 7 流量上报与健康

### 新手必看

**为什么要上报流量：** 面板按人限流、按入站统计、看节点在线状态，数据全
靠 agent 每 60 秒随拉配置周期上报一次 `POST /api/v1/node/traffic`
（mTLS，复用拉配置的客户端）。agent 不报，面板就看不到这个节点的流量
与健康。

**上报内容（怎么算的）：**

- 读 `xray api statsquery` 的 `user>>>`（按 email）与 `inbound>>>`
  （按入站 tag）计数器，存上次累计值、本次减上次算增量；计数器归零／
  重启时只清基线、不扣回；`api` 入站不计（只有 agent 自己的 API 调用）。
- sing-box 侧读 sing-box 自带的 V2Ray API stats（`127.0.0.1:18083`，
  回环），按入站 tag 与用户名计量。
- `users` 按（用户、入站）分行：Xray 的 `user>>>` 计数器是按用户全局的、
  不分入站，多入站用户归到面板顺序里第一个被指派的入站（实际只走
  REALITY 入站：XHTTP 是服务端 fallback，不进订阅）；`inbounds` 的数
  来自 `inbound>>>` 计数器，是准确的按入站总量。`online[].ips` 为空
  数组：Xray stats 不直接给 IP，不编数据。
- 请求体字段名与面板端约定死：`node_id`、`window_start`、`window_end`、
  `users[{user_key, up, down, inbound_tag}]`、
  `inbounds[{inbound_tag, up, down}]`、`online[{user_key, ips}]`、
  `health{...}`。`user_key` 是面板的 `kind:id` 形式（配置里的 `user_id`，
  没有时从 email 映射：`u-sub-<id>@node`→`subuser:<id>`，
  `u-merged-<id>@node`→`merged:<id>`）。
- `connections[{user_key, source_ip, protocol, inbound_tag}]`（0.1.20，须面板
  ≥1.4.108）：本窗口每用户的连接来源清单，按四元组去重、最多 1000 条、无
  连接时不发该字段。它是连接来源、不是设备数（一台设备换网会出现多个
  来源，多台设备共用出口也只是一个来源）；经中转的连接来源是中转机 IP，
  面板侧识别标记。采集：sing-box INFO 日志按连接 id 配对（INFO 行不进
  journald、来源 IP 只进这个字段、不进 `health.logs`），Xray 增量读
  access 日志文件（单次有界、超阈值原地截断）；shadowsocks 共享密码与
  SOCKS 单账号无用户归属，不统计。采集失败只让该字段变空，流量与健康
  上报照常。

**本地 spool（断线重放）：** 上报失败（面板 unreachable 或非 2xx）时窗口
写进 spool 文件（默认 `<config-dir>/spool.json`，0600），下次上报按窗口
顺序重放（面板按窗口去重）；超 24 小时未确认的窗口丢弃并记错误；上报
成功后清掉已确认窗口，只留未确认的。

**健康字段表（随同一次上报带的 `health` 对象）：**

| 字段 | 意思 |
|---|---|
| `agent_version` | agent 版本（0.1.20） |
| `xray_version` | Xray 版本（26.11.9） |
| `xray_running` | 监管器里 Xray 是否在跑 |
| `xray_restarts` | agent 启动以来监管器重新拉起 Xray 的次数（初次启动不计，agent 重启后从 0 计） |
| `singbox_version` | sing-box 版本（1.14.4） |
| `singbox_running` | 监管器里 sing-box 是否在跑 |
| `singbox_restarts` | agent 启动以来监管器重新拉起 sing-box 的次数（初次启动不计，agent 重启后从 0 计） |
| `config_version` | 最后成功应用的配置版本 |
| `last_error` | 最近一次 Xray／应用错误（无则空串） |
| `cpu_percent`／`mem_mb` | agent 自身 CPU 与内存，从 `/proc` 读（读不到发 0，不编数） |
| `xray_mem_mb`／`singbox_mem_mb` | 两个核心的内存（看门狗用，见第 10 章） |
| `watchdog_restarts_xray`／`watchdog_restarts_singbox` | 看门狗重启各核心的次数 |
| `watchdog_alert` | 看门狗停手告警（1 小时内重启 3 次后停手时写，面板发 Telegram） |
| `ipv6` | 本机全球单播 IPv6（无 v6 的机器不发该字段，见第 8 章） |
| `logs{core: [error lines]}` | 每核心最近 50 行错误日志（见第 10 章） |

Xray 停掉时也照常上报（只有健康、无流量行），面板 60 秒内能看到
`xray_running=false` 与最后一条错。

**新字段的规矩（加字段前必读）：** 新字段一律 `omitempty`，但**不要假设
旧面板会忽略未知字段**：面板的 decodeJSON 是全局 DisallowUnknownFields，
0.1.15 的新字段曾被 1.4.74 面板以 400 拒掉（1.4.75 补了字段才恢复）。
所以上报加新字段的前提是面板侧已合入对应字段：`ipv6` 须面板 1.4.76
先合入，0.1.16 发版前两边要核对。

**看到什么算好：** 面板节点详情里的流量数字每 60 秒左右动一次；健康里
`xray_running` 为 `true`；`last_error` 为空。

**常见错法：**

- 面板流量数字 60 秒不动就以为坏了：上报周期就是 60 秒，数字最多滞后
  约 60 秒，是正常的。
- agent 挂了那段直连流量记不上：中转有转发采样兜底，直连没有；agent
  停了，直连流量那段时间就没数，恢复后也不会补（只有 spool 里的窗口
  会重放，agent 没跑时连 spool 都写不了）。

> 💡 **专业建议——看健康先看三项，再决定要不要上机。**
> ① `xray_running`／`singbox_running`：`false` 时先看同一份健康里的
> `last_error`，它就是最近一次错误原文；② `config_version`：面板改了
> 配置、这个数字没变，说明拉取没成功（看第 14 章拉取类故障），不要
> 反复改面板配置；③ `xray_restarts` 一直涨：核心在反复崩溃，先看
> `/logs` 里的错误行（第 10 章），不要只重启服务——重启治标不治本，
> 渲染报错会在下个周期重现。依据：`traffic.go` 的健康结构与
> `control.go` 的 `/health` 字段。

---

## 8 端口跳跃与 IPv6 上报（0.1.16）

### 新手必看

**为什么要端口跳跃：** 443 是主力端口，但有的网络会封 443。跳跃段是一段
备用 UDP 端口：客户端 443 不通时，随机换段内一个端口重连，防火墙把这
段端口 DNAT 到主端口上。443 本身不变，仍是主力；跳跃段只做备用。

**一步一步（面板里填，agent 负责建规则）：**

1. 面板随节点配置下发 `hop_ports`（字符串 `"21000-30000"`，全局默认＋
   入站级覆盖，入站级优先、空值回落全局、全局也空＝不跳跃）。**默认值
   由面板下发**，agent 本身没有硬编码的默认值。
2. agent 只给已启用的 HY2／TUIC 入站建 DNAT 规则（UDP 段内端口 → 主端
   口，443 本身不变），其他协议永不建；sing-box 渲染不动（仍单端口）。
3. 每次配置成功应用后 agent 幂等重建规则：有 nft 时用 `nft`（整表
   `node-backend-hop` 先删后写，`prerouting` 链 `redirect to :<port>`），
   无 nft 时用 `iptables`（专用链 `NODE-BACKEND-HOP`，`REDIRECT
   --to-ports`）；无规则时只清旧状态。重启后由首次全量拉取重新应用，
   不依赖 iptables-persistent。

**跳跃段的拒绝规则（只记日志、不让整次应用失败）：**

- 跳跃段覆盖任一已启用入站端口、或两段重叠时，相关入站被拒收；
- 防火墙失败只进 `health.last_error`，主端口照常工作。

**IPv6 上报：** 每 60 秒上报的 health 带 `ipv6`（本机全球单播 IPv6，
omitempty；无 v6 的机器不发该字段）。探测是每次上报时枚举网卡（只取
up 且非回环接口）挑第一个全球单播 v6（排序后取首，确定性）；回环、
链路本地、组播、ULA（fc00::/7）、文档地址（2001:db8::/32）、IPv4
一律不报。监听复用现有 `inboundListen`：面板下发 `listen "::"` 时
原样返回（双栈），Xray 与 sing-box 共用，agent 侧不另加大改。

**看到什么算好：** 面板节点详情里跳跃段显示你填的值；HY2／TUIC 入站能
连，封掉 443 后客户端能换段内端口重连；有 IPv6 的节点健康里有 `ipv6`
字段。

**常见错法：**

- 跳跃段填了旧示例 `20000-30000`：这个段是旧默认值，现行默认是
  **21000-30000**。段本身不是不能用，但 20000-30000 含 20050 这类
  已被占用的端口时会触发拒收规则。
- 只放行了 TCP 443、没放行 UDP 443 与跳跃段 UDP：跳跃只走 UDP，UDP
  不放行等于没开跳跃。
- 没有 IPv6 的节点还想出 v6 链接：agent 没报 `ipv6`，面板就不会出 v6
  链接，这是正常的，不是故障。

> 💡 **专业建议——跳跃段用面板默认 21000-30000，不要改回 20000-30000。**
> 现行默认段 21000-30000 是特意改过的：旧段 20000-30000 含 20050，
> 而 20050 已被一台节点的 Trojan 入站占用，段覆盖已启用入站端口时
> agent 会拒收相关入站。填段之前先核对：段内不要含本节点任何已启用
> 入站的端口（不只是 443），也不要让两个入站的段重叠；跨度不要贪大，
> 面板侧的段跨度上限是 10000 个端口，够换三次以上就够了——客户端
> 443 不通时最多换 3 次，段再大也用不上。依据：面板侧默认值
> 21000-30000（1.4.77 起）与改段原因（避开 Trojan 20050，用户已定）；
> agent 的拒收规则（`hop.go`：段覆盖入站端口或两段重叠时拒收）。
>
> 💡 **专业建议——IPv6：有就用，没有就别硬开。**
> 节点机有全球单播 IPv6 时，agent 自动上报、面板自动出 v6 链接，不用
> 你额外配置；监听填 `::` 即双栈。节点机没有 IPv6 时，什么都不用做，
> 面板不出 v6 链接是正确的。不要为了“出 v6 链接”去给没有 v6 的机器
> 编一个地址填进配置——agent 上报的是实测网卡地址，编的地址握手不通，
> 只会多一条连不上的链接。依据：`ipv6.go`（每次上报实测网卡、只取全
> 球单播、排序后取首）。

---

## 9 上游代理与跟随模式

### 新手必看

**为什么配上游：** 给后端节点配一个上游 SOCKS5 代理（0.1.10 引入，通常是住宅代理），
节点出站走它、出口 IP 变成商家住宅 IP。入站只管手机怎么连节点，上游
只管节点怎么连互联网；**所有入站协议的出站都走它**（reality-443／
xhttp-443／hy2-443 全走，SS／Trojan／TUIC／SOCKS5／AnyTLS 也一样）。

**准备什么：** 商家给的上游地址、端口、用户名、密码；先确认商家代理本身
可用（拿商家给的测试方法验一次）。

**一步一步（都在面板里配，agent 只负责渲染）：**

1. **配节点级上游：** 面板节点详情 → “上游 SOCKS5 代理”一节，填地址
   （必填，填商家给的地址）、端口（必填，1–65535）、用户名（选填）、
   密码（选填）→ 保存，等 60 秒 agent 拉到新配置。
2. **验出口：** 手机连节点，查出口 IP 是不是住宅 IP。是住宅 IP 就是
   通了，还是落地机 IP 就是没走上游。
3. **停用：** 地址留空＝停用（四个字段全清），保存后等 60 秒生效。

**跟随模式（每个入站三选一，默认跟随节点）：**

| 模式 | 意思 | 什么时候用 |
|---|---|---|
| 跟随节点（follow） | 走节点级上游；节点没配上游时直连 | 默认。大多数入站都用它 |
| 自定义上游（custom） | 走这个入站自己填的上游地址 | 某个入站要走不同的出口时 |
| 直连（direct） | 不走任何上游，直接出去 | 某个入站明确不要走代理时 |

节点详情里“走上游的入站”一行只有在节点配了上游或有自定义上游的入站
时才出现，两者都没有时不出现。

**agent 侧实际怎么走（代码行为）：**

- 有上游时 Xray 与 sing-box 各加一个 tag 为 `upstream` 的 socks 出站：
  Xray 用一条兜底路由规则（network tcp,udp，放在 api 规则之后）指过去
  ——Xray 没有 routing.final 字段，写 `final` 会被静默忽略、流量仍走
  第一个出站 direct；sing-box 用 route.final 指过去。全部出站流量
  （TCP＋UDP）经该代理出去，目标域名由代理端解析（节点本地不解析）；
  没配时出站保持 freedom／direct 原样。
- agent 自身拉配置与上报走进程自己的 mTLS HTTP，不经核心出站、不受上
  游影响；流量计费按入站／按人统计（V2Ray API 入站侧），出站改道不影响。
- 校验规则（`client.go` 的 `validate`）：上游地址不能为空、端口须在
  1–65535、用户名与密码要么都填、要么都空；自定义上游校验不过时，整
  次渲染失败（不是只跳过这一个入站）。
- 老面板兼容：老面板不下发模式字段时，agent 回落到旧行为——整个节点
  走节点级上游。

**看到什么算好：** 查出口 IP 显示商家住宅 IP；各协议节点都能连。

**常见错法：**

- 代理挂了还指望自动回直连：配了上游后代理不可用时，该节点走上游的
  入站全部连不上；清空上游地址才恢复直连。配之前先确认商家代理可用。
- 用户名填了、密码空着：校验直接失败，整次配置不应用。用户名与密码
  要么都填、要么都空。

> 💡 **专业建议——上游默认用“跟随节点”，不要逐个入站各配各的。**
> 一个节点配一个节点级上游、全部入站跟随它，是最好管的形态：换商家
> 只改一处，排障时出口只有一个。**例外只有两种**：① 某个入站要走不
> 同的出口（例如某条入站专走另一家住宅代理），才给这一个入站配自定义
> 上游；② 某个入站明确不要走代理（例如管理类入站），才给它选直连。
> 不要为了“精细”给每个入站都配自定义上游——上游地址一变要改五六处，
> 漏一处就是一条入站出口不对，查起来很费时间。依据：
> `client.go` 的三模式（follow／custom／direct）与老面板回落规则；
> 自定义上游校验不过时整次渲染失败（不是只跳过一个入站）。
>
> 💡 **专业建议——配上游前先验代理本身，再验出口。**
> 顺序别反：先拿商家给的测试方法确认代理本身可用（地址、端口、账号
> 都对），再配到面板里、等 60 秒、查出口 IP。直接配上去再查，出口不
> 对时分不清是代理本身坏了、还是 agent 渲染错了、还是跟随模式没生效。
> 代理挂了没有自动回直连：这是设计（配了上游就是明确要走它），不是
> bug；真住宅出口是否生效，须用真实流量验一次（查出口 IP），只看
> “已连接”不算验过。依据：上游不可用时走上游的入站全部连不上
> （无回落，见本章常见错法）；跟随模式出口验证待真机实测（用户已定
> 先放后面，等有上游节点再验）。

---

## 10 内存看门狗与节点日志

### 新手必看

**为什么要有看门狗：** 核心进程内存涨起来不处理，轻则节点变慢、重则机器
被 OOM 杀掉。看门狗每 60 秒随拉配置周期读两个核心的内存，超标了就重启
那个核心，不用你半夜上机。

**看门狗规则（固定值与可配值分开记）：**

| 项 | 值 | 能不能改 |
|---|---|---|
| 检查周期 | 每 60 秒，随拉配置周期 | 不能改 |
| 触发百分比（默认） | 单核心超总内存 35% | 能改，10–90 |
| 连续超标次数（默认） | 连续 3 次 | 能改，1–10 |
| 总开关（默认） | 开 | 能改，关了整个停工 |
| 冷却 | 每核心 10 分钟内最多重启 1 次 | 不能改，写死 |
| 停手 | 1 小时内同一核心重启 3 次后停手，改写 `watchdog_alert` 进上报的 health（面板发 Telegram，agent 不直连 Telegram） | 不能改，写死 |

- 开关、比例、次数由面板随节点配置下发（`watchdog_enabled`／
  `watchdog_threshold_percent`／`watchdog_consecutive`），没下发时默认
  开、35%、3 次；比例钳在 10–90、次数钳在 1–10；改配置下次拉配置即
  生效，不用重启 agent。
- 开关关了时看门狗整个停工：不读内存、不重启、不告警；再打开后按原来
  的值继续跑。
- 内存读法：`/proc/<pid>/stat` 字段 24（RSS），比例按 `/proc/meminfo`
  的 MemTotal 算。

**节点日志：** 每核心 stdout／stderr 接各自的 200 行环形缓冲，只留错误级
行（Xray `[Error]`、sing-box `level=error`），访问日志不进缓冲。回环
接口 `GET /logs?core=xray|sing-box&n=200` 供本机调试，每 60 秒上报里每
核心最多捎带最近 50 行错误日志给面板（面板做节点页查看器）。节点失联
时面板标“节点失联，最近日志为 X 分钟前”。

**看到什么算好：** 正常几十 MB，默认 35% 平时根本触发不了；面板节点详情
里两个核心的内存数字是几十 MB；日志查看器里没有成片的错误行。

**常见错法：**

- 看门狗触发了就调高阈值：先看 `/logs` 找原因（配置错、证书错、端口
  冲突都会让核心反复重启、内存跟着涨），调阈值只是把告警推迟。
- 把日志当访问日志查：环形缓冲里只有错误行，想查某次连接的访问记录
  这里没有，去 `journalctl` 看完整输出。

> 💡 **专业建议——看门狗保持默认 35%／3 次，不要调低。**
> 两个核心正常只占几十 MB（实测 agent＋双核心待机总计约 47MB），35%
> 在 1GB 机器上约是 350MB 一个核心，平时根本碰不到，是“真出问题才动
> 手”的线。**不要调低到 10%–15%**：低配机上系统缓存一涨就误触发，
> 核心被反复重启、正在用的连接跟着断，比内存涨本身更伤。**不要调高
> 到 80%–90%**：等它触发时机器可能已经被 OOM 先杀掉了。触发后先查
> 原因（第 14 章），连续触发 3 次停手告警是让你去看机器、不是让你把
> 开关关掉。例外：机器内存特别小（512MB 以下）且核心常驻内存确实接
> 近 35% 时，再把阈值往上调一档（例如 50%），并同时看是不是入站配得
> 太多。依据：`watchdog.go` 默认值（开、35%、3 次）与固定规则
> （10 分钟冷却、1 小时 3 次停手）；实测待机内存约 47MB。

---

## 11 自升级

### 新手必看

**为什么要自升级：** 面板设了目标 agent 版本后，节点自己下载新版、验签、
换文件、重启，不用你逐台 SSH 升级。目标版本是全局的（全网节点同一个
目标版本），没有逐台灰度。

**一步一步（面板里设目标版本，agent 自己完成剩下步骤）：**

1. 面板设置页 → 系统选项卡 → “检查更新”卡片下面“目标 agent 版本”一栏，
   填如 `0.1.16` → 点“保存目标版本”。保存时面板当场去 GitHub 拉
   amd64／arm64 两个 `.sha256` 校验，拉不到或版本不存在时报错、不保存。
   留空＝不升级（清除目标后，各节点不再自动升级）。
2. 节点拉到目标版本 → 按自己架构下载对应二进制 → 验 SHA-256（对不上就
   停、旧版原地不动）→ 换之前留 `.bak` → 换完先跑 `node-backend version`
   核对是目标版本 → 停 Xray／sing-box → 重启自己 → 新版启动后数个拉取
   周期内完成一次成功拉取＋核心在跑才算成功。
3. 只升不降（目标低于等于当前时不动作）；下载、验 SHA、换文件全程代理
   不断，中断只在重启那一段（在途连接会断；内存里没上报的一个 60 秒
   流量窗口会丢，已落盘的数据不受影响）。
4. 升级失败自动回滚旧版（`.bak` 换回来再重启），并记失败、冷却 24 小时
   内不再试同一版本（目标版本改了就解除）。

**自升级重启修法（0.1.16，修 0.1.15 线上故障）：**

- 故障：0.1.14 的重启方法用 setsid 起 detached 的 `systemctl restart`
  后立刻退出；子进程还留在服务 cgroup 里，停服务时被一起杀掉，重启从
  没跑起来；unit 又是 `Restart=on-failure`，exit 0 不重启。三台节点都
  死过约 5 分钟，靠手动 `systemctl start` 救回。
- 修法：systemd 下直接 `os.Exit(42)`，由 `Restart=on-failure` 把服务拉
  起来（新二进制已换好）。42 是与崩溃（exit 1）可区分的退出码，新装
  unit 里 `RestartForceExitStatus=42` 作显式契约；旧 unit 没有这行也能
  工作（on-failure 对任何非零退出都重启），所以现网节点不用换 unit。
  删节点仍 exit 0、服务保持停止，不被重启。非 systemd 环境回落旧的
  detached systemctl restart，起不来则返回错误、agent 继续跑旧镜像并
  按 backoff 记失败。

**看到什么算好：** 面板节点详情里 agent 版本变成目标版本；升级期间节点
只断了重启那一段，随后恢复在线；`node-backend version` 输出目标版本。

**常见错法：**

- 升级中途手动 `systemctl start`：升级重启是 exit 42 后 systemd 自己拉
  起，中间有几秒空档是正常的；手动再起一次可能顶掉正在进行的重启。
- 删了 `.bak` 文件：它是升级失败回滚用的旧版备份，升级成功后再删也不
  迟，升级期间不要动它。
- 目标版本填了旧版想“降级”：只升不降，填了低于等于当前的版本不会有
  任何动作。

> 💡 **专业建议——升级前先确认面板侧字段已合入，再设目标版本。**
> agent 新版可能带新的上报字段（例如 0.1.16 的 `ipv6`），面板没合入对
> 应字段时上报会被面板以 400 拒掉（见第 7 章）。顺序是：先升面板到已
> 合入新字段的版本，再设 agent 目标版本；不要反过来。升级后先看一台
> 节点的版本与在线状态，没问题再等其余节点自己跟上来——目标版本是
> 全局的，所有节点都会升，但每台的下载与重启有先后，不要在第一台还没
> 验证完时就去动第二台。依据：`upgrade.go`（只升不降、验 SHA、留
> `.bak`、失败回滚、24 小时冷却）与第 7 章的新字段规矩。

---

## 12 备份与恢复

### 新手必看

**为什么要备份 agent：** 面板挂了可以重建，节点机的入网证书与配置丢了
就要重新 join。备份就是给节点机留一条“原地恢复”的路，不用重新登记
节点、不用重新发订阅。

**备份什么（只备这两处，别的都是生成文件）：**

| 路径 | 是什么 | 丢了会怎样 |
|---|---|---|
| `/etc/node-backend/`（整个目录） | config.json、入网证书、入站证书、渲染出的 xray.json／sing-box.json、spool.json | 丢了要重新 join（见下） |
| `/var/lib/node-backend/state.json` | 上次成功拉取的配置版本与 etag | 丢了只会多拉一次全量配置，不影响运行 |

`/etc/node-backend/` 里最重要的是 `config.json` 与 `certs/`（入网证书
`node.crt`／`node.key`＋入站证书 `<ref>.crt`／`.key`）。`xray.json` 与
`sing-box.json` 是渲染出来的生成文件，恢复后下次拉配置会重新生成，
备不备都行；`spool.json` 是未确认的流量窗口，丢了最多丢一个 60 秒窗口
（面板按窗口去重，恢复旧 spool 也不会重复计费）。

**一步一步（备份）：**

1. 节点机上用 root 把上面两个路径拷出来，存到面板机或你自己的备份位置。
   证书私钥是 0600 权限，备份文件同样不要放进公开位置、不要发给别人。
2. 备份里不要只备 `config.json` 不备 `certs/`：两者要成对恢复，
   `config.json` 里的 `cert_file`／`key_file` 指的就是 `certs/` 里的
   文件，缺一半恢复后启动失败。

**一步一步（恢复）：**

1. 新机器（或重装后的机器）上先装好系统与 systemd，再把备份的
   `/etc/node-backend/` 与 `/var/lib/node-backend/state.json` 原样放回
   去，权限保持 0600（证书与配置文件）与 0644（目录）。
2. 装 agent 二进制与 systemd 单元（跑一遍第 2 章的安装脚本会覆盖
   join——**不要这样做**；只装二进制与单元：把 Release 里的
   `node-backend` 放到 `/usr/local/bin/`，把 `node-backend.service`
   放到 `/etc/systemd/system/`，`systemctl daemon-reload` 后
   `systemctl enable --now node-backend`）。
   更稳妥的做法是：恢复文件后直接 `systemctl start node-backend`，
   等 60 秒看它拉到配置、面板里节点重新在线。
3. 核对：`node-backend version` 输出 0.1.20，`/health` 返回
   `"ok":true`，面板节点详情里配置版本与之前一致。

**证书丢了怎么办（没有备份时）：**

- 入网证书丢了：不要从别的节点复制证书——每台节点的证书 CN 是
  `node-<id>`，按节点 ID 区分，复制来的证书对不上。正确做法是面板里
  重新生成一行安装命令，在这台机器上重跑 join（新令牌、新证书），
  节点 ID 保持原来的，订阅不用重发。
- 入站证书丢了：不用手动处理。面板每次拉配置都会把证书数组重新下发，
  agent 的 `syncCerts` 会重新写盘，下次拉配置自动补上。

**看到什么算好：** 恢复后 60 秒内面板节点重新在线，配置版本与备份前一致，
客户端不用重新导入订阅。

**常见错法：**

- 只备了 `xray.json`：它是生成文件，恢复它没有用；要备的是
  `config.json`＋`certs/`。
- 备份文件权限放宽了：证书私钥 0600，备份拷出来后权限也要保持只有
  root 能读，不要 `chmod 644` 后留在共享目录。
- 恢复后又跑了一遍完整安装命令：安装命令会重新 join、换掉证书，旧备
  份的证书随即作废。恢复与重装二选一，不要两个都做。

> 💡 **专业建议——备份取舍：备“身份”，不备“生成物”。**
> 值得备份的只有两样：**身份**（`config.json`＋`certs/`，丢了要重新
> join）与**状态**（`state.json`，丢了只多拉一次）。`xray.json`、
> `sing-box.json` 是渲染产物，`spool.json` 是未确认窗口，这三样丢了
> 都能由下次拉配置／上报自动重建，备份清单里不用占位置。备份频率：
> join 成功后备一次，之后只有换过面板地址或节点 ID 才需要重新备——
> 日常入站与用户的变化都在面板侧，不在节点机上，节点机文件本身不常
> 变。恢复时先恢复文件、再启动服务、等 60 秒看面板在线，不要恢复完
> 立刻又跑安装命令（会把刚恢复的证书换掉）。依据：文件表（附录 B）
> 与 `syncCerts`（入站证书随配置重下发）、`join.go`（入网证书只在
> join 时写盘）。
>
> 💡 **专业建议——证书私钥只备一份、只存可信处。**
> `node.key` 是这台节点的身份私钥，泄露了别人能冒充这台节点向面板拉
> 配置。备份只存一份、存在你信任的备份位置（面板的异地备份或你自己的
> 加密备份），不要放进公开仓库、不要发到群里、不要留在节点机的
> `/tmp` 里。怀疑泄露时，在面板里重新生成安装命令、重跑 join 换一套
> 新证书，旧证书随即作废。依据：证书与私钥均为 0600（`join.go`）、
> 入网令牌一次性（第 3 章）。

---

## 13 监控与告警

### 新手必看

**为什么 agent 自己不发告警：** agent 不直连 Telegram、不发邮件、不调
外部监控。所有告警都由面板根据 agent 上报的健康数据发（面板发
Telegram）。agent 的责任是每 60 秒准时上报、健康字段写对。

**agent 侧能提供的监控信号（面板用它们告警）：**

| 信号 | 来源 | 面板看到什么算告警 |
|---|---|---|
| 节点离线 | 60 秒上报停了 | 面板里节点变红、显示最后上报时间 |
| 核心停了 | `xray_running`／`singbox_running` 为 `false` | 面板显示核心未运行＋`last_error` |
| 看门狗停手 | `watchdog_alert` 非空 | 面板发 Telegram 提醒 |
| 证书缺失 | 入站被跳过、日志里有缺证书记录 | 面板节点详情里入站缺失（证书未到位） |

**一步一步（节点机上自查监控信号）：**

1. `curl -s 127.0.0.1:18081/health`：看 `xray_running`、
   `singbox_running` 与 `last_error`。
2. `journalctl -u node-backend --no-pager -n 50`：看最近一次拉取与应用
   有没有报错。
3. 面板节点详情：看最后上报时间是不是 60 秒以内、流量数字动不动。

**看到什么算好：** 最后上报时间在 60 秒以内；两个核心在跑；
`last_error` 为空；看门狗没有告警。

**常见错法：**

- agent 没上报就去调面板告警阈值：先修上报（见第 14 章拉取类故障），
  信号都没有时调阈值没有用。
- 把 `watchdog_alert` 当普通日志忽略：它是 1 小时内同一核心重启 3 次
  后的停手信号，出现时要去看机器（见第 10 章）。

> 💡 **专业建议——监控分两层，不要只盯一层。**
> 第一层是面板：节点离线、核心停了、看门狗告警，都由面板发 Telegram，
> 这是值班的眼睛。第二层是节点机自查：每月看一次 `journalctl` 与
> `/health`，确认没有悄悄涨的 `xray_restarts`（反复崩溃的早期信号）。
> 只盯面板会漏掉“还在线、但核心一直在重启”的半坏状态；只盯节点机
> 会漏掉“agent 整个挂了、连日志都不写了”的全坏状态。依据：健康字段
> 表（第 7 章）与看门狗停手规则（第 10 章）。

---

## 14 排查与常见问题

### 新手必看

**排查的总顺序：** 先看面板节点状态 → 再看节点机 `/health` → 再看
`journalctl` 最近日志 → 再看 `/logs` 错误行。不要一上来就重启服务、
重装节点——重启会清掉现场，日志里的错误原因就没了。

**一步一步（通用排障流程）：**

1. 面板节点详情：最后上报时间是不是 60 秒以内？`xray_running` 是不是
   `true`？`last_error` 写了什么？
2. 节点机上跑 `curl -s 127.0.0.1:18081/health`，核对版本与核心状态。
3. 节点机上跑 `journalctl -u node-backend --no-pager -n 100`，找最近
   的 `ERROR`／`failed` 行。
4. 按下面分表对号入座，修完等一个 60 秒周期，看面板状态变没变。

### 进阶

**分表（按现象查）：**

| 现象 | 可能原因 | 怎么做 |
|---|---|---|
| 面板节点一直离线 | agent 没跑；面板地址不通；入网证书不对 | 节点机上 `systemctl status node-backend --no-pager` 看服务状态；`journalctl` 看拉取报错；证书问题重跑 join（第 3 章） |
| `/health` 返回 `xray_running:false`，`last_error` 有渲染报错 | 入站端口冲突；证书缺失；配置校验不过 | 看 `last_error` 原文：端口冲突去面板改入站端口；证书缺失等面板下发证书（第 3 章）；校验报错按原文改面板配置 |
| 入站建了、客户端连不上 | 防火墙没放行；端口被占；证书没到位 | 云厂商安全组与本机防火墙 TCP／UDP 各放一次；`ss -tlnp` 看端口谁在占；证书缺失时入站会被跳过（第 3 章） |
| 流量数字不动 | 上报失败；spool 在重放 | `journalctl` 看上报报错；spool 超 24 小时未确认会丢弃并记错误（第 7 章） |
| 升级后版本没变 | 目标版本低于等于当前（只升不降）；下载或验 SHA 失败 | 面板目标版本填高于当前的版本；`journalctl` 看升级失败原因，失败会回滚 `.bak` 并冷却 24 小时（第 11 章） |
| 看门狗频繁重启核心 | 核心内存真超了；配置错导致反复崩溃 | 先看 `/logs` 错误行找原因，不要直接调高阈值（第 10 章） |
| join 失败 | 令牌过期／不对；节点 ID 错；面板地址错 | 面板重新生成安装命令再跑；不要按状态码数字对号入座，看报错文字里的面板原因（第 3 章） |
| `POST /reload` 没效果 | 面板侧配置本来就没变；拉取失败 | `journalctl` 看这次拉取的结果；面板状态要等下次 60 秒上报才刷新（第 6 章） |
| 订阅里没有新节点 | 节点没进订阅分组；客户端没拨开关 | 面板订阅用户与分组里确认节点已勾选；客户端刷新订阅后拨一次开关再测速（第 4 章） |
| HY2／TUIC 连不上、VLESS 正常 | UDP 没放行；跳跃段没放行 | 安全组与防火墙放行 UDP 443 与跳跃段 UDP（第 8 章）；TCP 通不等于 UDP 通 |

**停止、再启动、重启，分清用途再跑命令：**

- 下面这条命令的作用是查看服务状态（只看，不动服务）：
  ```bash
  systemctl status node-backend --no-pager
  ```
- 下面这条命令的作用是停止服务（停掉 agent 与两个核心，改配置前用）：
  ```bash
  systemctl stop node-backend
  ```
- 下面这条命令的作用是启动服务（启动 agent，启动后它自己拉配置、起核心）：
  ```bash
  systemctl start node-backend
  ```
- 下面这条命令的作用是重启服务（先停再起一次完成，改了本地配置或换了
  二进制后用）：
  ```bash
  systemctl restart node-backend
  ```
- `status` 与 `restart` 的用途要分清：status 只看、不动；restart 先停
  再起、让改动生效。

> 💡 **专业建议——排障时先保现场，再动手。**
> 服务异常时，先 `journalctl -u node-backend --no-pager -n 200` 把日志
> 存一份、再 `curl -s 127.0.0.1:18081/health` 与
> `curl -s "127.0.0.1:18081/logs?core=xray&n=200"` 各存一份，然后再
> 重启、再改配置。重启会清掉内存里的已应用用户集与最近错误，现场没
> 了就只能靠猜。`last_error` 与 `/logs` 的错误行是第一手证据，面板
> 详情页的状态是第二手——两处说法不一致时，以节点机上的为准。依据：
> 健康字段 `last_error`（第 7 章）与日志环形缓冲只存最近 200 行错误
> 行（第 10 章）。

---

## 附录 A 目录布局

```
cmd/node-backend/    agent 源码
  main.go            子命令分发、版本号常量（Version = "0.1.20"）
  join.go            入网换证（POST /api/v1/node-backend/join）
  client.go          mTLS 客户端与配置拉取（入站／用户／上游／看门狗／跳跃段类型）
  run.go             60 秒轮询、状态文件与配置应用
  config.go          配置读写（0600，原子写）与默认值
  certs.go           入站证书随配置下发、写盘与变更触发
  xray.go            Xray 配置渲染与校验（REALITY／XHTTP／TLS／Trojan／SS／SOCKS5）
  singbox.go         sing-box 配置渲染（HY2／TUIC／AnyTLS）与 V2Ray API stats 查询
  alter.go           用户差量与 AlterInbound（`xray api adu`／`rmu`）
  stats.go           QueryStats 读取与窗口增量计算（`xray api statsquery`）
  traffic.go         流量上报、本地 spool、健康块、/proc 采样
  hop.go             端口跳跃 DNAT 规则（nft/iptables 幂等重建，0.1.16）
  ipv6.go            本机全球单播 IPv6 探测（0.1.16）
  supervisor.go      双核心子进程监管（拉起、看护、重启、退避）
  control.go         回环控制接口（/health、/reload、/restart-core、/relay-config、/logs）
  relay.go           中转代写：收面板的 realm config.toml、校验、写盘、重启 realm
  watchdog.go        内存看门狗（0.1.15）
  logbuffer.go       每核心 200 行错误行环形缓冲
  upgrade.go         自升级（下载、验 SHA、换文件、exit 42 重启、回滚）
  v2rayapi/          sing-box V2Ray API 的 gRPC 生成代码（stats.pb.go、stats_grpc.pb.go、doc.go）
  testdata/          测试辅助文件（mock_socks5.py）
  *_test.go          各模块测试（main_test.go、xray_test.go、alter_test.go、
                     stats_test.go、traffic_test.go、supervisor_test.go、
                     control_test.go、hop_test.go、ipv6_test.go、certs_test.go、
                     logbuffer_test.go、singbox_test.go、upgrade_test.go、
                     watchdog_test.go、upstream_mode_test.go、
                     upstream_per_inbound_test.go、upstream_test.go、
                     relay_test.go）
node-backend.service systemd 单元（Restart=on-failure，RestartForceExitStatus=42）
install-node-backend.sh 一键安装脚本（头注释与 VERSION 均为 0.1.20）
go.mod               module github.com/nbbk/zhexuexi-node-backend, go 1.22.2
                     直接依赖：google.golang.org/grpc v1.64.0、
                     google.golang.org/protobuf v1.34.2
                     （间接依赖：golang.org/x/net、x/sys、x/text、
                     googleapis/rpc genproto）
```

**依赖说明（B4，如实写）：** agent 不是“只用标准库、无第三方依赖”。
`go.mod` 的直接依赖是 gRPC v1.64.0 与 protobuf v1.34.2，用在 sing-box
侧的 V2Ray API stats 查询（`singbox.go` 用 gRPC 客户端调
`QueryStats`，生成代码在 `v2rayapi/`）。Xray 侧的热同步与流量统计走
`xray api adu`／`rmu`／`statsquery` 子命令，不经过 gRPC 库。编译仍是
静态二进制（`CGO_ENABLED=0 go build`），不依赖 glibc。

## 附录 B 配置与状态文件

| 文件 | 说明 |
|---|---|
| `/etc/node-backend/config.json` | join 写入：`panel_url`、`node_id`、`cert_file`、`key_file`、`insecure`（0600）；可配 `xray_path`、`xray_config_path`、`control_addr`、`api_port`、`spool_path`、`singbox_path`、`singbox_config_path`、`realm_config_path`、`realm_bin`（不填用默认值，见第 5 章） |
| `/etc/node-backend/xray.json` | agent 渲染出的 Xray 配置（0600，原子写，先 `xray run -test` 校验；热应用成功后也写盘，与运行态一致） |
| `/etc/node-backend/sing-box.json` | agent 渲染出的 sing-box 配置（0600，原子写；HY2／TUIC／AnyTLS 入站） |
| `/etc/node-backend/spool.json` | 未确认的流量窗口（0600）；上报成功后清空，超 24 小时未确认的丢弃 |
| `/etc/node-backend/certs/node.crt` | 入网换来的客户端证书，ECDSA P-256，CN=`node-<id>`（0600） |
| `/etc/node-backend/certs/node.key` | 客户端证书私钥（0600） |
| `/etc/node-backend/certs/<ref>.crt` | 面板随配置下发的入站证书（`ref` 编号，0600） |
| `/etc/node-backend/certs/<ref>.key` | 入站证书私钥（0600） |
| `/var/lib/node-backend/state.json` | 上次成功拉取：`{"config_version": 1, "etag": "\"...\"", "last_pull": "RFC3339"}`（0600） |
| `/usr/local/bin/node-backend` | agent 二进制 |
| `/usr/local/bin/xray` | Xray-core v26.11.9 |
| `/usr/local/bin/sing-box` | sing-box 1.14.4 自编译版（带 V2Ray API） |
| `/etc/realm/config.toml` | realm 配置（只在同机装了 realm 时由 agent 代写，0644；默认路径，可配 `realm_config_path`） |
| `/usr/local/bin/realm` | realm 二进制（只在同机装了 realm 时用到；默认路径，可配 `realm_bin`） |
| `/etc/systemd/system/node-backend.service` | systemd 单元 |

`--config-dir`／`--state-dir` 可改路径（测试时指到临时目录）。

## 附录 C 本地开发

```bash
export PATH=$HOME/workspace/toolchains/go/bin:$PATH
go vet ./...
go test ./...
CGO_ENABLED=0 go build -o node-backend ./cmd/node-backend
```

发版检查（每次发版四处同步，不要漏）：`cmd/node-backend/main.go` 的
`Version` 常量、安装脚本的 `VERSION` 与头注释、Release 资产名里的版本号、
本文档头部的当前版，四处一致才算同步。

## 附录 D DNS 说明（agent 侧的边界）

agent 渲染的 Xray 与 sing-box 配置里**没有 DNS 段**：agent 代码里没有
DNS 相关字段与渲染逻辑，`config.json` 里也没有 DNS 配置项。DNS 的行为
分两处，不在 agent 的配置范围内：

- **有上游时：** 目标域名由上游代理端解析（Xray 与 sing-box 的 socks
  出站把目标域名直接发给代理，节点本地不解析）。这是 agent 侧唯一与
  DNS 有关的行为，已在真机上验证过（Xray 26.11.9 与 sing-box 1.14.4）。
- **无上游时：** 由核心按默认方式解析，agent 不干预。
- **客户端侧 DNS**（订阅里的 DNS 段、fake-ip、DoH）：由面板订阅与客户
  端决定，不在 agent 配置里；客户端 DNS 出问题时不要来改 agent。

所以：不要在 `config.json` 里找 DNS 字段，不要手动往 `xray.json`／
`sing-box.json` 里加 DNS 段——下次拉配置会被覆盖掉。DNS 相关问题先分
清是“节点出口解析”（看上游模式，见第 9 章）还是“客户端解析”（看客户
端与订阅配置），再动手。

---

示例里的域名、IP、UUID、令牌均为假的（`example.com`、
`203.0.113.1`、`11111111-2222-3333-4444-555555555555`、
`join_11111111111111111111111111111111`）。
