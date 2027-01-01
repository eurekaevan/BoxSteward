# boxsteward

一个面向 Linux 服务器的 sing-box 部署与管理脚本。脚本提供中文交互菜单，可从官方软件源安装稳定版 sing-box，生成 **VLESS Reality + Hysteria2 + AnyTLS + TUIC** 四组入站，每个入站提供 **google、ai、other、native** 四个认证身份。客户端按业务选择节点，服务端按认证身份确定出口。

同时提供配置编辑、待应用配置、事务回滚、防火墙归属管理、端口跳跃、备份恢复、内核更新和卸载等日常运维功能。

> 源码入口是 `boxsteward.sh`，Python 逻辑位于 `lib/boxsteward/`；可打包生成独立发布脚本。测试使用隔离环境，不会修改本机真实部署。

---

## 功能特性

- **交互菜单**：分组菜单、彩色状态提示、运行概览卡片、待应用修改提醒。
- **官方源安装**：通过 sing-box 官方 APT / DNF 软件源安装稳定版，不手动覆盖可执行文件。
- **四种协议**：
  - VLESS Reality（TCP）
  - Hysteria2（UDP，Salamander 混淆，自签证书）
  - AnyTLS（TCP，自签证书）
  - TUIC（UDP / QUIC，自签证书）
- **四个固定出口**，默认四协议共 16 个逻辑节点，不增加监听端口。
  - `google`、`ai`、`other` 分别使用三组独立上游，每组可选 SOCKS5 或 HTTPS。
  - `native` 使用 VPS 原生出口。获发该身份的客户端能使用服务器公网 IP，请单独管理凭据。
  - 支持保留旧 `main` 用户和现有自动分流的兼容迁移。
- **协议管理**：支持删除单个入站、重新添加四种受管协议，以及只保留部分协议运行。
- **配置编辑**：支持逐字段编辑、完整 JSON 编辑、逐项开关和字段移除。
- **待应用配置**：修改先进入 `deployment/pending`，确认后执行 `apply` 才生效。
- **事务与回滚**：失败时恢复配置、证书、客户端资料和原服务状态。
- **防火墙归属管理**：只添加和删除本脚本记录的放行规则，不清理管理员自己的规则。
- **端口跳跃**：为 Hysteria2 生成独立 systemd + UDP 重定向服务。
- **备份与恢复**：带清单和 SHA-256 校验的私有备份包。
- **客户端资料**：生成分享链接、sing-box outbound JSON、Clash / Mihomo proxies YAML 和证书指纹。
- **日志隐私**：sing-box 日志级别默认 `warn`，避免记录访问域名；可用 `LOG_LEVEL` 或 `set-log-level` 调整。
- **握手目标回退**：Reality 默认握手域名不可用时，自动尝试备选域名，并校验 TLS 1.3、h2 和证书。
- **安全默认值**：凭据随机生成，配置和客户端目录默认仅 root 可读；错误输入不会写入运行配置。

---

## 系统要求

- Linux + systemd
- root 权限（`sudo`）
- 支持以下包管理器之一：
  - `apt-get`：Debian、Ubuntu 等
  - `dnf5` / `dnf`：Fedora、RHEL 兼容发行版
- sing-box **1.14 或更高版本**
- 需要联网访问：
  - sing-box 官方软件源与 GPG 密钥
  - 仅兼容旧版自动分流时需要访问原规则集下载地址
  - Reality 握手目标（默认 `la.mirrors.clouvider.net:443`，不可用时自动尝试备选域名）
  - 公网 IP 探测源（`api.ipify.org`、`icanhazip.com`、`ifconfig.me`、`checkip.amazonaws.com`，未指定 `SERVER_IP` 时使用）
- 安装时会自动安装依赖：`curl`、`ca-certificates`、`openssl`、`python3`、`iproute2` / `iproute`、`diffutils`（提供更新校验使用的 `cmp`）

> 脚本不会自动安装或接管 UFW / firewalld；检测到已启用的管理工具时才会添加本脚本拥有的规则。
> 开启端口跳跃但系统没有 nftables / iptables 时，脚本会通过系统包管理器安装 nftables。

---

## 快速开始

### 1. 获取脚本

从 [GitHub Releases](https://github.com/eurekaevan/BoxSteward/releases) 的同一版本下载 `boxsteward.sh` 和 `SHA256SUMS`。将两者放在同一目录，并在运行前核对校验值。

```bash
sha256sum --check SHA256SUMS
```

需要编辑或自行构建时，可以克隆源码。源码入口和 `lib/` 需保持在同一目录。

```bash
git clone https://github.com/eurekaevan/BoxSteward.git boxsteward
cd boxsteward
python3 -B scripts/build_release.py
```

生成的 `dist/boxsteward.sh` 内嵌所需模块，可单独复制到服务器运行。打包保留源码顶部的默认参数，因此修改默认值后需重新打包。

维护者可在 GitHub **Actions → Build boxsteward release → Run workflow** 手动构建。默认只生成可下载的 Artifact。要公开发布，请在默认分支运行并勾选 `publish`。工作流按台北日期生成 `YYYY-MM-DD` 标签，上传独立脚本和校验文件；同一天多次发布时自动追加 `-2`、`-3` 后缀，避免覆盖已有版本。工作流需先进入默认分支，手动入口才会出现。

### 2. 进入管理菜单

```bash
sudo bash boxsteward.sh
```

不带参数或使用 `menu` 会进入中文管理菜单；在非交互环境中运行 `menu` 会显示帮助而不是等待输入。

菜单和状态输出会在终端中使用颜色强调状态与风险；重定向、`TERM=dumb` 或设置 `NO_COLOR` 时自动切换为纯文本，便于日志和脚本处理。

### 3. 安装

在菜单中选择「安装」，或非交互执行：

```bash
sudo env \
  AI_SOCKS_HOST=ai-upstream.example AI_SOCKS_PORT=1080 \
  AI_SOCKS_USER=ai-user AI_SOCKS_PASS='ai-pass' \
  GOOGLE_SOCKS_HOST=google-upstream.example GOOGLE_SOCKS_PORT=1080 \
  GOOGLE_SOCKS_USER=google-user GOOGLE_SOCKS_PASS='google-pass' \
  OTHER_SOCKS_HOST=other-upstream.example OTHER_SOCKS_PORT=1080 \
  OTHER_SOCKS_USER=other-user OTHER_SOCKS_PASS='other-pass' \
  SERVER_IP=203.0.113.10 \
  bash boxsteward.sh install
```

上面仅演示非交互参数形式。生产环境不建议把真实密码直接写在命令行中，可改用下方的 `0600` 环境文件方式，避免密码进入 shell 历史和进程参数。

也可以交互安装，脚本会提示端口、代理协议和连接参数。安装前会确认：

- `/etc/sing-box/config.json` 必须不存在
- `sing-box.service` 不得处于运行状态
- 部署目录和 `boxsteward` 不得已存在
- 目标端口未被占用
- 代理上游认证和 CONNECT 可用，HTTPS 同时校验 TLS 证书
- Reality 握手目标 TLS 1.3、h2 与证书校验通过；显式指定 `REALITY_DOMAIN` 时只检查该域名，否则按默认及备选列表依次尝试

安装完成后会自动安装快捷命令：

```bash
sudo boxsteward
```

`boxsteward` 实际执行的是 `/var/lib/sing-box/deployment/manager.sh`。安装或更新快捷命令时会自动打包，因此已安装入口不依赖原仓库目录，现有事务回滚也覆盖打包失败。

旧部署可运行 `sudo bash boxsteward.sh setup-manager` 安装新命令。旧 `sb-manager` 入口仍可调用同一份管理脚本，现有配置、防火墙归属记录与备份目录也继续使用。已安装的部署后续可直接通过 `sudo boxsteward self-update` 从 GitHub Releases 校验并更新管理脚本本身。

---

## 安装后的目录

| 路径 | 说明 |
| --- | --- |
| `/etc/sing-box/config.json` | 当前生效的服务端配置 |
| `/var/lib/sing-box/deployment/` | 部署数据目录（权限 0700） |
| `/var/lib/sing-box/deployment/tls/` | 托管证书与私钥 |
| `/var/lib/sing-box/deployment/rules/` | 旧版兼容模式的业务规则集 |
| `/var/lib/sing-box/deployment/client/` | 按需生成的客户端资料 |
| `/var/lib/sing-box/deployment/pending/` | 待应用修改（未生效） |
| `/var/lib/sing-box/deployment/hopping.json` | Hysteria2 端口跳跃状态 |
| `/var/lib/sing-box/deployment/firewall-owned.json` | 本脚本拥有的防火墙规则记录 |
| `/usr/local/bin/boxsteward` | 快捷管理入口 |
| `/etc/systemd/system/sing-box-hopping.service` | 端口跳跃服务（启用时生成） |
| `/var/backups/sing-box-deploy/` | 默认备份目录 |
| `/usr/bin/sing-box` | 官方软件包安装的内核 |

> `client/` 目录是可删除、可重新生成的导出结果，不参与读取服务端配置。`config.json` 才是节点配置的依据。

---

## 默认端口

| 协议 | 传输 | 默认端口 |
| --- | --- | --- |
| VLESS Reality | TCP | `443` |
| Hysteria2 | UDP | `443` |
| AnyTLS | TCP | `8443` |
| TUIC | UDP | `10443` |

端口约束：

- AnyTLS 与 VLESS 不能使用相同 TCP 端口
- TUIC 与 Hysteria2 不能使用相同 UDP 端口
- 端口范围：`1–65535`

---

## 配置修改流程

除安装和恢复外，协议、端口、代理出口、凭据和跳跃设置的修改都会先写入待应用区：

```text
修改 → deployment/pending → 校验 → apply → 更新服务 / 防火墙 / 跳跃规则
```

常用命令：

```bash
# 应用待应用修改并重启服务
sudo bash boxsteward.sh apply

# 丢弃待应用修改
sudo DISCARD_CONFIRM=YES bash boxsteward.sh discard-pending

# 查看运行状态、真实版本、已确认运行配置和待应用配置
sudo bash boxsteward.sh summary
```

说明：

- `apply` 会先校验配置；失败会自动回滚并保留待应用修改。
- 如果已应用配置在暂存后被其他操作修改，`apply` 会拒绝覆盖。
- 存在待应用修改时，恢复、卸载等破坏性操作会被拒绝。
- 安装后建议先执行 `show` 查看节点资料，再导入客户端。

### 逐字段编辑

```bash
# 修改字段（值必须是合法 JSON）
sudo bash boxsteward.sh edit-field vless /tls/handshake_timeout '"15s"'

# 布尔开关
sudo bash boxsteward.sh edit-field tuic /zero_rtt_handshake true

# 移除字段
sudo bash boxsteward.sh edit-field tuic /heartbeat :remove

# 使用编辑器完整编辑入站 JSON
sudo bash boxsteward.sh edit-protocol vless

# 指定编辑器
sudo VISUAL=vim bash boxsteward.sh edit-protocol vless
```

字段路径使用 JSON Pointer（例如 `/tls/reality/handshake/server_port`）。完整编辑默认使用 `nano`，可通过 `VISUAL` / `EDITOR` 覆盖。

---

## 常用命令

### 服务与状态

```bash
sudo bash boxsteward.sh status
sudo bash boxsteward.sh logs
sudo bash boxsteward.sh check
sudo bash boxsteward.sh diagnose
sudo bash boxsteward.sh start
sudo bash boxsteward.sh stop
sudo bash boxsteward.sh restart
```

- `status`：服务状态、监听检查、配置校验、跳跃服务检查
- `check`：快速校验配置、SOCKS5 / HTTPS 上游和可检查的 TLS 项目
- `diagnose`：功能性连接诊断，覆盖本地 DNS 解析、Reality 握手目标（TLS 1.3 + `h2` ALPN）、各出口连通性与延迟、真实出口 IPv4/IPv6 与跨出口串线检查，以及 VPS `direct` 与 SOCKS5 上游 `UDP ASSOCIATE` 的 RFC 5780 / RFC 3489 NAT 类型（Full Cone / Restricted / Symmetric / UDP Blocked）；HTTPS 上游明确标注不支持 UDP。NAT 降级、上游不支持 UDP 或无 IPv6 仅高亮提醒，不判失败；配置、DNS IPv4、Reality 或出口认证/TLS/CONNECT 硬故障返回非零退出码。可用 `STUN_SERVER=host:port`（逗号分隔）覆盖默认 STUN 服务器
- `logs`：最近 80 行服务日志

### 从旧版迁移到固定出口

新安装直接使用四个身份，不下载业务规则集。仅更新管理脚本不会改动旧部署。以下示例适用于 Debian 12、Ubuntu 24.04 或 Fedora 43 的 Linux 服务端，使用新版源码入口。已有暂存修改时先检查，`apply` 会一起应用所有暂存内容并重启服务。

```bash
sudo bash boxsteward.sh backup
sudo bash boxsteward.sh migrate-identities
sudo bash boxsteward.sh summary
sudo bash boxsteward.sh apply
```

迁移要求每种受管协议至多一个入站，每个入站只有一个 `main` 用户，路由为旧版标准三出口规则。自定义用户、冲突或非标准路由会导致迁移中止。只为已存在的协议添加身份，不自动增加端口。重复迁移不会重新生成凭据。应用前可用 `discard-pending` 放弃**全部**暂存修改。

迁移后旧 `main` 用户保留凭据、原规则集和原有路由顺序。四协议齐全时共 20 个节点，其中 4 个兼容节点仍使用原标签。当前阶段不会自动移除 `main`。新增身份共享同一入站的证书、Reality 参数或 HY2 混淆密码，认证凭据各自独立。

### 节点资料

「查看 / 导出节点」可以按身份和协议筛选已应用节点的分享链接、JSON、YAML 或完整资料。「按身份和协议轮换凭据」读取待应用配置，支持先迁移再轮换，应用前不会改变正在使用的凭据。

```bash
# 查看节点参数、分享链接、JSON 和 Clash/Mihomo YAML
sudo bash boxsteward.sh show

# 查看 outbound JSON
sudo bash boxsteward.sh show-json

# 查看 Clash/Mihomo proxies YAML
sudo bash boxsteward.sh show-yaml

# 按身份、协议筛选。省略或使用 all 表示全部
sudo bash boxsteward.sh show-links native
sudo bash boxsteward.sh show-json all vless
sudo bash boxsteward.sh show-yaml google hysteria2
sudo bash boxsteward.sh show-boxforge native tuic

# 导出客户端资料到 deployment/client
sudo bash boxsteward.sh export

# 可选导出 proxies.yaml
sudo bash boxsteward.sh export-yaml
```

`export` 会生成：

- `<协议>-<身份>.outbound.json`，例如 `vless-reality-native.outbound.json`。兼容节点保留 `<协议>.outbound.json`
- `boxforge.json`（固定身份模式）。根对象含 `version: 1` 和 `nodes` 数组，每项含 `identity`、`protocol`、`outbound`。最后一项是完整 sing-box 客户端出站对象。兼容身份标记为 `main`。此文件含客户端密钥或密码，权限为 0600，请勿公开。BoxForge 端的导入和分流需单独适配
- `nodes.txt`（分享链接）
- `node-info.txt`（完整说明）
- 证书文件与证书 SHA-256 指纹

YAML 使用证书指纹校验（`skip-cert-verify: false`）；JSON 内嵌证书。自签证书仍需客户端信任，或使用指纹校验。

### 修改端口 / SNI / 凭据

```bash
# 修改端口（未指定的端口保留当前值）
sudo VLESS_PORT=8443 bash boxsteward.sh set-ports

# 一次替换全部受管协议（VLESS Reality / Hysteria2 / AnyTLS / TUIC）的伪装站点（SNI）
sudo bash boxsteward.sh set-sni mirrors.ocf.berkeley.edu

# 也可通过 NEW_SNI 统一指定，或按协议单独覆盖（应用后需重导客户端节点）
sudo NEW_REALITY_DOMAIN=www.example.com \
  NEW_HY2_SNI=www.example.com \
  NEW_ANYTLS_SNI=www.example.com \
  NEW_TUIC_SNI=www.example.com \
  bash boxsteward.sh set-sni

# 仅轮换一个身份。省略协议将轮换该身份的所有协议，apply 后对应旧凭据失效
sudo bash boxsteward.sh rotate-identity native tuic

# 固定身份模式下快捷编辑 other。修改共享混淆密码将影响所有 HY2 身份
sudo NEW_UUID=... NEW_HY2_PASS=... bash boxsteward.sh set-credentials

# 重新生成某个协议（保留端口和 SNI）
sudo bash boxsteward.sh regenerate vless

# 轮换全部凭据（旧节点会失效）
sudo bash boxsteward.sh rotate-credentials
```

显式修改 `NEW_REALITY_DOMAIN` 时，脚本只检查该域名的 TLS 1.3、h2 和证书；通过后保存到待应用配置，执行 `apply` 才生效。不指定时，安装会从默认域名和备选域名中自动选择第一个可用的握手目标。

`REALITY_DOMAIN` 的默认候选按顺序为：`la.mirrors.clouvider.net`、`www.microsoft.com`、`www.apple.com`、`www.cloudflare.com`、`www.amazon.com`。全部不可用时会明确失败，此时可用 `REALITY_DOMAIN` 指定其他同时支持 TLS 1.3 和 h2 的域名。

### 日志级别

```bash
# 暂存为 warn（默认，不记录访问域名），执行 apply 后生效
sudo bash boxsteward.sh set-log-level warn

# 排查问题时临时使用 debug 或 info
sudo bash boxsteward.sh set-log-level debug
```

环境变量 `LOG_LEVEL` 控制新生成配置的日志级别，默认 `warn`。`info` / `debug` 可能记录目标域名，排障完成后建议恢复为 `warn`。

### 代理出口（SOCKS5 / HTTPS）

```bash
# 修改单组：交互选择 socks5 或 https，回车保留当前协议和参数
sudo bash boxsteward.sh set-ai-proxy
sudo bash boxsteward.sh set-google-proxy
sudo bash boxsteward.sh set-other-proxy

# 同时修改三组
sudo bash boxsteward.sh configure-proxies

# 开关三组出口的 TCP Fast Open（SOCKS5、HTTPS 均支持）
sudo SOCKS_TFO=false bash boxsteward.sh set-tfo
```

每组独立选择协议，允许混用。`set-ai-socks` / `set-google-socks` / `set-other-socks` / `configure-socks` 继续作为兼容命令；旧 `*_SOCKS_HOST/PORT/USER/PASS` 参数也继续有效。

例如，将 AI 出口暂存为 HTTPS，其他两组保持当前配置：

```bash
sudo AI_PROXY_PROTOCOL=https \
  AI_PROXY_HOST=proxy.example.com AI_PROXY_PORT=443 \
  AI_PROXY_SNI=proxy.example.com \
  bash boxsteward.sh set-ai-proxy
sudo bash boxsteward.sh apply
```

示例沿用当前认证信息；交互输入隐藏密码，也可在私密环境文件中填写 `AI_PROXY_USER` / `AI_PROXY_PASS`。HTTPS 支持 Basic 认证；用户名和密码均为空时不发送认证，交互输入 `:clear` 可清除当前认证。普通回车保留现有值。

HTTPS 使用 sing-box 的 [`http` 出站与 TLS](https://sing-box.sagernet.org/configuration/outbound/http/)，默认启用证书和主机名校验。SNI 默认取代理地址，可通过 `*_PROXY_SNI` 独立设置；原有 HTTPS TLS 设置保留。提供的是 TCP CONNECT 代理能力，不提供 SOCKS5 UDP 转发。连接检查覆盖 TLS、SNI、认证与 CONNECT；非默认 HTTP/2/3、自定义 CONNECT 路径/请求头或尚不能准确模拟的高级 TLS 配置会明确提示需要手动核实，避免误报通过。

### 认证身份与路由

| 身份 | 出站标签 | 行为 |
|---|---|---|
| `google` | `google-socks` | 使用 Google 组上游 |
| `ai` | `ai-socks` | 使用 AI 组上游 |
| `other` | `other-socks` | 使用 Other 组上游 |
| `native` | `direct` | 从 VPS 直接访问目标 |
| `main`（仅兼容迁移） | 原三组出口 | Google / YouTube 优先于 AI，其余走 Other |

固定身份不按 TCP、UDP、域名或端口再分类。先拒绝私网地址，对域名使用服务器本地 IPv4 解析再检查私网地址，随后按认证身份选择出口。未匹配身份拒绝访问。HTTPS 上游无法转发 UDP，失败不会自动改走 VPS。客户端负责游戏进程选择和 STUN 白名单，服务端不会自动拦截 `native` 的公网 STUN 流量。

修改代理协议或地址不改变节点身份。出口修改需要 `apply` 才生效，失败按原事务机制回滚。

### 删除和重新添加入站

从「修改 / 删除协议入站」选择具体入站，再选「删除此入站」。交互模式会显示协议、标签和端口，输入 `YES` 后才暂存。命令行可指定唯一标签或唯一协议类型。多个同类入站或名称冲突时，优先使用菜单，也可用从零开始的 `@序号`。每次删除后序号可能变化。

**删除会使该入站的所有身份节点在应用后失效。** 建议先备份。以下示例适用于 Ubuntu 26.04 等使用 systemd 的受支持 Linux 服务器。

```bash
sudo bash boxsteward.sh backup
sudo bash boxsteward.sh remove-protocol tuic
sudo bash boxsteward.sh summary
# 确认后应用全部待应用修改并重启
sudo bash boxsteward.sh apply
```

- 至少保留一个入站。脚本会拒绝删除仍被路由、DNS 或其他入站引用的目标。应用前可用 `discard-pending` 撤销全部暂存修改。
- 删除跳跃目标 HY2 时同时暂存关闭跳跃。应用时按防火墙自动管理设置回收不再使用的脚本自有规则，保留管理员规则和其他入站仍使用的端口。
- 删除时清理对应的自动导出文件和未共享的标准托管证书、私钥。外部证书保留。原 `proxies.yaml` 失效并移除，需要时重新执行 `export-yaml`。
- 四种协议都可从「生成 / 重新生成协议」补回。重新添加会生成新凭据，需恢复原凭据时请恢复备份。端口和凭据的批量修改只处理现有受管协议。

按需选择以下命令补回缺失的协议。

```bash
sudo VLESS_PORT=443 bash boxsteward.sh add-vless
sudo HY2_PORT=443 NEW_HY2_SNI=www.example.com bash boxsteward.sh add-hysteria2

sudo ANYTLS_PORT=10443 NEW_ANYTLS_SNI=www.example.com \
  bash boxsteward.sh add-anytls

sudo TUIC_PORT=11443 NEW_TUIC_SNI=www.example.com \
  bash boxsteward.sh add-tuic
```

修改后会进入待应用区，执行 `apply` 才生效。

### Hysteria2 端口跳跃

```bash
# 开启 UDP 跳跃
sudo HY2_HOP_PORTS='20000:20100,30000' \
  HY2_HOP_INTERVAL=30s \
  bash boxsteward.sh set-hopping

# 关闭跳跃
sudo bash boxsteward.sh disable-hopping
```

- `HY2_HOP_EXCLUDE` 默认为 `auto`，自动排除本机已占用的 UDP 端口。
- 设置为 `none` 表示不自动排除。
- 跳跃由独立 systemd 服务通过 nftables / iptables UDP 重定向实现。
- 云安全组必须单独放行所有跳跃端口。
- 跳跃服务只转发发往本机的 UDP 流量。

### 防火墙

```bash
sudo bash boxsteward.sh firewall-status
sudo bash boxsteward.sh firewall-details
sudo bash boxsteward.sh firewall-auto true
sudo bash boxsteward.sh firewall-auto false
sudo FIREWALL_CONFIRM=YES bash boxsteward.sh firewall-enable ufw
sudo FIREWALL_CONFIRM=YES bash boxsteward.sh firewall-disable ufw
```

- `firewall-auto` 同时控制节点端口的自动放行和回收。关闭或开启开关都不会立即更改规则。重新开启后，执行一次 `apply` 即可补齐所需放行并回收停用期间遗留的规则，即使没有待应用修改也可以执行。**`apply` 会重启服务并应用所有暂存修改。**
- 开启时，`apply` 先放行所需端口，确认服务重启和监听成功后，再对照当前配置和 `firewall-owned.json` 回收不再使用的脚本规则。TCP 和 UDP 分开计算，仍由其他入站使用的端口、已识别的 SSH 端口及无归属的规则保留。
- 回收仅撤销脚本添加的放行规则，不会添加拒绝规则。其他放行规则或默认允许策略仍可能使该端口可达。
- UFW / firewalld 规则会持久化。
- 裸 nftables / iptables 规则仅在当前运行时生效。
- 云防火墙 / 安全组需要单独配置。

#### 手动管理和闲置端口检查

在「防火墙」菜单的「手动管理」分组中，可以放行端口、撤销脚本规则或检查可能闲置的端口。以下命令适用于已安装 BoxSteward 的 Ubuntu 26.04 等受支持 Linux 系统。

```bash
sudo boxsteward firewall-audit
sudo boxsteward firewall-add 18080/tcp
sudo boxsteward firewall-remove 18080/tcp
```

**手动操作立即修改本机防火墙，不重启 sing-box。** 每次只处理一个 `端口/协议`，TCP 和 UDP 分开确认。交互操作须输入 `YES`，其他输入取消。非交互添加或撤销须显式设置 `FIREWALL_CONFIRM=YES`。

- **放行**会向外部开放指定端口。自动管理关闭时仍可手动操作。脚本会标记手动保留的规则，后续 `apply` 不会自动回收它们。可用 `firewall-status` 查看。已有的管理员规则不会转为脚本所有。
- **撤销**仅处理可核实的脚本规则。当前和待应用入站、HY2 跳跃端口、已识别的 SSH 和系统套接字受保护。若其他进程仍在监听，直接撤销会先提示可能中断访问。同一端口和协议对应的多条脚本规则会一起处理。
- **检查**对照脚本记录、实际防火墙规则和本机监听状态，排除受保护和有进程监听的端口。暂时停机的服务也可能入选。交互时选择编号并确认后才撤销，回车或 `0` 退出。非交互检查只列出结果，即使设置了 `FIREWALL_CONFIRM=YES` 也不会清理。
- 检查范围限于 BoxSteward 管理的放行规则。管理员规则可用 `firewall-details` 查看。裸 nftables 和 iptables 的手动放行仍仅在当前运行时生效。卸载会清理脚本拥有的规则，包括手动添加的规则。

### 备份与恢复

```bash
# 备份到默认目录
sudo bash boxsteward.sh backup

# 指定备份路径
sudo bash boxsteward.sh backup /root/sb-20260101.tar.gz

# 恢复
sudo bash boxsteward.sh restore /root/sb-20260101.tar.gz
```

备份包包含：

- `config.json`
- 证书和私钥
- 规则集
- 跳跃配置
- 内核版本与服务启停状态清单
- 每个文件的 SHA-256 校验值

不包含：

- 待应用修改
- 可重新生成的 `client/` 导出资料
- 缓存文件

> 备份包含节点密码和私钥，请存放在 root 专属目录并妥善保管。备份路径不能覆盖部署目录、配置目录、`boxsteward` 入口或跳跃服务文件。

### 更新管理脚本与内核

```bash
# 从 GitHub Releases 更新已安装的 boxsteward 管理脚本（自动核对 SHA-256 与语法，不改配置、不重启服务）
sudo boxsteward self-update

# 也可指定版本标签，或通过 UPDATE_REPO 覆盖仓库
sudo boxsteward self-update 2026-12-23-2

# 更新 sing-box 内核
sudo bash boxsteward.sh update
```

更新流程会先下载当前版本的回滚包，再通过官方源升级。更新后确认：

- 软件包已安装
- 版本可读取
- 配置校验通过
- 配置未被软件包脚本改写
- 原服务启停状态保持

任一步失败会恢复原版本和原配置。

### 卸载

```bash
sudo UNINSTALL_CONFIRM=YES bash boxsteward.sh uninstall
```

卸载前会自动备份，然后移除：

- sing-box 软件包
- `/etc/sing-box/config.json`
- `/var/lib/sing-box/deployment`
- `boxsteward`
- 跳跃服务文件
- 本脚本拥有的防火墙规则

保留：

- 备份文件
- 共享软件源和签名密钥
- 依赖包
- 无法确认归属的旧防火墙规则

---

## 环境变量

脚本顶部的 `DEFAULT_*` 变量是首次安装默认值；环境变量优先于源码默认值，交互输入又可覆盖两者。普通修改默认沿用当前配置中未选择修改的值。

### 安装与连接

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `AI_SOCKS_HOST` / `PORT` / `USER` / `PASS` | 无 | AI 流量代理地址、端口、认证（旧参数名保留） |
| `GOOGLE_SOCKS_HOST` / `PORT` / `USER` / `PASS` | 无 | Google / YouTube 代理地址、端口、认证（旧参数名保留） |
| `OTHER_SOCKS_HOST` / `PORT` / `USER` / `PASS` | 无 | 其他流量代理地址、端口、认证（旧参数名保留） |
| `AI_PROXY_PROTOCOL` / `GOOGLE_PROXY_PROTOCOL` / `OTHER_PROXY_PROTOCOL` | 新安装 `socks5`，修改沿用当前协议 | 每组可设 `socks5` 或 `https`；源码对应 `DEFAULT_*_PROXY_PROTOCOL` |
| `AI_PROXY_HOST` / `PORT` / `USER` / `PASS` | 沿用当前值 | AI 组通用参数；优先于同名 `AI_SOCKS_*` 旧参数 |
| `GOOGLE_PROXY_HOST` / `PORT` / `USER` / `PASS` | 沿用当前值 | Google / YouTube 组通用参数 |
| `OTHER_PROXY_HOST` / `PORT` / `USER` / `PASS` | 沿用当前值 | 其他流量组通用参数 |
| `AI_PROXY_SNI` / `GOOGLE_PROXY_SNI` / `OTHER_PROXY_SNI` | 原有 SNI，否则代理地址 | HTTPS SNI；源码对应 `DEFAULT_*_PROXY_SNI`，显式空值重置为代理地址 |
| `SERVER_IP` | 自动探测公网 IPv4 | 客户端导出地址，不写回服务端配置 |
| `VLESS_PORT` | `443` | VLESS Reality TCP 端口 |
| `HY2_PORT` | `443` | Hysteria2 UDP 端口 |
| `ANYTLS_PORT` | `8443` | AnyTLS TCP 端口 |
| `TUIC_PORT` | `10443` | TUIC UDP 端口 |
| `REALITY_DOMAIN` | 自动选择（优先 `la.mirrors.clouvider.net`） | 显式设置时固定该 Reality 握手域名并校验 TLS 1.3 + h2；留空则失败后自动尝试备选域名 |
| `LOG_LEVEL` | `warn` | sing-box 日志级别：`trace` / `debug` / `info` / `warn` / `error` / `fatal` / `panic`；`warn` 不记录访问域名 |
| `SOCKS_TFO` | `true` | 三组 SOCKS5 / HTTPS 出站的 TCP Fast Open |
| `HY2_BBR_PROFILE` | `standard` | `standard` / `conservative` / `aggressive` |
| `HY2_HOP_PORTS` | 空（关闭） | 跳跃端口，例如 `20000:20100,30000` |
| `HY2_HOP_INTERVAL` | `30s` | 跳跃间隔 |
| `HY2_HOP_EXCLUDE` | `auto` | 自动排除已占用 UDP 端口，或 `none` |
| `STUN_SERVER` | 内置多组 RFC 5780 STUN 服务器 | `diagnose` 使用的 STUN 服务器（`host[:port]`，逗号分隔） |
| `UPDATE_REPO` | `eurekaevan/BoxSteward` | `self-update` 使用的 GitHub 仓库（`owner/repo`） |

### 修改命令专用

| 变量 | 说明 |
| --- | --- |
| `NEW_SNI` | 一次统一修改全部受管协议的 SNI（可与 `NEW_REALITY_DOMAIN` / `NEW_*_SNI` 组合覆盖单项） |
| `NEW_REALITY_DOMAIN` | 修改 Reality SNI / 握手域名 |
| `NEW_HY2_SNI` | 修改 Hysteria2 SNI |
| `NEW_ANYTLS_SNI` | 修改 AnyTLS SNI |
| `NEW_TUIC_SNI` | 修改 TUIC SNI |
| `NEW_UUID` | 修改 VLESS UUID |
| `NEW_HY2_PASS` | 修改 Hysteria2 密码 |
| `NEW_HY2_OBFS_PASS` | 修改 Salamander 混淆密码 |
| `NEW_ANYTLS_PASS` | 修改 AnyTLS 密码 |
| `NEW_TUIC_UUID` | 修改 TUIC UUID |
| `NEW_TUIC_PASS` | 修改 TUIC 密码 |
| `BACKUP_FILE` | `backup` / `restore` 的默认文件路径 |
| `DISCARD_CONFIRM=YES` | 非交互丢弃待应用修改 |
| `UNINSTALL_CONFIRM=YES` | 非交互卸载 |
| `FIREWALL_CONFIRM=YES` | 非交互系统防火墙开关、手动放行和撤销单个端口 |
| `VISUAL` / `EDITOR` | 完整编辑使用的编辑器，默认 `nano` |

> 建议在 root shell 中使用权限为 `0600` 的环境文件加载凭据，避免密码进入 shell 历史或进程参数。

### Shell 与 Python 运行上下文

Bash 与 Python 不再通过环境变量传递配置和凭据。Bash 在调用 Python 时通过 fd 4 写入版本化上下文：

```text
SBD_CONTEXT\0 1\0 KEY\0VALUE\0 ... READY\0
```

首帧固定为 `SBD_CONTEXT`，第二帧是协议版本 `1`，随后是成对的键和值，最后一帧为 `READY`。Python 的 `boxsteward.context` 在启动时读取并校验该流；版本不匹配或格式错误会直接失败，并提示使用配套的 shell 脚本；空值也作为有效值保留。该通道独立于命令行参数、环境变量和 stdin，因此 Python 及其子进程不会从环境变量获得密码、私钥、UUID、待写入字段值，`ps` 也不会显示这些值。直接调用 Python 模块的测试通过 `boxsteward.context.temporary()` 注入同一份映射。

从环境变量启动脚本时，已知凭据变量仍可作为输入覆盖，但脚本会在启动早期移除它们的 `export` 属性；它们只保留为当前 shell 的变量，随后仅通过 fd 4 传给 Python。代理主机、端口等非秘密参数仍可作为环境变量使用。

HTTPS 代理默认校验证书。已保存配置若包含 `tls.insecure: true`，`status`、`apply` 前摘要和 `check` 会显示醒目警告；仅在明确信任该中间代理时才应保留此设置。

示例：

```bash
sudo -i
umask 077
cat >/root/sb-install.env <<'EOF'
AI_SOCKS_HOST=...
AI_SOCKS_PORT=1080
AI_SOCKS_USER=...
AI_SOCKS_PASS=...
EOF
set -a
. /root/sb-install.env
set +a
bash /root/boxsteward/boxsteward.sh install
```

---

## 客户端资料与证书

- VLESS Reality 使用 Reality 公钥、Short ID 和 SNI。
- Hysteria2 使用认证密码、Salamander 混淆密码、证书指纹和可选跳跃端口。
- AnyTLS 使用密码、SNI 和证书指纹。
- TUIC 使用 UUID、密码、SNI、拥塞控制和证书指纹。
- 默认生成自签证书；客户端必须信任证书，或使用 YAML 中的 SHA-256 指纹校验。
- 分享链接本身不携带证书，导入后仍需确认客户端证书设置。
- 通配监听地址无法直接确定公网地址；导出时可自动探测，或用 `SERVER_IP` 指定。

自签证书默认有效期为 825 天，可在源码顶部调整 `DEFAULT_CERT_VALID_DAYS`，或用 `CERT_VALID_DAYS` 覆盖。`status`、`summary` 和主菜单显示实际配置中每张证书的剩余天数与到期时间；默认剩余 30 天内标黄，过期或无法读取时标红。预警阈值由 `DEFAULT_CERT_WARN_DAYS` / `CERT_WARN_DAYS` 设置。Reality 不使用此证书到期检查。

续期托管自签证书：

```bash
sudo boxsteward renew-certs  # 仅暂存；保留私钥、SNI、SAN 和其他证书扩展
sudo boxsteward apply        # 手动应用并重启；失败时回滚
sudo boxsteward show-yaml    # 获取更新后的客户端资料
```

续期会改变证书 SHA-256 指纹，继续使用原有证书校验策略；**应用后必须重新导出并导入客户端节点**。多协议共用一张证书时仅续期一次；续期失败会恢复之前的待应用内容。

自有证书可通过“修改 / 删除协议入站”设置 `tls.certificate_path` / `tls.key_path`，也支持内嵌 PEM。外部、内嵌、备份导入的外部证书及 CA 签发证书不会被 `renew-certs` 覆盖。ACME 证书应由原工具续期，本脚本未新增 ACME 自动签发；使用动态证书配置时会提示无法离线确认到期时间。

---

## 故障排查

### 服务异常

```bash
sudo boxsteward status
sudo boxsteward logs
sudo journalctl -u sing-box.service -n 100 --no-pager
```

### 端口被占用

```bash
ss -lntup
```

在菜单中修改端口时，脚本会先显示当前占用情况。UDP 和 TCP 分别判断，本机未占用不代表云安全组已放行。

### 配置校验失败

```bash
sudo bash boxsteward.sh status
sudo /usr/bin/sing-box check -C /etc/sing-box
```

`apply` 失败会自动回滚。待应用修改会保留，修复后可再次执行 `apply`。

### 客户端资料导出失败

如果 `deployment/client/EXPORT-ERROR.txt` 存在，说明服务端配置可能有效，但客户端资料无法完整生成。此时：

1. 查看错误文件；
2. 使用 `show-json` / `show` 手动复制配置；
3. 服务端配置和运行服务不受影响。

### 无法确定公网 IPv4

脚本会先读取 `ip route get 1.1.1.1` 的本机出口地址，再依次尝试 `api.ipify.org`、`icanhazip.com`、`ifconfig.me/ip`、`checkip.amazonaws.com`，并过滤私网、回环等非公网地址。全部失败时手动指定：

```bash
sudo SERVER_IP=203.0.113.10 bash boxsteward.sh export
```

`SERVER_IP` 只影响客户端导出，不写回服务端配置。

### Reality 握手域名不可用

安装时会校验握手域名的 TLS 1.3、h2 和证书。默认域名失败后会自动尝试 README 中列出的备选域名；如果全部失败，选择一个网络可达、同时支持 TLS 1.3 和 h2 的第三方域名：

```bash
sudo REALITY_DOMAIN=www.example.com bash boxsteward.sh install
```

显式指定的域名不会自动回退到其他候选，失败时安装会停止。已有部署修改域名使用 `set-sni`，并需执行 `apply`。

### 防火墙放行后仍不可达

请依次检查：

1. 本机防火墙规则
2. 云平台安全组
3. 运营商或上游网络限制
4. 客户端证书 / SNI / 密钥配置
5. 实际监听端口与服务状态

---

## 测试

开发检查与分组测试：

```bash
python3 -m pip install -r requirements-dev.txt
bash -n boxsteward.sh
shellcheck boxsteward.sh
ruff check .
python3 -B tests/run_tests.py --group fast  # 直接导入 Python 模块、本地 TLS 代理、发布包契约及发行版检测
python3 -B tests/run_tests.py --group slow  # 临时目录中的系统生命周期回归
python3 -B tests/run_tests.py --group all   # 两组合并；可追加 -v
```

快组不依赖伪 systemd 或伪防火墙，验证配置编辑、SSH/UFW 解析、跳跃规划及独立发布包行为。慢组保留原有事务、失败回滚、安装、更新、卸载等测试，使用伪 systemd、软件包管理器和防火墙工具，不会修改本机真实部署。

CI 对 PR 和推送到 main/master 都运行静态检查及 Ubuntu 26.04 的完整测试（快组和慢组）；事务回滚等隔离系统回归不再等到合并后才执行。静态检查同时覆盖源码及生成的单文件发布脚本。APT/DNF 测试验证命令契约与回滚路径，容器运行不代表已经验证真实官方软件源安装或 systemd 服务管理。

每日及手动 nightly 使用固定版本、固定 SHA-256 的官方 sing-box 运行下方真实跳跃测试；缺少 namespace 权限时明确失败，不跳过。

四身份集成测试使用本地 TLS 握手目标、三个模拟 SOCKS5 上游和一个原生出口探针。默认逐一发送 TCP 请求验证 16 个实际隧道。仅在测试副本中对回环探针放宽私网检查。加 `--check-only` 只检查新服务端、16 个客户端出站和兼容迁移配置，不测试连通性或 NAT 类型。

```bash
python3 -B tests/identity_integration.py /usr/bin/sing-box
```

运行真实 Hysteria2 端口跳跃集成测试（需要真实 sing-box 内核和 Linux namespace 支持）：

```bash
python3 tests/hopping_integration.py --sing-box /usr/bin/sing-box
```

依赖：Linux 命名空间、`iproute2`、`nftables`、`iptables`、`curl`、`unshare` 和 `nsenter`。普通用户运行时，测试用 `unshare -Urn` 创建用户和网络命名空间。GitHub nightly 将测试和内核复制到临时目录，再以 root 启动，测试仅创建网络命名空间。两种方式都会验证已进入独立网络，之后才运行真实防火墙工具。 测试用私有的 iptables 锁文件，避免与宿主机争用 `/run/xtables.lock`。

---

## 安全说明

- 脚本以 root 运行，会修改系统软件包、systemd 服务、配置和防火墙规则。
- 配置、私钥和备份均包含敏感信息，请限制为 root 可读。
- 不要把真实密码提交到 Git、命令历史、公开日志或截图中。
- sing-box 日志默认使用 `warn`，避免记录访问域名；只有在排障时才临时提高日志级别。
- HTTPS 出口的 `tls.insecure: true` 会关闭证书校验；`status` 和 `check` 会显示警告，非必要不要使用。
- 开启系统防火墙前，务必确认 SSH 已放行，避免把自己锁在服务器外。
- 云安全组需要单独放行节点端口和全部跳跃端口。
- 修改 SNI、凭据和协议前，先确认客户端可重新导入配置。
- 生产环境使用前，请先在测试服务器验证网络、防火墙和客户端兼容性。

---

## 项目结构

```text
.
├── README.md
├── boxsteward.sh          # Bash 管理界面、事务、systemd 与包管理
├── lib/
│   ├── runner.py              # 先读取 fd 4 上下文，再按模块/动作分派
│   └── boxsteward/
│       ├── __init__.py        # Python 包入口
│       ├── context.py         # 版本化 Shell→Python 上下文协议
│       ├── configuration.py   # 配置生成、代理出口编辑、TLS 路径与字段修改
│       ├── nodes.py           # 协议配置、动态菜单及客户端导出
│       ├── certificates.py    # 到期检测与托管自签续期
│       ├── firewall.py        # 防火墙状态、SSH 保护及规则归属
│       ├── hopping.py         # 跳跃端口规划与 NAT 生命周期
│       ├── network.py         # 地址检查与连接探测
│       ├── backup.py          # 私密归档、校验及恢复
│       └── bundle.py          # 源码与独立发布包共用的打包逻辑
├── scripts/build_release.py   # 生成 dist/boxsteward.sh；不提交生成文件
├── tests/
│   ├── run_tests.py           # fast / slow / all 分组入口
│   ├── test_modules.py        # 模块直接单测与发布包契约（快组）
│   ├── test_https_proxy.py    # 本地真实 TLS 代理与认证探测（快组）
│   ├── test_diagnose.py       # STUN NAT、SOCKS5 UDP、TLS-in-TLS 与诊断测试（快组）
│   ├── test_deploy.py         # 隔离系统生命周期回归（慢组）
│   └── hopping_integration.py # 真实 Hysteria2 跳跃测试（network namespace）
├── .github/workflows/
│   ├── ci.yml                # 静态检查与 Ubuntu 26.04 测试
│   ├── nightly.yml           # 固定真实内核的每日网络集成
│   └── release.yml           # 手动构建与日期标签发布
├── requirements-dev.txt       # 固定开发检查工具；服务器无需安装
├── ruff.toml                 # Python 静态检查规则
└── .gitignore                # 排除缓存与生成的发布包
```

---

## 相关链接

- sing-box 官方文档：<https://sing-box.sagernet.org/>
- sing-box 安装文档：<https://sing-box.sagernet.org/installation/package-manager/>
- AI 规则集：<https://github.com/DustinWin/ruleset_geodata>
- Google / YouTube 规则集：<https://github.com/MetaCubeX/meta-rules-dat>
