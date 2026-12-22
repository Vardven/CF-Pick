# CF-Pick · Cloudflare 入口优选测速台

并发测几百个 Cloudflare 优选域名 / IP，**按真实回源链路**排名，实时出 TOP 20 榜单。
单文件 Windows x64 程序，双击即用，不需要 Python、不需要命令行。

![platform](https://img.shields.io/badge/platform-Windows%2010%2F11%20x64-0a7bd4?style=flat-square)
![python](https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square&logo=python&logoColor=white)
![license](https://img.shields.io/badge/license-MIT-22c55e?style=flat-square)
![release](https://img.shields.io/github/v/release/Vardven/CF-Pick?style=flat-square)

![界面截图](docs/screenshot.png)

<sub>真实测速结果。延迟随网络环境与时段变化，仅作界面示意。</sub>

---

## 和 CFST 差在哪

用 CF 中转的节点（VLESS-WS-TLS / Trojan-gRPC 之类），客户端连的是「优选入口」而不是源站。抄公共域名清单、或者用 CloudflareSpeedTest 扫 IP，都有同一个盲区：

**它们只测「你 → CF 边缘」，测不出「CF 边缘 → 你的源站」。**

CFST 默认打 `speed.cloudflare.com`，请求在边缘就被应答了，压根不回源。它排第一的 IP 装到你的节点上未必好用 —— 你测的是 CF 的缓存节点，不是你的线路。

CF-Pick 复刻真实代理行为：连到候选 IP，用**你自己的域名做 SNI** 握手，再发一个普通 HTTP 请求。CF 按 SNI 认出你的 zone 并回源，耗时天然包含两段：

```
你的电脑 ────[这段优选能优化]──── CF 边缘 ────[这段优选管不了]──── 你的源站
              └──────────── 本工具测的就是这条完整路径 ────────────┘
```

顺带筛掉三类「假可用」入口：

| 情况 | 现象 | 判定 |
|---|---|---|
| 域名没走 CF（灰云） | 直连到别人服务器，照样返回 404 | `非CF节点` |
| 落在 CF 中国合作节点 | 172.64.52.x 这类京东云节点，只服务企业版 | `被CF拦截`（403） |
| 源站没起来 / 证书错 | CF 自己报错 | `回源异常`（502 / 503 / 504 / 520–527 / 530） |

---

## 特性

- **一键跑完全程** —— 内置 413 个在用优选域名，默认并发 32 约 75 秒出榜
- **真实回源校验** —— 内置 CF 官方 22 个网段（15×IPv4 + 7×IPv6）与 CF 自有 AS 段，两者都不沾的地址直接剔除
- **IPv4 / IPv6 分开测** —— 同域名同时测 A 与 AAAA，榜单标出各自延迟
- **六个端口可多选** —— `443 / 8443 / 2053 / 2083 / 2087 / 2096` 勾几个就并行测几个，同 IP 不同端口独立排名
- **实时榜单** —— 进度、可用数、最快 / 均值、拦截与超时统计边跑边更新
- **一键取用** —— 「复制 TOP20」直接粘进客户端；「导出 CSV」带 BOM，Excel 不乱码
- **代理开着也能测** —— 系统代理 / PAC / 代理进程只提示不拦，只有 TUN / 虚拟网卡会拦下
- **四套配色** —— 暗色 / 亮色 / 粉色 / 橙色，选完记进配置
- **测速引擎纯标准库** —— 单文件 exe，配置与候选清单写在 exe 同级；内嵌窗口依赖 pywebview（缺了自动退回浏览器模式）；前端是一个 `ui.html`，无框架、无 npm

---

## 快速开始

1. 到 [Releases](https://github.com/Vardven/CF-Pick/releases) 下载 `CF-Pick.exe`
2. 双击运行。窗口是程序自己的（不是浏览器标签页），无边框、无地址栏
3. 左栏填 **SNI / Host** —— 你在 CF 里开了橙云的那个子域，例如 `cdn-test.example.com`（出厂为空，灰字只是提示）
4. 展开左下 **候选入口**，点「导入」选一套清单（同样出厂为空，不导入没东西可测）：
   - **优选域名库** —— 413 个在线优选域名，最省事
   - **CF 官方 IP 段** —— 22 个边缘网段每段撒点，共 66 个入口
   - **AS13335 网段**（150）/ **AS209242 网段**（60）—— 按 AS 宣告的 IPv4 段均匀撒点

   导入是追加去重，想重来先点「清空」
5. 点「开始测速」，跑完在右侧看 TOP 20

「复制 TOP20」给出的是 `IP:端口` 清单，回客户端只改节点的**地址和端口**，SNI / 路径 / ALPN 一律不动。

> exe 放在只读目录（如 `Program Files`）也能跑，配置会自动落到 `%LOCALAPPDATA%\CF-Pick`。

---

## 界面

| 区域 | 内容 |
|---|---|
| 左栏 | SNI / Host、端口（六选多）、每项次数、并发数、地址族（自动 / 仅 v6 / 仅 v4）、开始与停止 |
| 左栏 · 候选入口 | 可折叠抽屉：粘贴或导入，一行一个域名 / IP，底部「导入 / 清空 / 保存并应用」常驻 |
| 中部 | 可用入口数、最快延迟、可用均值、已测 / 总数，加一条解析 → 探测的进度 |
| 右侧 | TOP 20 榜单，前三名金银铜，延迟条横向对比，点任意一行复制该条 `IP:端口`（IPv6 自动补方括号） |

**窗口与操作**

- 页头就是标题栏：按住空白处拖动，双击最大化 / 还原，拖到屏幕顶端也会最大化
- 四边四角都能拉伸，最小 960×620；最大化时不能拉
- 右上角是 **调色板 / 最大化 / − / ✕**
- 左栏自适应：窗口变矮时目标卡片内部滚动、候选抽屉吃掉剩余高度、按钮永远可见；窄到 920px 转上下两栏，1040px 以下榜单省略「对比」列

**收进托盘 / 退出**

点 `✕` 会问一句：**收进托盘**（服务继续跑，端口继续占，已测结果不丢）或 **彻底退出**（停测速 → 关服务 → 释放端口）。回到界面：双击托盘图标，或再双击一次 exe。

**重复双击不会多开** —— 第二个进程把已有窗口叫到前台（收在托盘里的会先显示出来）然后自己退出。

**状态灯** —— 右上角胶囊是真实连接状态：绿「就绪」、蓝「测速中」、灰「未就绪」。旁边显示本次实际占用端口（5390–5405 取第一个空闲），点一下复制地址。

**配色** —— 调色板里四套，选完写进配置：

| 配色 | 说明 |
|---|---|
| 暗色（默认） | 青 + 紫强调 |
| 亮色 | 浅灰底 + 白卡片 + 深字，按 WCAG AA 调过 |
| 粉色 | 深玫黑底 + 玫红 / 紫罗兰强调 |
| 橙色 | 暖黑底 + 橙 / 暖金强调 |

粉 / 橙只换主色调与底纹，**可用绿、不可用红这些语义色不动**，换配色不会让榜单读岔。

---

## 判定规则

只看 HTTP 状态码，不看延迟高低：

| 状态 | 含义 | 结论 |
|---|---|---|
| `200` `301` `400` `404` …（其余 2xx–4xx） | 请求到达你的源站并被应答 | ✅ 可用 |
| `403` | CF 层就拒了：Host / SNI 不对，或是 CF 中国合作节点 | ❌ 被CF拦截 |
| `502` `503` `504`、`520`–`527`、`530` | CF 连不上 / 握不上 / 解析不到你的源站 | ❌ 回源异常 |
| 无有效状态行 / 其余 5xx | 响应不是正常 HTTP，或源站 / 中间层报错，确认不了回源通路 | ❌ 响应异常 |
| 超时 / 连不上 | — | ❌ 淘汰 |
| IP 既不在官方段、也不在 CF 自有 AS | 该域名没走 CF | ❌ 非CF节点 |

> 返回 `404` 是**最好的结果**：说明 CF 成功回源到了你的机器，只是你的 WS 入站不接受普通 GET，于是自己回了 404。

**「非CF节点」的判定口径**：官方那 15 个 IPv4 段只是「代理域名可能解析到的段」，不等于 CF 的全部地址。AS209242、AS395747、AS202623 的段（如 `45.131.4.0/22`、`68.169.48.0/20`）确实属于 CF 但不在其中，所以程序按「官方段 ∪ CF 自有 AS 段」判定，落在 AS 段里的条目照测，只在 IP 后标一个小 AS 号。

各库实际成色（2026-11-23 实测，真实域名做 SNI、直连不走代理）：

| 库 | 抽样 | 可用 | 结论 |
|---|---|---|---|
| AS13335 | 150 | 127（85%） | 橙云 zone 真正在用的 anycast 池，主力 |
| AS209242 | 60 | 20（33%） | Spectrum 的池子，能通但不稳，当补充 |
| AS395747 | 40 | 0 | 443 上无服务 → 全超时，**已从预置移除** |
| AS202623 | 30 | 0 | core 内部用途，同样全超时，**已从预置移除** |

后两个 AS 的段在 RIPE RIS 上 100% 全球可见（321/321 peer 有路由），不是没广播，而是广播了 443 上没人听，SYN 被丢 → 表现为超时。**优选只扫官方段 / AS13335 就够**，AS209242 碰运气。

---

## 参数

| 参数 | 默认 | 说明 |
|---|---|---|
| SNI / Host | — | 开了橙云的 CDN 子域，TLS 握手与 `Host` 头都用它 |
| 端口 | `443` | 六个格子是 CF 代理的全部 HTTPS 端口，可多选。并发是全局的，勾 3 个端口总任务数 ×3，慢是正常的。至少留一个 |
| 每项测几次 | `2` | 取成功次数的平均；抖动大调到 3 |
| 并发数 | `32` | 上限 64，太高容易被运营商 QoS |
| 地址族 | 自动 | 自动 = A + AAAA 都测，各取前 2 个地址 |
| 候选入口 | 空 | 不导入不粘贴就没什么可测；导入的 IP 是「网段撒点」，不是全量扫段 |

AS 网段库 `cf-asn.txt` 生成于 2026-11-23，数据来自 RIPE Stat 的 `announced-prefixes`（只收 IPv4）。文件格式是纯文本分组：`[ASxxxxx] 名称` 一行组头，后面每行一个 IPv4 前缀，共四组（AS13335 / AS209242 / AS395747 / AS202623）。刷新是手工活，仓库里没有生成脚本，**不要拿 RIPE 返回的 JSON 直接覆盖这个文件**——格式对不上，AS 预置和「非CF节点」的 AS 判定层会一起失效。正确做法：四个 AS 分别拉 `https://stat.ripe.net/data/announced-prefixes/data.json?resource=AS13335`（把末尾换成另外三个 AS 号），取返回里 `data.prefixes` 的 `prefix` 字段、只留 IPv4（不含冒号的），按原文件的组头顺序整理成上面的文本格式再保存。改完打开界面确认「导入」里四套清单都在、条数正常。

---

## 测速前的代理体检

点「开始测速」先体检一次，分两档：

| 档位 | 检查项 | 处理 |
|---|---|---|
| **拦下** | 虚拟网卡 / 隧道：TUN 模式的 Clash、`wintun`、WireGuard、系统 VPN | 必须关掉，只给「重新检测」 |
| 提示 | 系统代理、PAC（`AutoConfigURL`）、WinHTTP 代理、代理进程（v2rayN / mihomo / xray / sing-box 等） | 弹一次说明，可「仍要测速」或勾「以后不再提示」 |

分档的理由：本工具用**裸 socket 直连候选 IP**，系统代理 / PAC / WinHTTP 只对「愿意遵守」的软件生效（浏览器、curl 这类），改不了这里的路径 —— 常驻 v2rayN 的人被它们挡住没道理。只有 **TUN / 虚拟网卡**在路由层把流量抓进隧道，测出来才是「你 → 代理」的延迟，所以那一档永远拦，后端也会再拦一次，绕过界面直接调接口同样不行。

勾了「以后不再提示」会写进配置（`skip_env_check`），只对「提示」那几行生效。关掉 TUN 后点「重新检测」通过就自动开跑，不用再点按钮。

两点特意没做：不看 `HTTP_PROXY` 环境变量（很多工具给自己用，容易误报），不看常驻服务进程（`clash-verge-service.exe` 这类开机就在跑，代理没开也会误判）。残留但已关闭的代理配置也不拦 —— 只看现在是否真的在用。

---

## 常见问题

**测出来和实际用起来的体验对不上？**
先确认**没开 TUN**。系统代理无所谓，但 TUN 在路由层劫持流量，所有候选都会变成「你 → VPS → CF」的绕行路径。

**延迟和 curl 脚本测的不一样？**
本工具先单独做 DNS 解析，计时只算「连接 + TLS + 首字节」；`curl --connect-to` 把 DNS 也算进 `time_total`。同一份清单换工具能差 200ms 左右，**跨工具别横比，看排名**。

**一定要选 IPv6 吗？**
不一定，但差距明显：同一条宽带下 v6 入口常在 300ms 档，v4 在 500ms 档。前提是你的 VPS 有可用 IPv6 出口。

**同一个域名在榜单出现两三次？**
那是它解析出的不同 IP / 不同地址族 / 不同端口，各自独立测速。想只留一条，按延迟挑排名最高的那行。

**杀毒软件报毒？**
PyInstaller 单文件 exe 的自解压特征会触发误报，加信任即可；介意就照下面自己打包。

---

## 从源码构建

发布的 exe 只支持 **Windows 10/11 x64**。macOS / Linux 没有现成包，只能源码运行或照下面自己打包，走浏览器模式；内嵌窗口、系统托盘、单实例互斥、代理体检里的 Win32 检查都是 Windows 专属，在 macOS / Linux 上自动跳过或查不到结果（等于不拦），测速本身不受影响。

```bash
git clone https://github.com/Vardven/CF-Pick.git
cd CF-Pick
# Windows（版本与 CI 对齐：pyinstaller 锁 6.22.3，pywebview 锁 6.x）
python -m pip install "pyinstaller==6.22.3" "pywebview>=6.0,<7"
python gen_icon.py            # 生成 icon.ico（纯标准库，不需要 Pillow）

# Windows：--add-data 用分号；splash.png 已在仓库里，--splash 带上启动图
python -m PyInstaller --noconfirm --clean --onefile --noconsole --name CF-Pick ^
  --icon icon.ico --splash splash.png --collect-all webview ^
  --hidden-import webview.platforms.winforms --hidden-import clr ^
  --add-data "ui.html;." --add-data "cf-domains.txt;." ^
  --add-data "cf-asn.txt;." cfpick.py

# macOS / Linux：不用装 pywebview；--add-data 用冒号，走浏览器模式
python -m pip install "pyinstaller==6.22.3"
python -m PyInstaller --noconfirm --clean --onefile --name CF-Pick \
  --add-data "ui.html:." --add-data "cf-domains.txt:." --add-data "cf-asn.txt:." cfpick.py
```

Windows 上也可以直接双击 `build.cmd`（依赖缺失或版本不对时它会自己装，失败会停下来报错）：exe 输出到**仓库的父目录** `..\CF-Pick.exe`，仓库内 `dist\CF-Pick.exe` 也有一份。内嵌窗口依赖 [pywebview](https://pywebview.flowrl.com/) 和系统的 Edge WebView2 运行时；缺任一个都不崩，只是退回浏览器模式（`CF_PICK_BROWSER=1` 可强制）。只想调界面的话，`ui.html` 用浏览器直接打开就是一份演示数据。

**发布节奏**：推 `v*` tag 会触发 CI 构建并发布。

| tag | 类型 | 用途 |
|---|---|---|
| `v1.2.4-rc`（带任何后缀都算） | 滚动预发布 | 一条开发线只占一条记录，改动攒着反复覆盖 |
| `v1.2.4`（纯 `vX.Y.Z`） | 正式版 | 收尾时打，自动成为 Latest |

打 tag 前先把 `cfpick.py` 里的 `VERSION` 改成与 tag 一致（预发布比对去掉后缀的基线，如 `v1.2.4-rc` 对 `VERSION = "1.2.4"`），对不上 CI 会直接失败、不发包。

**目录**

```
CF-Pick/
├─ cfpick.py                     # 测速引擎 + 本地 HTTP 服务（纯标准库）
├─ ui.html                       # 界面（原生 JS，无框架）
├─ gen_icon.py / gen_splash.py    # 生成图标与启动画面
├─ cf-domains.txt                # 内置候选清单
├─ cf-asn.txt                    # CF 自有 AS 网段库
├─ build.cmd                     # Windows 一键打包
├─ docs/screenshot.png
└─ .github/workflows/release.yml # 打 tag 自动构建并发布
```

`gen_splash.py` 画出的 `splash.png` 必须与 `cfpick.py` 里自绘启动窗的第一帧对齐（`SPL_W` / `SPL_H` / `_spl_text` 的坐标），改一边要同步另一边，否则换窗那一下会跳。注意 CI 打包时用的是仓库里提交的 `splash.png`、不会重跑 `gen_splash.py`，所以改了 `gen_splash.py` 必须本地重新生成 `splash.png` 并一并提交，只改脚本发版不会生效（`gen_icon.py` 相反，CI 每次都会重跑生成 `icon.ico`）。

---

## 原理

每个候选依次执行：

1. `getaddrinfo` 解析出 IPv4 / IPv6，逐个校验是否落在 CF 官方段或自有 AS 段内
2. `socket.connect` 连到候选地址（**不是**连你的域名 —— 这一步就是优选的全部意义）
3. `SSLContext.wrap_socket(server_hostname=<你的 SNI>)`，ALPN 固定 `http/1.1`
4. 发送 `GET / HTTP/1.1` + `Host: <你的 SNI>`
5. 读首字节，计时结束，按状态码分类

单个候选出问题只影响它自己那一行，不会让整轮测试崩掉。

---

## 免责与许可

- 本项目仅用于**网络质量测试与线路诊断**，禁止用于任何违反所在国家或地区法律法规的用途。
- 使用者下载本项目后，须在 **24 小时内删除**；继续使用即视为已充分了解并同意本声明的全部内容。
- 本项目按「现状」提供，作者不对其可用性、稳定性及适用性作任何明示或默示的担保。
- 因使用或无法使用本项目造成的任何直接或间接损失（包括但不限于数据丢失、账号封禁、网络中断等），作者概不负责；使用者须自行承担使用本项目的全部风险与后果。
- 使用者应自行确保其使用行为符合所在国家或地区的法律法规及所接入服务商的条款；如因使用者违反相关规定产生任何责任，由使用者自行承担，与作者无关。

[MIT](LICENSE) © Vardven

## ⭐ Star 趋势

[![Star History Chart](https://api.star-history.com/svg?repos=Vardven/CF-Pick&type=Date)](https://star-history.com/#Vardven/CF-Pick&Date)

## 社区

本项目在 [LINUX DO](https://linux.do) 社区推广，认同并感谢 LINUX DO 社区。
