# 萤石智能锁 -> Home Assistant 网桥

萤石锁开锁自动触发 HA「回家模式」、室外布防触发「离家模式」。
两种用法二选一：

## 方式 A：Windows 界面程序（推荐小白）
`EzvizLockBridge.exe` 双击打开，配置页填 HA 地址/令牌、萤石开放平台
AppKey/AppSecret/签名密钥、智能锁序列号白名单、回家/离家场景实体，
保存后点「启动网桥」。程序内带完整教程页。
配置保存在 exe 同目录 `config.json`（含令牌，只存本机，别外发、别提交 Git）。

## 方式 B：HA 自定义集成（可上 HACS / GitHub）
把 `custom_components/ezviz_lock_bridge` 拷到 HA 的 `config/custom_components/`，
重启 HA，设置 -> 设备与服务 -> 添加集成 -> Ezviz Lock Bridge，
填回家/离家场景、序列号白名单（一行一个）、签名密钥。
回调地址：`https://你的HA公网域名/api/webhook/ezviz_lock`
（HA 需能被萤石服务器访问到，如经 Cloudflare Tunnel 暴露。）
同时会发出 `ezviz_lock_event` 事件，可在自动化里自由接。

## 序列号白名单
只响应名单内的智能锁，其余推送直接忽略（防多把锁串扰、误触发）。
留空 = 响应账号下所有锁。序列号在萤石云视频 App 设备详情 /
开放平台设备管理里看。

## 总体流程
萤石锁 -> 萤石开放平台消息推送(Webhook) -> 公网隧道(cloudflared)
-> 本程序 127.0.0.1:8125/ezviz/webhook（或 HA 集成 webhook） -> HA 场景

## 教程
1. 注册萤石开放平台 https://open.ys7.com （与萤石云视频 App 同手机号），
   控制台创建应用，记下 AppKey/AppSecret；锁先在 App 里绑好联网。
2. 控制台「消息推送」开启接收，webhook 回调填隧道地址 + `/ezviz/webhook`，
   勾选告警等消息类型保存；有签名密钥就填进程序开启验签；
   用「消息测试」验证日志出现「收到推送」。
3. 没公网 IP 用 cloudflared：
   `cloudflared.exe tunnel --url http://127.0.0.1:8125`
   临时域名重启会变，长期用绑自有域名。
4. HA 建回家/离家场景；头像 -> 安全 -> 底部「长期访问令牌」创建令牌填程序。

## 从源码打包 exe
```
pip install pyinstaller
pyinstaller --onefile --windowed --name EzvizLockBridge app/ezviz_bridge_gui.py
```
自检：`EzvizLockBridge.exe --selftest`（验证启动与白名单过滤，写 selftest.log）

## 安全
- 网桥只监听 127.0.0.1，靠隧道转发；模拟接口只认本机直连。
- 配了签名密钥后强制 HMAC-SHA1 验签；messageId 去重防重试重复触发。
- config.json / 令牌不要提交到 GitHub（已在 .gitignore）。

## 无公网地址 / 永久固定地址
程序内「隧道向导」页集成三条路线：
1. Cloudflare 命名隧道 + 自有域名（永久固定，推荐）；
2. Tailscale Funnel（免域名固定 *.ts.net 地址）；
3. Cloudflare 快速隧道一键启动（临时地址，仅测试）。
向导可检测 cloudflared、一键起临时隧道并自动填回调、生成正式隧道 config.yml 模板。

## 方式 C：HA Add-on（不依赖电脑常开，推荐长期）
`addon/ezviz_lock_bridge` 为标准 HA 加载项：HA 加载项商店添加本仓库即可安装，
配置页改场景/白名单/签名密钥，端口映射 8125，默认用 Supervisor 令牌调 HA
不用填长期令牌。填 Cloudflare Tunnel Token 自动跑固定域名隧道，
或开 quick tunnel 临时地址。详见 addon/ezviz_lock_bridge/README.md。
另有 custom_components 集成版（HA 内 webhook）可选。
