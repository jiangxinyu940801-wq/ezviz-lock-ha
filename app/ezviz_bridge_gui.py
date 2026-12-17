"""萤石智能锁 -> Home Assistant 网桥（带界面版）

可视化编辑：HA 地址/长期令牌、萤石 AppKey/AppSecret/签名密钥、
智能锁序列号白名单（只响应名单内的锁，留空=全部）、回家/离家场景、
端口、隧道回调备注。内置小白教程。配置存 exe 同目录 config.json。
自检： EzvizLockBridge.exe --selftest
"""
import hashlib
import hmac
import json
import os
import queue
import re
import shutil
import subprocess
import time
import sys
import threading
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_NAME = "萤石门锁 HA 网桥"
DEFAULT_CONFIG = {
    "ha_url": "http://192.168.50.240:8123",
    "ha_token": "",
    "ezviz_app_key": "",
    "ezviz_app_secret": "",
    "ezviz_webhook_secret": "",
    "lock_serial_whitelist": [],
    "home_entity": "scene.hui_jia_mo_shi",
    "away_entity": "scene.chi_jia_mo_shi",
    "port": 8125,
    "tunnel_callback_url": "",
}
UNLOCK_TYPES = {
    "DoorLock-FingerprintOpenDoor", "DoorLock-PasswordOpenDoor",
    "DoorLock-SwipeOpenDoor", "DoorLock-CenterRemoteOpenDoor",
    "DoorLock-AppRemoteOpenDoor", "DoorLock-KeyOpenDoor",
    "DoorLock-RemoteDeviceOpenDoor", "DoorLock-DoorOpenAlarm", "opendoormsg",
}
ARM_HINTS = ("布防", "离家模式", "nothomemsg")
PROXY_HEADERS = ("Cf-Connecting-Ip", "Cf-Ray", "X-Forwarded-For",
                 "X-Forwarded-Host", "X-Real-Ip", "Forwarded")
LOCAL_HOSTS = {"127.0.0.1", "localhost", "::1"}
log_queue = queue.Queue()


def log(msg):
    log_queue.put(str(msg))
    print(msg, flush=True)


def base_dir():
    if getattr(sys, "frozen", False):
        return os.path.dirname(sys.executable)
    return os.path.dirname(os.path.abspath(__file__))


def config_path():
    return os.path.join(base_dir(), "config.json")


def load_config():
    cfg = dict(DEFAULT_CONFIG)
    try:
        with open(config_path(), encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    if not cfg.get("ha_token"):
        cfg["ha_token"] = os.environ.get("HA_LONG_LIVED_TOKEN", "")
    if not cfg.get("ezviz_webhook_secret"):
        cfg["ezviz_webhook_secret"] = os.environ.get("EZVIZ_WEBHOOK_SECRET", "")
    return cfg


def save_config(cfg):
    with open(config_path(), "w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)


class Bridge:
    def __init__(self, cfg):
        self.cfg = cfg
        self.server = None
        self.seen = set()
        self.seen_lock = threading.Lock()

    def trigger(self, entity_id):
        domain = entity_id.split(".")[0] if "." in entity_id else "scene"
        if not self.cfg.get("ha_token"):
            log(f"[模拟模式-未填HA令牌] 将触发 {domain}.turn_on -> {entity_id}")
            return False
        url = f"{self.cfg['ha_url'].rstrip('/')}/api/services/{domain}/turn_on"
        req = urllib.request.Request(
            url, data=json.dumps({"entity_id": entity_id}).encode(),
            headers={"Authorization": f"Bearer {self.cfg['ha_token']}",
                     "Content-Type": "application/json"}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                log(f"成功触发 HA {domain}.turn_on {entity_id} (HTTP {r.status})")
                return True
        except Exception as e:
            log(f"触发 HA 失败: {e}")
            return False

    def trigger_async(self, entity_id):
        threading.Thread(target=self.trigger, args=(entity_id,), daemon=True).start()

    def handle_event(self, body):
        header = body.get("header", {}) if isinstance(body, dict) else {}
        payload = body.get("body", body) if isinstance(body, dict) else {}
        if not isinstance(payload, dict):
            payload = {}
        alarm_type = str(payload.get("alarmType", header.get("type", "")))
        serial = str(header.get("deviceId") or payload.get("deviceSerial")
                     or payload.get("serial") or "")
        ext = str(payload.get("ext", payload.get("description", "")))
        log(f"收到推送 | 类型={alarm_type} | 设备序列号={serial or '?'}")
        whitelist = [str(s).strip().upper() for s in
                     self.cfg.get("lock_serial_whitelist", []) if str(s).strip()]
        if whitelist and serial.upper() not in whitelist:
            log(f"【白名单拦截】{serial or '(空)'} 不在白名单 {whitelist}，忽略")
            return {"action": "ignored_not_whitelisted",
                    "alarmType": alarm_type, "serial": serial}
        if alarm_type in UNLOCK_TYPES:
            log(f"【开锁】{alarm_type} -> 回家 {self.cfg['home_entity']}")
            self.trigger_async(self.cfg["home_entity"])
            return {"action": "home_mode", "alarmType": alarm_type}
        if alarm_type in ARM_HINTS or any(k in ext for k in ARM_HINTS):
            log(f"【布防】-> 离家 {self.cfg['away_entity']}")
            self.trigger_async(self.cfg["away_entity"])
            return {"action": "away_mode", "alarmType": alarm_type}
        log(f"【未匹配】{json.dumps(body, ensure_ascii=False)[:500]}")
        return {"action": "ignored", "alarmType": alarm_type}

    def verify(self, raw, headers):
        secret = self.cfg.get("ezviz_webhook_secret", "")
        if not secret:
            return True
        expected = hmac.new(secret.encode(),
                            raw + headers.get("t", "").encode(),
                            hashlib.sha1).hexdigest()
        return hmac.compare_digest(expected, headers.get("signature", ""))

    def make_handler(self):
        bridge = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def _json(self, code, obj):
                data = json.dumps(obj, ensure_ascii=False).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _local(self):
                if self.client_address[0] not in ("127.0.0.1", "::1"):
                    return False
                host = self.headers.get("Host", "").strip().lower()
                name = host[1:].split("]", 1)[0] if host.startswith("[") else (
                    host.rsplit(":", 1)[0] if ":" in host else host)
                return name in LOCAL_HOSTS and not any(
                    self.headers.get(h) for h in PROXY_HEADERS)

            def do_GET(self):
                self._json(200, {"status": "ok", "bridge": "ezviz-ha gui"})

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                raw = self.rfile.read(length) if length else b""
                if self.path.startswith("/simulate/"):
                    if not self._local():
                        self._json(403, {"code": "403",
                                         "msg": "simulate is local-only"})
                        return
                    if "unlock" in self.path:
                        log("【本机模拟】开锁 -> 回家模式")
                        bridge.trigger_async(bridge.cfg["home_entity"])
                        self._json(200, {"code": "200", "action": "home_mode"})
                    else:
                        log("【本机模拟】布防 -> 离家模式")
                        bridge.trigger_async(bridge.cfg["away_entity"])
                        self._json(200, {"code": "200", "action": "away_mode"})
                    return
                if not self.path.startswith("/ezviz/webhook"):
                    self._json(404, {"code": "404"})
                    return
                if not bridge.cfg.get("ezviz_webhook_secret"):
                    log("警告: 未配置签名密钥，本次推送未验签")
                if not bridge.verify(raw, self.headers):
                    log("签名校验失败，拒绝推送")
                    self._json(401, {"code": "401", "msg": "bad signature"})
                    return
                try:
                    body = json.loads(raw.decode("utf-8", "replace"))
                except Exception:
                    body = {"raw": raw.decode("utf-8", "replace")}
                mid = ""
                if isinstance(body, dict):
                    mid = str(body.get("messageId")
                              or body.get("header", {}).get("messageId", ""))
                if mid:
                    with bridge.seen_lock:
                        if mid in bridge.seen:
                            self._json(200, {"code": "200", "messageId": mid,
                                             "bridge": {"action": "duplicate"}})
                            return
                        bridge.seen.add(mid)
                result = bridge.handle_event(body)
                self._json(200, {"code": "200", "msg": "ok",
                                 "messageId": mid, "bridge": result})

        return Handler

    def start(self, port=None):
        port = int(port or self.cfg.get("port", 8125))
        self.server = ThreadingHTTPServer(("127.0.0.1", port),
                                          self.make_handler())
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        log(f"网桥已启动 http://127.0.0.1:{port} 回调路径 /ezviz/webhook")
        wl = self.cfg.get("lock_serial_whitelist") or []
        log(f"序列号白名单: {wl if wl else '未设置（响应所有锁）'}")
        return port

    def stop(self):
        if self.server:
            self.server.shutdown()
            self.server.server_close()
            self.server = None
            log("网桥已停止")


TUTORIAL = """【总体流程】萤石锁开锁/布防 -> 萤石开放平台消息推送(Webhook)
 -> 公网隧道(cloudflared) -> 本程序(127.0.0.1:8125) -> Home Assistant 场景

一、注册萤石开放平台
1. 打开 https://open.ys7.com ，用萤石云视频 App 同一个手机号注册/登录。
2. 控制台 -> 应用管理 -> 创建应用，记下 AppKey/AppSecret 填到配置页。
3. 锁先在萤石云视频 App 里添加好、能联网，开放平台设备管理里能看到，
   记下序列号。

二、开通消息推送
1. 控制台「消息推送」开启接收开关。
2. webhook 回调填 https://你的隧道域名/ezviz/webhook
3. 勾选告警等消息类型，保存。有签名密钥就填到配置页开启验签。
4. 「消息测试 -> 发送测试」，本程序日志出现「收到推送」即通。

三、公网隧道（没公网 IP 时）
cloudflared.exe tunnel --url http://127.0.0.1:8125
临时域名重启会变，长期用绑自有域名做正式 Tunnel。

四、Home Assistant
1. 建好回家/离家场景，实体 ID 填配置页。
2. 头像 -> 安全 -> 拉到底「长期访问令牌」-> 创建 -> 复制填配置页。
3. HA 地址填局域网地址，如 http://192.168.50.240:8123

五、序列号白名单
一行一把锁序列号，只响应名单内的锁；留空响应所有锁。
多把锁强烈建议填，防串扰。

六、日常
保存配置 -> 启动网桥 -> 保持 cloudflared 运行。
模拟开锁/布防可验证 HA 场景真执行。
"""


TUNNEL_GUIDE = """家里没公网 IP 时，萤石服务器打不进你家，需要隧道把本机 8125 暴露成公网 HTTPS。
三条路线，按推荐顺序：

【路线1 永久固定地址（最推荐）：Cloudflare 命名隧道 + 自己的域名】
地址形如 https://lock.你的域名.com ，永不变，重启不断。
前提：有一个域名并托管在 Cloudflare（免费版即可，域名一年几十块）。
步骤：
1. 注册 Cloudflare，把域名 DNS 托管到 Cloudflare。
2. 下载 cloudflared.exe 放本程序同目录（或桌面）。
3. 命令行依次执行（会弹浏览器授权，选你的域名）：
   cloudflared.exe tunnel login
   cloudflared.exe tunnel create ezviz-lock
   cloudflared.exe tunnel route dns ezviz-lock lock.你的域名.com
4. 点本页「生成正式隧道配置」，把域名改成你的，保存为 config.yml
   （放在 C:\\Users\\你的用户名\\.cloudflared\\ 目录）。
5. 运行： cloudflared.exe tunnel run ezviz-lock
   （可装成服务开机自启： cloudflared.exe service install ）
6. 萤石开放平台回调填 https://lock.你的域名.com/ezviz/webhook ，一次填好永不用改。

【路线2 永久固定地址（免域名）：Tailscale Funnel】
地址形如 https://电脑名.你的tailnet.ts.net ，固定不变，免费。
前提：电脑装 Tailscale 并登录，管理后台开启 Funnel 功能。
步骤：
1. https://tailscale.com 下载安装并登录。
2. 管理后台 DNS 页开启 HTTPS 证书，Access Controls 里给本机开 funnel 权限。
3. 命令行： tailscale funnel --bg 8125
4. 回调填 https://电脑名.你的tailnet.ts.net/ezviz/webhook
注意：Funnel 端口只支持 443/8443/10000 映射，命令会自动处理。

【路线3 临时地址（先试通再说）：Cloudflare 快速隧道】
点本页「一键启动临时隧道」，自动拿到 https://xxxx.trycloudflare.com 地址
并填进配置页备注。缺点：重启就变，每次要去开放平台改回调，只适合测试。

【其他国内穿透】cpolar / 花生壳 / 樱花 frp 也有固定域名套餐（多为付费），
原理一样：把公网 HTTPS 转发到 127.0.0.1:8125，回调加 /ezviz/webhook。
"""


def find_cloudflared():
    for cand in (os.path.join(base_dir(), "cloudflared.exe"),
                 os.path.join(os.path.expanduser("~"), "Desktop", "cloudflared.exe"),
                 shutil.which("cloudflared") or ""):
        if cand and os.path.exists(cand):
            return cand
    return None



def run_gui():
    import tkinter as tk
    from tkinter import messagebox, ttk
    cfg = load_config()
    bridge = Bridge(cfg)
    root = tk.Tk()
    root.title(APP_NAME)
    root.geometry("880x660")
    fields = {}
    nb = ttk.Notebook(root)
    nb.pack(fill="both", expand=True, padx=8, pady=8)
    tab_cfg = ttk.Frame(nb)
    nb.add(tab_cfg, text="配置")

    def add_field(row, label, key, show=None, width=54):
        ttk.Label(tab_cfg, text=label).grid(
            row=row, column=0, sticky="e", padx=6, pady=4)
        var = tk.StringVar(value=str(cfg.get(key, "")))
        ttk.Entry(tab_cfg, textvariable=var, show=show or "",
                  width=width).grid(row=row, column=1, sticky="w", pady=4)
        fields[key] = var

    add_field(0, "HA 地址", "ha_url")
    add_field(1, "HA 长期令牌", "ha_token", show="*")
    add_field(2, "回家场景实体", "home_entity")
    add_field(3, "离家场景实体", "away_entity")
    add_field(4, "萤石 AppKey", "ezviz_app_key")
    add_field(5, "萤石 AppSecret", "ezviz_app_secret", show="*")
    add_field(6, "推送签名密钥", "ezviz_webhook_secret", show="*")
    add_field(7, "监听端口", "port", width=14)
    add_field(8, "隧道回调地址(备注)", "tunnel_callback_url")
    ttk.Label(tab_cfg, text="智能锁序列号白名单\n（一行一个，留空=全部）").grid(
        row=9, column=0, sticky="ne", padx=6, pady=4)
    wl_text = tk.Text(tab_cfg, width=54, height=5)
    wl_text.insert("1.0", "\n".join(cfg.get("lock_serial_whitelist", [])))
    wl_text.grid(row=9, column=1, sticky="w", pady=4)
    ttk.Label(tab_cfg,
              text="回调路径 /ezviz/webhook；配置存 exe 同目录 config.json，含令牌别外发。"
              ).grid(row=10, column=1, sticky="w", pady=6)

    def collect():
        new = dict(cfg)
        for k, var in fields.items():
            new[k] = var.get().strip()
        new["port"] = int(new["port"] or 8125)
        new["lock_serial_whitelist"] = [
            s.strip() for s in wl_text.get("1.0", "end").splitlines() if s.strip()]
        return new

    def on_save():
        nonlocal cfg
        try:
            cfg = collect()
            save_config(cfg)
            bridge.cfg = cfg
            log("配置已保存（重启网桥后全部生效）")
            messagebox.showinfo(APP_NAME, "配置已保存")
        except Exception as e:
            messagebox.showerror(APP_NAME, f"保存失败: {e}")

    ttk.Button(tab_cfg, text="保存配置", command=on_save).grid(
        row=11, column=1, sticky="w", pady=8)

    tab_run = ttk.Frame(nb)
    nb.add(tab_run, text="运行")
    status = tk.StringVar(value="网桥未启动")
    ttk.Label(tab_run, textvariable=status,
              font=("", 12, "bold")).pack(anchor="w", padx=10, pady=8)
    btns = ttk.Frame(tab_run)
    btns.pack(anchor="w", padx=10)

    def on_start():
        nonlocal cfg
        try:
            cfg = collect()
            bridge.cfg = cfg
            port = bridge.start()
            status.set(f"运行中 http://127.0.0.1:{port}/ezviz/webhook")
        except OSError as e:
            messagebox.showerror(APP_NAME, f"启动失败（端口可能被占用）: {e}")
            log(f"启动失败: {e}")

    def on_stop():
        bridge.stop()
        status.set("网桥未启动")

    ttk.Button(btns, text="启动网桥", command=on_start).pack(side="left", padx=4)
    ttk.Button(btns, text="停止网桥", command=on_stop).pack(side="left", padx=4)
    ttk.Button(btns, text="模拟开锁（回家）",
               command=lambda: bridge.trigger_async(
                   collect()["home_entity"])).pack(side="left", padx=4)
    ttk.Button(btns, text="模拟布防（离家）",
               command=lambda: bridge.trigger_async(
                   collect()["away_entity"])).pack(side="left", padx=4)
    ttk.Button(btns, text="打开萤石开放平台",
               command=lambda: webbrowser.open(
                   "https://open.ys7.com/console/messagePush.html")
               ).pack(side="left", padx=4)
    log_box = tk.Text(tab_run, height=24)
    log_box.pack(fill="both", expand=True, padx=10, pady=10)

    def pump():
        while not log_queue.empty():
            log_box.insert("end", log_queue.get() + "\n")
            log_box.see("end")
        root.after(300, pump)

    pump()
    log("界面已打开。先核对配置页，再点启动网桥。")
    tab_doc = ttk.Frame(nb)
    nb.add(tab_doc, text="教程（小白流程）")
    doc = tk.Text(tab_doc, wrap="word")
    doc.insert("1.0", TUTORIAL)
    doc.config(state="disabled")
    doc.pack(fill="both", expand=True, padx=10, pady=10)

    # --- 隧道向导页 ---
    tab_tun = ttk.Frame(nb)
    nb.add(tab_tun, text="隧道向导（固定地址）")
    tun_btns = ttk.Frame(tab_tun)
    tun_btns.pack(anchor="w", padx=10, pady=8)
    tun_status = tk.StringVar(value="未检测")
    ttk.Label(tab_tun, textvariable=tun_status).pack(anchor="w", padx=10)

    def tun_detect():
        exe = find_cloudflared()
        tun_status.set(f"cloudflared: {exe}" if exe else
                       "没找到 cloudflared.exe，请下载后放本程序同目录或桌面")
        log(tun_status.get())

    def tun_quick():
        exe = find_cloudflared()
        if not exe:
            messagebox.showerror(APP_NAME, "没找到 cloudflared.exe，先下载放同目录/桌面")
            return
        port = collect()["port"]
        logfile = os.path.join(base_dir(), "cloudflared-quick.log")
        f = open(logfile, "w", encoding="utf-8")
        kw = {}
        if os.name == "nt":
            kw["creationflags"] = subprocess.CREATE_NO_WINDOW
        subprocess.Popen([exe, "tunnel", "--url", f"http://127.0.0.1:{port}"],
                         stdout=f, stderr=subprocess.STDOUT, **kw)
        log("临时隧道启动中，等地址…")

        def wait_url():
            for _ in range(30):
                time.sleep(1)
                try:
                    text = open(logfile, encoding="utf-8", errors="ignore").read()
                except Exception:
                    continue
                m = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com", text)
                if m:
                    url = m.group(0) + "/ezviz/webhook"
                    fields["tunnel_callback_url"].set(url)
                    log(f"临时隧道回调地址: {url}（已填配置页，记得保存+去开放平台改回调）")
                    tun_status.set(f"临时隧道: {url}")
                    return
            log("临时隧道 30 秒没拿到地址，看 cloudflared-quick.log")

        threading.Thread(target=wait_url, daemon=True).start()

    def tun_gen_config():
        path = os.path.join(base_dir(), "cloudflared-config.yml")
        with open(path, "w", encoding="utf-8") as f:
            f.write("# Cloudflare 命名隧道配置模板：改域名和 tunnel id 后，"
                    "放到 C:\\Users\\你的用户名\\.cloudflared\\config.yml\n"
                    "tunnel: <tunnel create 时给出的 UUID>\n"
                    "credentials-file: C:\\Users\\你的用户名\\.cloudflared\\<UUID>.json\n"
                    "ingress:\n"
                    "  - hostname: lock.你的域名.com\n"
                    f"    service: http://127.0.0.1:{collect()['port']}\n"
                    "  - service: http_status:404\n")
        log(f"正式隧道配置模板已生成: {path}")
        messagebox.showinfo(APP_NAME, f"已生成 {path}，按教程改域名后使用")

    ttk.Button(tun_btns, text="检测 cloudflared", command=tun_detect).pack(side="left", padx=4)
    ttk.Button(tun_btns, text="一键启动临时隧道", command=tun_quick).pack(side="left", padx=4)
    ttk.Button(tun_btns, text="生成正式隧道配置", command=tun_gen_config).pack(side="left", padx=4)
    ttk.Button(tun_btns, text="打开 Cloudflare",
               command=lambda: webbrowser.open("https://dash.cloudflare.com")).pack(side="left", padx=4)
    ttk.Button(tun_btns, text="打开 Tailscale Funnel 文档",
               command=lambda: webbrowser.open(
                   "https://tailscale.com/kb/1223/funnel")).pack(side="left", padx=4)
    tun_doc = tk.Text(tab_tun, wrap="word", height=26)
    tun_doc.insert("1.0", TUNNEL_GUIDE)
    tun_doc.config(state="disabled")
    tun_doc.pack(fill="both", expand=True, padx=10, pady=10)
    tun_detect()

    root.mainloop()


def selftest():
    lines = []
    cfg = dict(DEFAULT_CONFIG)
    cfg["ha_token"] = ""
    cfg["lock_serial_whitelist"] = ["TESTLOCK001"]
    bridge = Bridge(cfg)
    port = bridge.start(18125)
    lines.append(f"bridge started on {port}")

    def post(obj):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ezviz/webhook",
            data=json.dumps(obj).encode(),
            headers={"Content-Type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())

    with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=5) as r:
        lines.append(f"GET / -> {r.status} {r.read().decode()}")
    s, b = post({"messageId": "selftest-1",
                 "header": {"deviceId": "OTHER999"},
                 "body": {"alarmType": "DoorLock-FingerprintOpenDoor"}})
    lines.append(f"whitelist-out -> {s} {b}")
    assert b["bridge"]["action"] == "ignored_not_whitelisted", b
    s, b = post({"messageId": "selftest-2",
                 "header": {"deviceId": "TESTLOCK001"},
                 "body": {"alarmType": "DoorLock-FingerprintOpenDoor"}})
    lines.append(f"whitelist-in -> {s} {b}")
    assert b["bridge"]["action"] == "home_mode", b
    bridge.stop()
    lines.append("SELFTEST OK")
    out = "\n".join(lines)
    with open(os.path.join(base_dir(), "selftest.log"), "w",
              encoding="utf-8") as f:
        f.write(out)
    print(out)


if __name__ == "__main__":
    if "--selftest" in sys.argv:
        selftest()
    else:
        run_gui()
