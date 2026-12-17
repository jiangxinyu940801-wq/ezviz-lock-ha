"""Ezviz Lock Bridge 无头版（HA Add-on 内运行）。

配置读 /data/options.json（HA 加载项配置页生成）。
HA 调用默认走 Supervisor：http://supervisor/core + SUPERVISOR_TOKEN，
不用填令牌；options 里填了 ha_url/ha_token 则优先用填的。
监听 0.0.0.0:8125（容器内，靠加载项端口映射暴露），
模拟接口仍只认本机/局域网直连且无代理头。
"""
import hashlib
import hmac
import json
import os
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

OPTIONS_PATH = os.environ.get("OPTIONS_PATH", "/data/options.json")
try:
    with open(OPTIONS_PATH, encoding="utf-8") as f:
        OPT = json.load(f)
except Exception:
    OPT = {}

HOME_ENTITY = os.environ.get("HOME_ENTITY") or OPT.get("home_entity", "scene.hui_jia_mo_shi")
AWAY_ENTITY = os.environ.get("AWAY_ENTITY") or OPT.get("away_entity", "scene.chi_jia_mo_shi")
_wl = os.environ.get("LOCK_SERIAL_WHITELIST","")
WHITELIST = [x.strip().upper() for x in _wl.replace(";",",").split(",") if x.strip()] or [str(s).strip().upper() for s in OPT.get("lock_serial_whitelist", []) if str(s).strip()]
SECRET = os.environ.get("EZVIZ_WEBHOOK_SECRET") or OPT.get("ezviz_webhook_secret", "") or ""
HA_URL = (os.environ.get("HA_URL") or OPT.get("ha_url") or "http://supervisor/core").rstrip("/")
HA_TOKEN = os.environ.get("HA_TOKEN") or OPT.get("ha_token") or os.environ.get("SUPERVISOR_TOKEN", "")
PORT = int(os.environ.get("PORT") or OPT.get("port", 8125))

UNLOCK_TYPES = {
    "DoorLock-FingerprintOpenDoor", "DoorLock-PasswordOpenDoor",
    "DoorLock-SwipeOpenDoor", "DoorLock-CenterRemoteOpenDoor",
    "DoorLock-AppRemoteOpenDoor", "DoorLock-KeyOpenDoor",
    "DoorLock-RemoteDeviceOpenDoor", "DoorLock-DoorOpenAlarm", "opendoormsg",
}
ARM_HINTS = ("布防", "离家模式", "nothomemsg")
PROXY_HEADERS = ("Cf-Connecting-Ip", "Cf-Ray", "X-Forwarded-For",
                 "X-Forwarded-Host", "X-Real-Ip", "Forwarded")
seen = set()
seen_lock = threading.Lock()


def log(msg):
    print(msg, flush=True)


def trigger(entity_id):
    domain = entity_id.split(".")[0] if "." in entity_id else "scene"
    if not HA_TOKEN:
        log(f"[无令牌] 将触发 {domain}.turn_on -> {entity_id}")
        return
    req = urllib.request.Request(
        f"{HA_URL}/api/services/{domain}/turn_on",
        data=json.dumps({"entity_id": entity_id}).encode(),
        headers={"Authorization": f"Bearer {HA_TOKEN}",
                 "Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            log(f"成功触发 {entity_id} (HTTP {r.status})")
    except Exception as e:
        log(f"触发 HA 失败: {e}")


def handle_event(body):
    header = body.get("header", {}) if isinstance(body, dict) else {}
    payload = body.get("body", body) if isinstance(body, dict) else {}
    if not isinstance(payload, dict):
        payload = {}
    alarm_type = str(payload.get("alarmType", header.get("type", "")))
    serial = str(header.get("deviceId") or payload.get("deviceSerial") or "")
    ext = str(payload.get("ext", payload.get("description", "")))
    log(f"收到推送 | 类型={alarm_type} | 序列号={serial or '?'}")
    if WHITELIST and serial.upper() not in WHITELIST:
        log(f"【白名单拦截】{serial or '(空)'} 不在 {WHITELIST}，忽略")
        return {"action": "ignored_not_whitelisted", "serial": serial}
    if alarm_type in UNLOCK_TYPES:
        threading.Thread(target=trigger, args=(HOME_ENTITY,),
                         daemon=True).start()
        return {"action": "home_mode", "alarmType": alarm_type}
    if alarm_type in ARM_HINTS or any(k in ext for k in ARM_HINTS):
        threading.Thread(target=trigger, args=(AWAY_ENTITY,),
                         daemon=True).start()
        return {"action": "away_mode", "alarmType": alarm_type}
    log(f"【未匹配】{json.dumps(body, ensure_ascii=False)[:500]}")
    return {"action": "ignored", "alarmType": alarm_type}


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

    def do_GET(self):
        self._json(200, {"status": "ok", "bridge": "ezviz-ha addon"})

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length) if length else b""
        if self.path.startswith("/simulate/"):
            if any(self.headers.get(h) for h in PROXY_HEADERS):
                self._json(403, {"code": "403",
                                 "msg": "simulate is local-only"})
                return
            entity = HOME_ENTITY if "unlock" in self.path else AWAY_ENTITY
            threading.Thread(target=trigger, args=(entity,),
                             daemon=True).start()
            self._json(200, {"code": "200", "entity": entity})
            return
        if not self.path.startswith("/ezviz/webhook"):
            self._json(404, {"code": "404"})
            return
        if SECRET:
            expected = hmac.new(
                SECRET.encode(),
                raw + self.headers.get("t", "").encode(),
                hashlib.sha1).hexdigest()
            if not hmac.compare_digest(
                    expected, self.headers.get("signature", "")):
                self._json(401, {"code": "401", "msg": "bad signature"})
                return
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            body = {}
        mid = str(body.get("messageId")
                  or body.get("header", {}).get("messageId", "")) \
            if isinstance(body, dict) else ""
        if mid:
            with seen_lock:
                if mid in seen:
                    self._json(200, {"code": "200", "messageId": mid})
                    return
                seen.add(mid)
        result = handle_event(body)
        self._json(200, {"code": "200", "messageId": mid, "bridge": result})


if __name__ == "__main__":
    log(f"Ezviz Lock Bridge Add-on 启动 0.0.0.0:{PORT} "
        f"白名单={WHITELIST or '全部'} HA={HA_URL}")
    ThreadingHTTPServer(("0.0.0.0", PORT), Handler).serve_forever()
