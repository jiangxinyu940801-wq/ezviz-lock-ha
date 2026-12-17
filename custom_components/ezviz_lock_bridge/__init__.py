"""Ezviz Lock Bridge: 萤石智能锁 Webhook -> HA 场景。

在 HA 内注册 webhook（/api/webhook/<id>），萤石开放平台消息推送
经公网隧道打到 HA 后，按事件类型触发回家/离家场景。
序列号白名单：只响应名单内的锁，留空响应全部。
"""
import hashlib
import hmac
import json
import logging

from aiohttp import web
from homeassistant.components import webhook
from homeassistant.config_entries import ConfigEntry
from homeassistant.core import HomeAssistant

_LOGGER = logging.getLogger(__name__)
DOMAIN = "ezviz_lock_bridge"

UNLOCK_TYPES = {
    "DoorLock-FingerprintOpenDoor", "DoorLock-PasswordOpenDoor",
    "DoorLock-SwipeOpenDoor", "DoorLock-CenterRemoteOpenDoor",
    "DoorLock-AppRemoteOpenDoor", "DoorLock-KeyOpenDoor",
    "DoorLock-RemoteDeviceOpenDoor", "DoorLock-DoorOpenAlarm", "opendoormsg",
}
ARM_HINTS = ("布防", "离家模式", "nothomemsg")


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    cfg = {**entry.data, **entry.options}
    webhook_id = cfg.get("webhook_id") or entry.entry_id
    seen = set()

    async def handle(hass, webhook_id, request):
        raw = await request.read()
        secret = cfg.get("ezviz_webhook_secret", "")
        if secret:
            expected = hmac.new(
                secret.encode(),
                raw + request.headers.get("t", "").encode(),
                hashlib.sha1).hexdigest()
            if not hmac.compare_digest(
                    expected, request.headers.get("signature", "")):
                _LOGGER.warning("Ezviz webhook 签名校验失败")
                return web.json_response({"code": "401"}, status=401)
        try:
            body = json.loads(raw.decode("utf-8", "replace"))
        except Exception:
            body = {}
        header = body.get("header", {}) if isinstance(body, dict) else {}
        payload = body.get("body", body) if isinstance(body, dict) else {}
        if not isinstance(payload, dict):
            payload = {}
        alarm_type = str(payload.get("alarmType", header.get("type", "")))
        serial = str(header.get("deviceId")
                     or payload.get("deviceSerial") or "")
        message_id = str(body.get("messageId")
                         or header.get("messageId", ""))
        if message_id and message_id in seen:
            return web.json_response({"code": "200", "messageId": message_id})
        if message_id:
            seen.add(message_id)
        whitelist = [s.strip().upper() for s in
                     cfg.get("lock_serial_whitelist", []) if str(s).strip()]
        if whitelist and serial.upper() not in whitelist:
            _LOGGER.info("Ezviz 序列号 %s 不在白名单，忽略", serial)
            return web.json_response(
                {"code": "200", "messageId": message_id,
                 "action": "ignored_not_whitelisted"})
        ext = str(payload.get("ext", payload.get("description", "")))
        entity = None
        if alarm_type in UNLOCK_TYPES:
            entity = cfg.get("home_entity")
        elif alarm_type in ARM_HINTS or any(k in ext for k in ARM_HINTS):
            entity = cfg.get("away_entity")
        if entity:
            domain = entity.split(".")[0]
            await hass.services.async_call(
                domain, "turn_on", {"entity_id": entity}, blocking=False)
            _LOGGER.info("Ezviz %s (%s) -> %s", alarm_type, serial, entity)
        hass.bus.async_fire("ezviz_lock_event", {
            "alarm_type": alarm_type, "serial": serial, "entity": entity})
        return web.json_response(
            {"code": "200", "messageId": message_id, "entity": entity})

    webhook.async_register(hass, DOMAIN, "Ezviz Lock", webhook_id, handle)
    hass.data.setdefault(DOMAIN, {})[entry.entry_id] = webhook_id
    _LOGGER.info("Ezviz Lock Bridge webhook 已注册: /api/webhook/%s", webhook_id)
    return True


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    webhook_id = hass.data.get(DOMAIN, {}).pop(entry.entry_id, None)
    if webhook_id:
        webhook.async_unregister(hass, webhook_id)
    return True
