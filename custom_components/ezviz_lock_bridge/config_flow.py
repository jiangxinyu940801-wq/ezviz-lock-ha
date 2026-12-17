"""Config flow: 在 HA 界面里填场景、白名单、签名密钥。"""
import voluptuous as vol
from homeassistant import config_entries
from homeassistant.helpers import selector

DOMAIN = "ezviz_lock_bridge"


def _schema(defaults=None):
    d = defaults or {}
    return vol.Schema({
        vol.Required("home_entity", default=d.get("home_entity", "scene.hui_jia_mo_shi")):
            selector.EntitySelector(selector.EntitySelectorConfig(
                domain=["scene", "script"])),
        vol.Required("away_entity", default=d.get("away_entity", "scene.chi_jia_mo_shi")):
            selector.EntitySelector(selector.EntitySelectorConfig(
                domain=["scene", "script"])),
        vol.Optional("lock_serial_whitelist_text",
                     default="\n".join(d.get("lock_serial_whitelist", []))):
            selector.TextSelector(selector.TextSelectorConfig(multiline=True)),
        vol.Optional("ezviz_webhook_secret",
                     default=d.get("ezviz_webhook_secret", "")):
            selector.TextSelector(selector.TextSelectorConfig(
                type=selector.TextSelectorType.PASSWORD)),
        vol.Optional("webhook_id", default=d.get("webhook_id", "ezviz_lock")): str,
    })


def _clean(user_input):
    data = dict(user_input)
    text = data.pop("lock_serial_whitelist_text", "") or ""
    data["lock_serial_whitelist"] = [
        s.strip() for s in text.replace(",", "\n").splitlines() if s.strip()]
    return data


class EzvizLockBridgeConfigFlow(config_entries.ConfigFlow, domain=DOMAIN):
    VERSION = 1

    async def async_step_user(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(
                title="Ezviz Lock Bridge", data=_clean(user_input))
        return self.async_show_form(step_id="user", data_schema=_schema())

    @staticmethod
    def async_get_options_flow(entry):
        return EzvizLockBridgeOptionsFlow(entry)


class EzvizLockBridgeOptionsFlow(config_entries.OptionsFlow):
    def __init__(self, entry):
        self.entry = entry

    async def async_step_init(self, user_input=None):
        if user_input is not None:
            return self.async_create_entry(title="", data=_clean(user_input))
        current = {**self.entry.data, **self.entry.options}
        return self.async_show_form(step_id="init", data_schema=_schema(current))
