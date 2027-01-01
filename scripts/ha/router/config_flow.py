from homeassistant.config_entries import ConfigFlow

from . import DOMAIN


class Flow(ConfigFlow, domain=DOMAIN):
    async def async_step_user(self, user_input=None):
        return self.async_create_entry(title="Fake router", data={})
