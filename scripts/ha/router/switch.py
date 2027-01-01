"""One switch for a client, and one for the socket of an access point, which is not a client."""
from homeassistant.components.switch import SwitchDeviceClass, SwitchEntity
from homeassistant.helpers.device_registry import CONNECTION_NETWORK_MAC, DeviceInfo

from . import DOMAIN


async def async_setup_entry(hass, entry, add):
    found = [Fake("client", "02:00:5e:10:00:83", DOMAIN == "netgear", SwitchDeviceClass.SWITCH)]
    if DOMAIN == "unifi":
        found.append(Fake("point", "02:00:5e:10:00:99", True, SwitchDeviceClass.OUTLET))
    add(found)


class Fake(SwitchEntity):
    _attr_should_poll = False

    def __init__(self, name, mac, on, kind):
        self._attr_name = f"{DOMAIN} {name}"
        self._attr_unique_id = f"{DOMAIN}-{mac}"
        self._attr_is_on = on
        self._attr_device_class = kind if DOMAIN == "unifi" else None
        self._attr_device_info = DeviceInfo(connections={(CONNECTION_NETWORK_MAC, mac)}, name=self._attr_name)

    async def async_turn_on(self, **more):
        self._attr_is_on = True
        self.async_write_ha_state()

    async def async_turn_off(self, **more):
        self._attr_is_on = False
        self.async_write_ha_state()
