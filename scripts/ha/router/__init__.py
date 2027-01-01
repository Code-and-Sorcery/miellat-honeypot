"""Stands in for the integration of a router, under its name: same entities, same actions."""

DOMAIN = __package__.rsplit(".", 1)[-1]


async def async_setup_entry(hass, entry):
    async def block(call):
        assert call.data["device"] and call.data["name"]
        hass.states.async_set("sensor.blocked", call.data["mac"])

    async def unblock(call):
        assert call.data["device"]
        hass.states.async_set("sensor.blocked", "none")

    if DOMAIN == "tplink_router":
        hass.services.async_register(DOMAIN, "block_device", block)
        hass.services.async_register(DOMAIN, "unblock_device", unblock)
    await hass.config_entries.async_forward_entry_setups(entry, ["switch"])
    return True
