"""The MyKevo integration."""
from __future__ import annotations

import asyncio
import logging

from .api import KevoApi, KevoAuthError, KevoTokenExpiredError
from homeassistant.config_entries import ConfigEntry
from homeassistant.const import (
    CONF_PASSWORD,
    CONF_USERNAME,
    EVENT_HOMEASSISTANT_STOP,
    Platform,
)
from homeassistant.core import Event, HomeAssistant
from homeassistant.exceptions import ConfigEntryAuthFailed, ConfigEntryNotReady
from homeassistant.helpers.update_coordinator import DataUpdateCoordinator

from .const import CONF_LOCKS, DOMAIN

_LOGGER = logging.getLogger(__name__)

PLATFORMS: list[Platform] = [Platform.LOCK, Platform.SENSOR]


async def async_setup_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Set up MyKevo from a config entry."""

    hass.data.setdefault(DOMAIN, {})
    client = KevoApi()

    try:
        await client.login(entry.data[CONF_USERNAME], entry.data[CONF_PASSWORD])
    except KevoAuthError as auth_ex:
        raise ConfigEntryAuthFailed("Invalid credentials") from auth_ex
    except Exception as ex:
        raise ConfigEntryNotReady("Error connecting to Kevo server") from ex

    locks = entry.options.get(CONF_LOCKS) or entry.data.get(CONF_LOCKS)
    coordinator = KevoCoordinator(hass, client, entry, locks)
    try:
        await coordinator.get_devices()
    except ConfigEntryAuthFailed:
        # Auth failure already queued the re-auth flow — let HA mark the
        # entry accordingly instead of retrying forever as "not ready".
        raise
    except Exception as ex:
        raise ConfigEntryNotReady("Failed to get Kevo devices") from ex

    hass.data[DOMAIN][entry.entry_id] = coordinator

    await hass.config_entries.async_forward_entry_setups(entry, PLATFORMS)
    await coordinator.async_config_entry_first_refresh()
    entry.async_on_unload(entry.add_update_listener(update_listener))

    async def _async_disconnect(event: Event) -> None:
        """Disconnect from WebSocket on HA shutdown."""
        await hass.data[DOMAIN][entry.entry_id].api.websocket_close()

    entry.async_on_unload(
        hass.bus.async_listen_once(EVENT_HOMEASSISTANT_STOP, _async_disconnect)
    )

    return True


async def update_listener(hass: HomeAssistant, entry: ConfigEntry) -> None:
    """Reload to apply updated options."""
    await hass.config_entries.async_reload(entry.entry_id)


async def async_unload_entry(hass: HomeAssistant, entry: ConfigEntry) -> bool:
    """Unload a config entry."""
    if unload_ok := await hass.config_entries.async_unload_platforms(entry, PLATFORMS):
        await hass.data[DOMAIN][entry.entry_id].api.websocket_close()
        hass.data[DOMAIN].pop(entry.entry_id)

    return unload_ok


class KevoCoordinator(DataUpdateCoordinator):
    """Kevo Data Coordinator."""

    def __init__(
        self, hass: HomeAssistant, api: KevoApi, entry: ConfigEntry, locks: list[str]
    ) -> None:
        """Initialize the coordinator."""
        super().__init__(hass, _LOGGER, name="Kevo")
        self.api = api
        self.hass = hass
        self.entry = entry
        self._devices = None
        self._device_lock = asyncio.Lock()
        self._selected_locks = locks
        # Let the API layer trigger a silent re-login (and re-auth fallback)
        # when the websocket discovers the refresh token has expired.
        self.api.on_token_expired = self._async_on_token_expired

    async def _async_on_token_expired(self) -> bool:
        """Handle a dead refresh token from the websocket reconnect path.

        Attempts a silent re-login; on failure starts the HA re-auth flow and
        returns False so the websocket stops reconnecting (the pending
        re-auth notifies the user exactly once; the entry reload after
        successful re-auth starts a fresh websocket).
        """
        if await self.relogin():
            return True
        await self.entry.async_start_reauth(self.hass)
        return False

    async def relogin(self) -> bool:
        """Re-login using stored credentials without user interaction.

        Called automatically when a token refresh fails. Returns True if
        successful, False if the credentials themselves are invalid (in which
        case the HA re-auth prompt is shown as a last resort).
        """
        try:
            _LOGGER.warning("Session expired — re-logging in automatically")
            await self.api.login(
                self.entry.data[CONF_USERNAME],
                self.entry.data[CONF_PASSWORD],
            )
            _LOGGER.info("Automatic re-login successful")
            return True
        except KevoAuthError:
            _LOGGER.error(
                "Automatic re-login failed — credentials may have changed. "
                "Re-authentication required."
            )
            return False
        except Exception as ex:
            _LOGGER.error("Automatic re-login error: %s", ex)
            return False

    async def get_all_devices(self) -> list:
        """Retrieve all devices available in the API."""
        return await self.api.get_locks()

    async def get_devices(self) -> list:
        """Retrieve the devices associated with this coordinator."""
        async with self._device_lock:
            if self._devices is None:
                try:
                    self._devices = [
                        device
                        for device in await self.api.get_locks()
                        if device.lock_id in self._selected_locks
                    ]
                except KevoTokenExpiredError:
                    # Refresh token expired — try silent re-login first.
                    if await self.relogin():
                        self._devices = [
                            device
                            for device in await self.api.get_locks()
                            if device.lock_id in self._selected_locks
                        ]
                    else:
                        await self.entry.async_start_reauth(self.hass)
                        raise ConfigEntryAuthFailed(
                            "Kevo session expired and automatic re-login failed"
                        ) from None
                except KevoAuthError:
                    # Credentials are genuinely wrong — prompt the user.
                    await self.entry.async_start_reauth(self.hass)
                    raise ConfigEntryAuthFailed("Kevo authentication failed") from None
            # Still None after a handled failure path — never hand None to
            # the platforms; fail cleanly so HA shows the re-auth prompt.
            if self._devices is None:
                raise ConfigEntryAuthFailed("Kevo devices unavailable")
            return self._devices

    async def _async_update_data(self):
        await self.api.websocket_connect()
