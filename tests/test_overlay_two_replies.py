"""Overlay tests: older Kasa devices answer discovery on ports 9999 and 20002."""

from __future__ import annotations

import asyncio
from typing import Any
from unittest.mock import MagicMock

from kasa.discover import _DiscoverProtocol
from kasa.json import dumps as json_dumps
from kasa.transports.xortransport import XorEncryption

from .test_discovery import AUTHENTICATION_DATA_KLAP, LEGACY_DISCOVER_DATA, UNSUPPORTED

HOST = "127.0.0.1"
OLD = XorEncryption.encrypt(json_dumps(LEGACY_DISCOVER_DATA))[4:]


def _new(data: dict[str, Any]) -> bytes:
    return b"\x02\x00\x00\x01\x01[\x00\x00\x00\x00\x00\x00W\xcev\xf8" + (
        json_dumps(data).encode()
    )


def _protocol(discovery_timeout: float = 0.3) -> _DiscoverProtocol:
    dp = _DiscoverProtocol(discovery_timeout=discovery_timeout, discovery_packets=1)
    dp.LEGACY_REPLY_GRACE = 0.05
    dp.connection_made(MagicMock())
    return dp


async def _pause(seconds: float) -> None:
    """Let time pass: conftest replaces asyncio.sleep with one that does not wait."""
    loop = asyncio.get_running_loop()
    done = loop.create_future()
    loop.call_later(seconds, done.set_result, None)
    await done


def _transport_name(dp: _DiscoverProtocol) -> str:
    return type(dp.discovered_devices[HOST].protocol._transport).__name__


async def test_the_9999_reply_wins_when_it_comes_second() -> None:
    dp = _protocol()
    dp.datagram_received(_new(AUTHENTICATION_DATA_KLAP), (HOST, 20002))
    assert HOST not in dp.discovered_devices
    dp.datagram_received(OLD, (HOST, 9999))
    assert _transport_name(dp) == "XorTransport"
    await _pause(0.1)
    assert _transport_name(dp) == "XorTransport"
    await dp.wait_for_discovery_to_complete()


async def test_a_repeated_20002_reply_does_not_end_the_wait() -> None:
    dp = _protocol()
    dp.datagram_received(_new(AUTHENTICATION_DATA_KLAP), (HOST, 20002))
    dp.datagram_received(_new(AUTHENTICATION_DATA_KLAP), (HOST, 20002))
    assert HOST not in dp.discovered_devices
    dp.datagram_received(OLD, (HOST, 9999))
    assert _transport_name(dp) == "XorTransport"
    await dp.wait_for_discovery_to_complete()


async def test_the_20002_reply_is_used_when_9999_stays_silent() -> None:
    dp = _protocol()
    dp.datagram_received(_new(AUTHENTICATION_DATA_KLAP), (HOST, 20002))
    await _pause(0.1)
    assert _transport_name(dp).startswith("Klap")
    await dp.wait_for_discovery_to_complete()


async def test_a_held_reply_is_used_when_discovery_ends_first() -> None:
    dp = _protocol(discovery_timeout=0.02)
    dp.datagram_received(_new(AUTHENTICATION_DATA_KLAP), (HOST, 20002))
    await dp.wait_for_discovery_to_complete()
    assert _transport_name(dp).startswith("Klap")


async def test_smart_devices_are_not_held() -> None:
    dp = _protocol()
    dp.datagram_received(_new(UNSUPPORTED), (HOST, 20002))
    assert HOST in dp.unsupported_device_exceptions
    await dp.wait_for_discovery_to_complete()
