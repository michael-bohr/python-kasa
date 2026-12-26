"""Overlay tests: HS200 smart switches use TPAP when third-party compatibility is on."""

from __future__ import annotations

from collections import Counter
from typing import Any

import pytest
from pytest_mock import MockerFixture

from kasa import DeviceConfig
from kasa.deviceconfig import DeviceEncryptionType, DeviceFamily
from kasa.discover import Discover
from kasa.exceptions import KasaException
from kasa.transports.tpaptransport import TpapTransport

from .test_discovery import UNSUPPORTED
from .transports.test_tpaptransport import MockTpapDevice, _patch, _transport


def _reply(model: str, device_type: str, encrypt_type: str) -> dict[str, Any]:
    result = {
        **UNSUPPORTED["result"],
        "device_type": device_type,
        "device_model": model,
        "mac": "60-15-6F-00-00-00",
        "tpap_preferred": False,
        "protocol_version": 1,
        "mgt_encrypt_schm": {
            "is_support_https": False,
            "http_port": 80,
            "encrypt_type": encrypt_type,
            "lv": 2,
        },
    }
    return {"result": result, "error_code": 0}


@pytest.mark.parametrize("encrypt_type", ["AES", "KLAP"])
async def test_hs200_uses_tpap(encrypt_type: str) -> None:
    """1.4.0 advertises AES and refuses it, 1.4.1 advertises KLAP for one client."""
    info = _reply("HS200(US)", "SMART.KASASWITCH", encrypt_type)
    dev = Discover._get_device_instance(info, DeviceConfig("127.0.0.1"))

    assert dev.config.connection_type.encryption_type is DeviceEncryptionType.Tpap
    assert type(dev.protocol._transport) is TpapTransport
    await dev.disconnect()


@pytest.mark.parametrize(
    ("model", "device_type"),
    [("HS220(US)", "SMART.KASASWITCH"), ("S505(US)", "SMART.TAPOSWITCH")],
)
async def test_other_switches_keep_their_encryption(
    model: str, device_type: str
) -> None:
    info = _reply(model, device_type, "KLAP")
    dev = Discover._get_device_instance(info, DeviceConfig("127.0.0.1"))

    assert dev.config.connection_type.encryption_type is DeviceEncryptionType.Klap
    await dev.disconnect()


async def test_kasa_switch_without_settings_logs_in_with_the_password(
    mocker: MockerFixture,
) -> None:
    """With compatibility on the switch supplies no tpap object, and still logs in."""
    lookup = {
        "error_code": 0,
        "result": {"sub_method": "discover", "tpap_preferred": False},
    }
    device = _patch(
        mocker,
        MockTpapDevice(DeviceFamily.SmartKasaSwitch, replies={"discover": lookup}),
    )
    transport = _transport(DeviceFamily.SmartKasaSwitch, https=False, tpap=None)
    try:
        await transport.perform_handshake()

        assert transport._encryption_session is not None
        assert device.calls == Counter(discover=1, pake_register=1, pake_share=1)
        assert {url.port for url in device.urls} == {80}
    finally:
        await transport.close()


async def test_other_devices_without_settings_are_refused(
    mocker: MockerFixture,
) -> None:
    lookup = {"error_code": 0, "result": {}}
    _patch(
        mocker,
        MockTpapDevice(DeviceFamily.SmartTapoPlug, replies={"discover": lookup}),
    )
    transport = _transport(DeviceFamily.SmartTapoPlug, https=False, tpap=None)
    try:
        with pytest.raises(KasaException, match="were not supplied by the device"):
            await transport.perform_handshake()
    finally:
        await transport.close()
