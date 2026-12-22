"""Policy rules that choose which radios send a packet."""

import pytest
from openhop_core.protocol.packet_utils import PathUtils

from repeater.policy_engine import PolicyEngine
from tests.test_fabric_fanout import LOCAL_HASH, _direct, _flood, _Rig, _rx

OMNI, YAGI, BOTH = ["local"], ["link"], ["local", "link"]
FAR_KEY = "C0FFEE" + "00" * 29
US, FAR, NEAR = bytes([LOCAL_HASH, 0xCD, 0xEF]), bytes.fromhex("C0FFEE"), bytes.fromhex("F20192")
TRACE = 0x09


def _rule(field, op, value, tx_radios):
    condition = {"field": field, "op": op, "value": value}
    return {"id": field, "if": condition, "then": {"action": "allow", "tx_radios": tx_radios}}


RULES = [
    _rule("next_hop", "in", [FAR_KEY], YAGI),
    _rule("next_hop", "not_in", [FAR_KEY], OMNI),
    _rule("recipient", "equals", FAR_KEY, YAGI),
    _rule("last_hop", "in", [FAR_KEY], OMNI),
    _rule("route_type", "less_than", 4, BOTH),
]


def _rig(rules=RULES):
    rig = _Rig({"repeat_on_ingress": True, "origin_tx": "all"})
    rig.handler.local_hash_bytes = US
    rig.handler.policy_engine = PolicyEngine({"enabled": True, "rules": rules})
    return rig


def _path(packet, *hops):
    packet.path = bytearray(b"".join(hops))
    packet.path_len = PathUtils.encode_path_len(3, len(hops))
    return packet


def _trace(*hops):
    return _direct(payload=bytes(8) + b"\x01" + b"".join(hops), path=b"", payload_type=TRACE)


def _to(key, packet):
    packet._dest_pubkey = bytes.fromhex(key)
    return packet


@pytest.mark.asyncio
@pytest.mark.parametrize("ingress", BOTH)
@pytest.mark.parametrize(
    "make, hops, expected",
    [
        (_flood, [NEAR, FAR], OMNI),
        (_flood, [FAR, NEAR], BOTH),
        (_flood, [], BOTH),
        (_direct, [US, FAR], YAGI),
        (_direct, [US, NEAR, FAR], OMNI),
        (_direct, [US], BOTH),
    ],
)
async def test_heard_packets(ingress, make, hops, expected):
    rig = _rig()
    assert await rig.handler(_path(make(rx=ingress), *hops), _rx(ingress))
    assert rig.air.order == expected


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "packet, expected",
    [
        (_path(_direct(), FAR, NEAR), YAGI),
        (_path(_direct(), NEAR), OMNI),
        (_trace(b"\xc0\xff"), YAGI),
        (_trace(b"\xf2\x01"), OMNI),
        (_to(FAR_KEY, _direct(path=b"")), YAGI),
        (_to("C0" + "11" * 31, _direct(path=b"")), BOTH),
        (_flood(), BOTH),
    ],
)
async def test_packets_this_node_sends(packet, expected):
    rig = _rig()
    assert await rig.handler(packet, {}, local_transmission=True)
    assert rig.air.order == expected


@pytest.mark.asyncio
async def test_disconnected_radio_is_skipped_until_it_is_back():
    rig = _rig()
    for n, (connected, expected) in enumerate([(True, YAGI), (False, OMNI), (True, YAGI)]):
        rig.link.is_connected = connected
        rig.air.frames.clear()
        packet = _path(_direct(payload=bytes([n, 1, 2, 3]), rx="local"), US, FAR)
        assert await rig.handler(packet, _rx("local"))
        assert rig.air.order == expected


@pytest.mark.asyncio
async def test_unknown_radio_falls_back_to_the_ones_there_are():
    rig = _rig([_rule("route_type", "less_than", 4, ["typo"])])
    assert await rig.handler(_flood(rx="local"), _rx("local"))
    assert rig.air.order == BOTH


@pytest.mark.parametrize(
    "actual, op, expected, result",
    [
        ("C0", "equals", "C0FFEE", True),
        ("C0FFEE", "equals", "0xc0ffee", True),
        ("C0FFEF", "equals", "C0FFEE", False),
        ("AB12", "in", ["C0FFEE", "AB"], True),
        ("AB12", "not_in", ["C0FFEE"], True),
        ("C0", "not_equals", "C0FFEE", False),
        (None, "not_equals", "C0FFEE", False),
    ],
)
def test_node_ids_compare_over_the_bytes_both_have(actual, op, expected, result):
    assert PolicyEngine._compare_node_id(actual, op, expected) is result


def test_trace_passed_on_names_the_hop_after_us():
    packet = _trace(b"\xab\xcd", b"\xc0\xff")
    assert PolicyEngine._next_hop(packet, False) == "c0ff"
    packet.path_len = 1
    assert PolicyEngine._next_hop(packet, True) == "c0ff"
