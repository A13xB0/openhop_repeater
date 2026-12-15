"""Choose which radios repeat a packet: per radio, and per policy rule.

The setup that asked for this (two radios on one node):

- ``omni`` covers the local area,
- ``yagi`` is aimed at a distant repeater, ``C0FFEE``.

Packets the Yagi hears from C0FFEE go out the omni only; anything the omni
hears goes out both. These drive the real Dispatcher and FabricRadio from the
fan-out rig, so only the radios are fake.
"""

import pytest

from repeater.config import validate_fabric_config
from repeater.policy_engine import PolicyEngine
from tests.test_fabric_fanout import (
    _flood,
    _Rig,
    _rx,
)

C0FFEE = 0xC0
OTHER = 0x42


def _rig(fabric=None, radios=None, rules=None):
    # The rig's two radios are "local" and "link": read them as omni and yagi.
    rig = _Rig(fabric or {})
    if radios is not None:
        rig.handler.config["radios"] = radios
    if rules is not None:
        rig.handler.policy_engine = PolicyEngine(
            {"enabled": True, "default_action": "allow", "rules": rules}
        )
    return rig


def _heard_on(radio):
    return {"field": "rx_radio_id", "op": "equals", "value": radio}


def _rule(rule_id, conditions, tx_radios=None, action="allow"):
    then = {"action": action}
    if tx_radios is not None:
        then["tx_radios"] = tx_radios
    return {"id": rule_id, "if": {"all": conditions}, "then": then}


# ---------------------------------------------------------------------------
# radios[].repeat_on_ingress
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@pytest.mark.parametrize(
    "ingress, expected",
    [("local", ["link", "local"]), ("link", ["local"])],
)
async def test_each_radio_decides_whether_it_repeats_on_itself(ingress, expected):
    rig = _rig(
        radios=[
            {"id": "local", "repeat_on_ingress": True},
            {"id": "link", "repeat_on_ingress": False},
        ]
    )
    assert await rig.handler(_flood(rx=ingress), _rx(ingress)) is True
    assert rig.air.order == expected


@pytest.mark.asyncio
@pytest.mark.parametrize("ingress, expected", [("local", ["link"]), ("link", ["local", "link"])])
async def test_a_radio_without_its_own_setting_follows_the_fabric(ingress, expected):
    rig = _rig(
        fabric={"repeat_on_ingress": True},
        radios=[{"id": "local", "repeat_on_ingress": False}, {"id": "link"}],
    )
    assert await rig.handler(_flood(rx=ingress), _rx(ingress)) is True
    assert rig.air.order == expected


def test_per_radio_repeat_on_ingress_is_validated_like_the_fabric_one():
    radios = [{"id": "omni", "repeat_on_ingress": True}, {"id": "yagi"}]
    assert validate_fabric_config({"fabric": {"tx_mode": "bridge"}, "radios": radios}) == (
        False,
        "default",
    )
    with pytest.raises(ValueError, match=r"radios\[\]\.repeat_on_ingress requires fabric.tx_mode"):
        validate_fabric_config({"fabric": {"tx_mode": "sticky"}, "radios": radios})
    with pytest.raises(ValueError, match="must be true or false"):
        validate_fabric_config(
            {
                "fabric": {"tx_mode": "bridge"},
                "radios": [{"id": "omni", "repeat_on_ingress": "yes"}, {"id": "yagi"}],
            }
        )


def test_radios_can_switch_off_a_fabric_wide_repeat_outside_bridge():
    # Every radio opting out leaves nothing that needs bridge mode.
    radios = [
        {"id": "omni", "repeat_on_ingress": False},
        {"id": "yagi", "repeat_on_ingress": False},
    ]
    validate_fabric_config(
        {"fabric": {"tx_mode": "sticky", "repeat_on_ingress": True}, "radios": radios}
    )


# ---------------------------------------------------------------------------
# last_hop
# ---------------------------------------------------------------------------


class _Pkt:
    def __init__(self, hashes, route=1):
        self.header = route
        self.payload = bytearray(b"\x00")
        self._hashes = hashes

    def get_path_hashes_hex(self):
        return self._hashes


def _matches(hashes, op, value, route=1):
    engine = PolicyEngine(
        {
            "enabled": True,
            "default_action": "allow",
            "rules": [
                {
                    "id": 1,
                    "if": {"field": "last_hop", "op": op, "value": value},
                    "then": "log_only",
                }
            ],
        }
    )
    return engine.evaluate(_Pkt(hashes, route), {}).matched


@pytest.mark.parametrize(
    "hashes, value, expected",
    [
        (["11", "C0"], "C0FFEE", True),  # 1-byte hash: first byte decides
        (["11", "C0FF"], "C0FFEE", True),
        (["11", "C0FFEE"], "c0ffee", True),
        (["11", "C0FFEE"], "0xC0FFEE", True),
        (["11", "C0FFEF"], "C0FFEE", False),
        (["C0", "11"], "C0FFEE", False),  # only the newest hop counts
        ([], "C0FFEE", False),  # heard straight from its sender
        (["C0FFEE"], "C0FFEE" + "00" * 29, True),  # a full public key
    ],
)
def test_last_hop_matches_over_the_bytes_both_ids_have(hashes, value, expected):
    assert _matches(hashes, "equals", value) is expected
    assert _matches(hashes, "starts_with", value) is expected


def test_last_hop_in_a_list_and_not_equals():
    assert _matches(["AB12"], "in", ["C0FFEE", "AB"]) is True
    assert _matches(["AB12"], "in", ["C0FFEE"]) is False
    assert _matches(["AB12"], "not_equals", "C0FFEE") is True
    assert _matches(["C0"], "not_equals", "C0FFEE") is False
    assert _matches([], "not_equals", "C0FFEE") is False


def test_a_direct_packet_has_no_last_hop():
    # Its path is the route ahead, not the hops behind.
    assert _matches(["C0"], "equals", "C0", route=2) is False


def test_a_bad_node_id_never_matches():
    assert _matches(["C0"], "equals", "C0F") is False
    assert _matches(["C0"], "equals", "XYZW") is False
