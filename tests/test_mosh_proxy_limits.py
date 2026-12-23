"""Limits and authentication order of the MOSH UDP proxy."""

import socket
from collections.abc import Iterator
from unittest import mock

import pytest

from sshmitm.apps.mosh import proxy as mosh_proxy

KEY = "A" * 22


@pytest.fixture
def udp_proxy() -> Iterator[mosh_proxy.UdpProxy]:
    proxy = mosh_proxy.UdpProxy(
        KEY, "127.0.0.1", 20000, listen_ip="127.0.0.1", monitor_port=None
    )
    yield proxy
    proxy.socket.close()


@pytest.fixture
def clock() -> Iterator[list[float]]:
    now = [1000.0]
    with mock.patch.object(mosh_proxy.time, "monotonic", lambda: now[0]):
        yield now


def test_unauthenticated_datagram_creates_no_pair(
    udp_proxy: mosh_proxy.UdpProxy,
) -> None:
    sender = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sender.sendto(b"garbage" * 4, ("127.0.0.1", udp_proxy.get_bind_port()))
        udp_proxy.receive(65535)
    finally:
        sender.close()
    assert udp_proxy.pair_list == []


def test_pair_table_is_capped(
    udp_proxy: mosh_proxy.UdpProxy, clock: list[float]
) -> None:
    results = [udp_proxy.check_pairing(("10.0.0.1", i)) for i in range(1, 200)]
    assert len(udp_proxy.pair_list) == mosh_proxy.MAX_PAIRS
    assert results[mosh_proxy.MAX_PAIRS] is None
    assert results[0] == ("127.0.0.1", 20000)


def test_idle_pairs_expire_and_ports_are_reused(
    udp_proxy: mosh_proxy.UdpProxy, clock: list[float]
) -> None:
    udp_proxy.check_pairing(("10.0.0.1", 1))
    udp_proxy.check_pairing(("10.0.0.2", 1))
    clock[0] += mosh_proxy.PAIR_IDLE_TIMEOUT + 1
    assert udp_proxy.check_pairing(("10.0.0.3", 1)) == ("127.0.0.1", 20000)
    assert [pair[0] for pair in udp_proxy.pair_list] == [("10.0.0.3", 1)]


def test_active_pair_survives_pruning(
    udp_proxy: mosh_proxy.UdpProxy, clock: list[float]
) -> None:
    udp_proxy.check_pairing(("10.0.0.1", 1))
    udp_proxy.check_pairing(("10.0.0.2", 1))
    clock[0] += mosh_proxy.PAIR_IDLE_TIMEOUT - 5
    assert udp_proxy.check_pairing(("10.0.0.1", 1)) == ("127.0.0.1", 20000)
    clock[0] += 10
    udp_proxy.check_pairing(("10.0.0.3", 1))
    assert [pair[0] for pair in udp_proxy.pair_list] == [
        ("10.0.0.1", 1),
        ("10.0.0.3", 1),
    ]


def test_pending_fragments_are_capped(udp_proxy: mosh_proxy.UdpProxy) -> None:
    for i in range(mosh_proxy.MAX_PENDING_FRAGMENTS + 50):
        udp_proxy._handle_fragment(
            ("10.1.0.1", 1000 + i),
            i.to_bytes(8, "big"),
            (0).to_bytes(2, "big"),
            b"x",
        )
    assert len(udp_proxy._fragments) == mosh_proxy.MAX_PENDING_FRAGMENTS


def test_server_packet_after_idle_timeout_does_not_become_a_client(
    udp_proxy: mosh_proxy.UdpProxy, clock: list[float]
) -> None:
    client = ("10.0.0.1", 5000)
    server_side = udp_proxy.check_pairing(client)
    assert server_side == ("127.0.0.1", 20000)

    # Both sides silent past the timeout, then the mosh-server sends first.
    clock[0] += mosh_proxy.PAIR_IDLE_TIMEOUT + 1
    assert udp_proxy.check_pairing(server_side) is None
    assert udp_proxy.pair_list == []

    # The real client comes back and must still get the mosh-server port.
    assert udp_proxy.check_pairing(client) == server_side
    assert [pair[0] for pair in udp_proxy.pair_list] == [client]
