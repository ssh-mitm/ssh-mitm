"""Limits, authentication order and routing of the MOSH UDP proxy."""

import base64
import socket
from collections.abc import Iterator

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESOCB3

from sshmitm.apps.mosh import proxy as mosh_proxy

KEY = bytes(16)


def datagram(seq: int, from_server: bool = False) -> bytes:
    nonce = (seq | (mosh_proxy.TO_CLIENT if from_server else 0)).to_bytes(8, "big")
    return nonce + AESOCB3(KEY).encrypt(bytes(4) + nonce, bytes(14), None)


def udp_socket() -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(2)
    return sock


@pytest.fixture
def server() -> Iterator[socket.socket]:
    with udp_socket() as sock:
        yield sock


@pytest.fixture
def udp_proxy(server: socket.socket) -> Iterator[mosh_proxy.UdpProxy]:
    proxy = mosh_proxy.UdpProxy(
        base64.b64encode(KEY).decode().rstrip("="),
        "localhost",
        server.getsockname()[1],
        listen_ip="127.0.0.1",
        monitor_port=None,
    )
    yield proxy
    proxy.socket.close()


def push(proxy: mosh_proxy.UdpProxy, source: socket.socket, data: bytes) -> None:
    source.sendto(data, ("127.0.0.1", proxy.get_bind_port()))
    proxy.receive(65535)


@pytest.mark.parametrize("data", [b"x", b"x" * 8, b"x" * 23, b"garbage" * 4])
def test_unauthenticated_datagram_changes_nothing(
    udp_proxy: mosh_proxy.UdpProxy, data: bytes
) -> None:
    with udp_socket() as sender:
        push(udp_proxy, sender, data)
    assert udp_proxy.client_addr is None


def test_packets_are_forwarded_in_both_directions(
    udp_proxy: mosh_proxy.UdpProxy, server: socket.socket
) -> None:
    with udp_socket() as client:
        push(udp_proxy, client, datagram(1))
        assert server.recv(100) == datagram(1)
        push(udp_proxy, server, datagram(1, from_server=True))
        assert client.recv(100) == datagram(1, from_server=True)


def test_roaming_client_keeps_reaching_the_server(
    udp_proxy: mosh_proxy.UdpProxy, server: socket.socket
) -> None:
    with udp_socket() as old, udp_socket() as new:
        push(udp_proxy, old, datagram(1))
        push(udp_proxy, new, datagram(2))
        assert [server.recv(100), server.recv(100)] == [datagram(1), datagram(2)]
        push(udp_proxy, server, datagram(1, from_server=True))
        assert new.recv(100) == datagram(1, from_server=True)


def test_replayed_datagram_does_not_take_over_the_client(
    udp_proxy: mosh_proxy.UdpProxy,
) -> None:
    with udp_socket() as client, udp_socket() as replayer:
        push(udp_proxy, client, datagram(5))
        push(udp_proxy, replayer, datagram(5))
        push(udp_proxy, replayer, datagram(4))
        assert udp_proxy.client_addr == client.getsockname()


def test_server_datagram_before_any_client_is_dropped(
    udp_proxy: mosh_proxy.UdpProxy, server: socket.socket
) -> None:
    push(udp_proxy, server, datagram(1, from_server=True))
    assert udp_proxy.client_addr is None


def test_pending_fragments_are_capped(udp_proxy: mosh_proxy.UdpProxy) -> None:
    for i in range(mosh_proxy.MAX_PENDING_FRAGMENTS + 50):
        udp_proxy._handle_fragment(
            ("10.1.0.1", 1000 + i),
            i.to_bytes(8, "big"),
            (0).to_bytes(2, "big"),
            b"x",
        )
    assert len(udp_proxy._fragments) == mosh_proxy.MAX_PENDING_FRAGMENTS
