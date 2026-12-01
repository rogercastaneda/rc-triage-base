import socket

import pytest


@pytest.fixture(autouse=True)
def no_network(monkeypatch):
    """No test may reach the network from this process. External tools run as subprocesses."""

    def never(*_, **__):
        raise AssertionError("a test must not reach the network")

    monkeypatch.setattr(socket.socket, "connect", never)
    monkeypatch.setattr(socket.socket, "connect_ex", never)
    monkeypatch.setattr(socket, "getaddrinfo", never)
