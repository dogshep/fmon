"""Only the worker reaches the internet (T053, research section 7)."""

from pathlib import Path

import yaml

COMPOSE = Path(__file__).resolve().parents[2] / "compose.yaml"
NO_NETWORK = ("app", "migrate", "db")


def services():
    return yaml.safe_load(COMPOSE.read_text())["services"]


def test_app_migrate_and_db_have_no_network():
    found = services()
    for name in NO_NETWORK:
        service = found[name]
        assert service.get("network_mode") == "none", name
        assert "networks" not in service, name
        assert "ports" not in service and "expose" not in service, name


def test_worker_has_its_own_network_and_no_ports():
    worker = services()["worker"]
    assert worker["command"] == ["fmon", "worker"]
    assert worker.get("networks") == ["egress"]
    assert "network_mode" not in worker
    assert "ports" not in worker and "expose" not in worker
    assert worker["restart"] == "unless-stopped"
    assert "HTTPS_PROXY" in worker["environment"]
    assert "dbsocket:/var/run/postgresql" in worker["volumes"]


def test_no_other_service_shares_the_egress_network():
    found = services()
    using = [name for name, s in found.items() if "egress" in (s.get("networks") or [])]
    assert using == ["worker"]
