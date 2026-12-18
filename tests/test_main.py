from main import get_status


def test_project_name():
    assert get_status()["project"] == "NIGHTOPS AI"


def test_all_five_agents_are_registered():
    agents = get_status()["agents"]

    assert len(agents) == 5
    assert "orchestrator" in agents
    assert "investigator" in agents
    assert "developer" in agents
    assert "tester" in agents
    assert "reviewer" in agents


def test_initial_status():
    assert get_status()["status"] == "initializing"
