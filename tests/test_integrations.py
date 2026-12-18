from unittest.mock import patch

from integrations.manager import IntegrationManager


def test_all_integrations_available():
    with patch("integrations.manager.TirionAdapter") as t, \
         patch("integrations.manager.OmegaAdapter") as o, \
         patch("integrations.manager.SonarAdapter") as s:
        for adapter in (t, o, s):
            adapter.return_value.get_version.return_value = "test"
        results = IntegrationManager().get_status()
        assert len(results) == 3
        assert all(v["status"] == "available" for v in results.values())


def test_unavailable_integration():
    with patch("integrations.manager.TirionAdapter") as t, \
         patch("integrations.manager.OmegaAdapter"), \
         patch("integrations.manager.SonarAdapter"):
        t.return_value.get_version.side_effect = RuntimeError("Offline")
        result = IntegrationManager().get_status()
        assert result["tirion"]["status"] == "unavailable"
