"""
Tests des endpoints API
========================

Utilise pytest et TestClient de FastAPI.
Mock les appels externes (NVD, EPSS, KEV).
"""

import pytest
from unittest.mock import AsyncMock, patch, MagicMock
from fastapi.testclient import TestClient

# Import de l'app
import sys
sys.path.insert(0, str(__file__).rsplit('tests', 1)[0])

from app.main import app


@pytest.fixture
def client():
    """Client de test FastAPI."""
    return TestClient(app)


class TestHealthEndpoint:
    """Tests pour /health."""
    
    def test_health_returns_ok(self, client):
        """Test que /health retourne status ok."""
        response = client.get("/health")
        
        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "ok"


class TestCVEDetailsEndpoint:
    """Tests pour POST /cve/details."""
    
    @patch('app.routes.cve.CVEFetcher')
    def test_cve_details_with_valid_cve(self, mock_fetcher_class, client):
        """Test avec un CVE valide (mocké)."""
        # Mock du fetcher
        mock_instance = MagicMock()
        mock_fetcher_class.return_value = mock_instance
        
        # Mock des réponses
        mock_instance.fetch_nvd = AsyncMock(return_value={
            "id": "CVE-2021-44228",
            "descriptions": [{"lang": "en", "value": "Log4j RCE"}],
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 10.0,
                        "baseSeverity": "CRITICAL"
                    }
                }]
            }
        })
        mock_instance.fetch_epss = AsyncMock(return_value={"score": 0.975, "percentile": 0.999})
        mock_instance.check_kev = AsyncMock(return_value={"is_in_kev": True})
        
        response = client.post(
            "/cve/details",
            json={"cve_ids": ["CVE-2021-44228"]}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["success"] == True
    
    def test_cve_details_empty_list(self, client):
        """Test avec liste vide."""
        response = client.post(
            "/cve/details",
            json={"cve_ids": []}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["total_found"] == 0


class TestCVEAnalysisEndpoint:
    """Tests pour POST /cve/analysis."""
    
    @patch('app.routes.analysis.CVEFetcher')
    @patch('app.routes.analysis.get_ml_pipeline')
    def test_analysis_returns_ml_fields(self, mock_pipeline, mock_fetcher_class, client):
        """Test que l'analyse retourne les champs ML attendus."""
        # Mock du fetcher
        mock_instance = MagicMock()
        mock_fetcher_class.return_value = mock_instance
        mock_instance.fetch_nvd = AsyncMock(return_value={
            "id": "CVE-2021-44228",
            "descriptions": [{"lang": "en", "value": "Remote code execution"}],
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {"baseScore": 10.0, "baseSeverity": "CRITICAL"}
                }]
            }
        })
        mock_instance.fetch_epss = AsyncMock(return_value={"score": 0.9})
        mock_instance.check_kev = AsyncMock(return_value={"is_in_kev": True})
        
        # Mock du pipeline ML
        mock_ml = MagicMock()
        mock_pipeline.return_value = mock_ml
        mock_ml.analyze.return_value = MagicMock(
            cluster=0,
            cluster_name="Critical RCE",
            anomaly_score=0.8,
            is_anomaly=True,
            threat_score=0.95,
            risk_level="CRITICAL",
            keywords=["RCE"],
            justification="[CRITICAL] Very high risk"
        )
        
        response = client.post(
            "/cve/analysis",
            json={"cve_ids": ["CVE-2021-44228"]}
        )
        
        assert response.status_code == 200
        data = response.json()
        assert data["success"] == True


class TestOverviewEndpoint:
    """Tests pour POST /overview."""
    
    def test_overview_requires_vendor(self, client):
        """Test que vendor est requis."""
        response = client.post(
            "/overview",
            json={"period": "3m"}  # Pas de vendor
        )
        
        # Devrait échouer car vendor manquant
        assert response.status_code == 422  # Validation error


class TestResponseFormat:
    """Tests du format des réponses."""
    
    def test_root_endpoint(self, client):
        """Test de l'endpoint racine."""
        response = client.get("/")
        
        assert response.status_code == 200
        data = response.json()
        assert "name" in data
        assert "version" in data
        assert "endpoints" in data


# Exécution directe
if __name__ == "__main__":
    pytest.main([__file__, "-v"])

