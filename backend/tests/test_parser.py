"""
Tests unitaires pour le parser CVE
===================================

Couvre:
- parse_cvss() avec tous les cas edge
- _cvss_to_severity() 
- normalize_boolean()
- CVEParser._extract_cvss_v3()
"""

import pytest
from app.services.parser import parse_cvss, _cvss_to_severity, normalize_boolean, CVEParser


class TestParseCvss:
    """Tests pour la fonction parse_cvss()."""
    
    # Test des scores numériques
    @pytest.mark.parametrize("input_value,expected_score,expected_severity", [
        # CRITICAL (>= 9.0)
        (10.0, 10.0, "CRITICAL"),
        (10, 10.0, "CRITICAL"),
        (9.8, 9.8, "CRITICAL"),
        (9.0, 9.0, "CRITICAL"),
        
        # HIGH (7.0 - 8.9)
        (8.9, 8.9, "HIGH"),
        (7.5, 7.5, "HIGH"),
        (7.0, 7.0, "HIGH"),
        
        # MEDIUM (4.0 - 6.9)
        (6.9, 6.9, "MEDIUM"),
        (5.5, 5.5, "MEDIUM"),
        (4.0, 4.0, "MEDIUM"),
        
        # LOW (0.1 - 3.9)
        (3.9, 3.9, "LOW"),
        (2.0, 2.0, "LOW"),
        (0.1, 0.1, "LOW"),
        
        # NONE (0)
        (0.0, 0.0, "NONE"),
        (0, 0.0, "NONE"),
    ])
    def test_numeric_scores(self, input_value, expected_score, expected_severity):
        """Test des scores numériques (int et float)."""
        score, severity = parse_cvss(input_value)
        assert score == expected_score
        assert severity == expected_severity
    
    # Test des strings numériques
    @pytest.mark.parametrize("input_value,expected_score,expected_severity", [
        ("10.0", 10.0, "CRITICAL"),
        ("10", 10.0, "CRITICAL"),
        ("9.8", 9.8, "CRITICAL"),
        ("7.5", 7.5, "HIGH"),
        ("5.0", 5.0, "MEDIUM"),
        ("3.5", 3.5, "LOW"),
        ("0", 0.0, "NONE"),
        ("  7.5  ", 7.5, "HIGH"),  # Avec espaces
    ])
    def test_string_numeric_scores(self, input_value, expected_score, expected_severity):
        """Test des scores en format string."""
        score, severity = parse_cvss(input_value)
        assert score == expected_score
        assert severity == expected_severity
    
    # Test des valeurs invalides
    @pytest.mark.parametrize("input_value", [
        None,
        "Unknown",
        "unknown",
        "UNKNOWN",
        "N/A",
        "n/a",
        "NA",
        "",
        "  ",
        "none",
        "null",
        "abc",
        "not-a-number",
    ])
    def test_invalid_values_return_unknown(self, input_value):
        """Test que les valeurs invalides retournent (None, UNKNOWN)."""
        score, severity = parse_cvss(input_value)
        assert score is None
        assert severity == "UNKNOWN"
    
    # Test du bug original "10.0 Unknown"
    def test_bug_fix_10_unknown(self):
        """
        Test spécifique pour le bug rapporté:
        CVSS 10.0 avec severity Unknown.
        """
        # Le bug venait de strings comme "10.0" avec severity "Unknown"
        score, severity = parse_cvss("10.0")
        assert score == 10.0
        assert severity == "CRITICAL"
        
        score, severity = parse_cvss(10.0)
        assert score == 10.0
        assert severity == "CRITICAL"


class TestCvssToSeverity:
    """Tests pour _cvss_to_severity()."""
    
    @pytest.mark.parametrize("score,expected", [
        (10.0, "CRITICAL"),
        (9.0, "CRITICAL"),
        (8.9, "HIGH"),
        (7.0, "HIGH"),
        (6.9, "MEDIUM"),
        (4.0, "MEDIUM"),
        (3.9, "LOW"),
        (0.1, "LOW"),
        (0.0, "NONE"),
    ])
    def test_severity_thresholds(self, score, expected):
        """Test des seuils de sévérité."""
        assert _cvss_to_severity(score) == expected


class TestNormalizeBoolean:
    """Tests pour normalize_boolean()."""
    
    @pytest.mark.parametrize("input_value,expected", [
        # Booléens
        (True, True),
        (False, False),
        
        # Strings
        ("true", True),
        ("True", True),
        ("TRUE", True),
        ("false", False),
        ("False", False),
        ("yes", True),
        ("YES", True),
        ("y", True),
        ("1", True),
        ("0", False),
        ("no", False),
        
        # Nombres
        (1, True),
        (0, False),
        (1.0, True),
        (0.0, False),
        (-1, False),  # Négatif = False
        
        # None
        (None, False),
    ])
    def test_normalize_boolean(self, input_value, expected):
        """Test de la normalisation booléenne."""
        assert normalize_boolean(input_value) == expected


class TestCVEParser:
    """Tests pour la classe CVEParser."""
    
    @pytest.fixture
    def parser(self):
        return CVEParser()
    
    def test_extract_cvss_v3_with_score_and_severity(self, parser):
        """Test extraction CVSS avec score et sévérité présents."""
        cve_data = {
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
                    },
                    "impactScore": 5.9,
                    "exploitabilityScore": 3.9
                }]
            }
        }
        
        result = parser._extract_cvss_v3(cve_data)
        
        assert result["score"] == 9.8
        assert result["severity"] == "CRITICAL"
        assert result["impact_score"] == 5.9
    
    def test_extract_cvss_v3_missing_severity_calculated(self, parser):
        """Test que la sévérité est calculée si absente."""
        cve_data = {
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 10.0,
                        # baseSeverity manquant!
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"
                    }
                }]
            }
        }
        
        result = parser._extract_cvss_v3(cve_data)
        
        assert result["score"] == 10.0
        assert result["severity"] == "CRITICAL"  # Calculée depuis le score
    
    def test_extract_cvss_v3_unknown_severity_replaced(self, parser):
        """Test que 'Unknown' severity est remplacée par la calculée."""
        cve_data = {
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 10.0,
                        "baseSeverity": "Unknown"  # Bug original!
                    }
                }]
            }
        }
        
        result = parser._extract_cvss_v3(cve_data)
        
        assert result["score"] == 10.0
        assert result["severity"] == "CRITICAL"  # Corrigé!
    
    def test_extract_cvss_v3_no_metrics(self, parser):
        """Test avec aucune métrique CVSS."""
        cve_data = {"metrics": {}}
        
        result = parser._extract_cvss_v3(cve_data)
        
        assert result["score"] is None
        assert result["severity"] == "UNKNOWN"
    
    def test_parse_nvd_response_complete(self, parser):
        """Test parsing complet d'une réponse NVD."""
        cve_data = {
            "id": "CVE-2021-44228",
            "descriptions": [
                {"lang": "en", "value": "Apache Log4j2 RCE vulnerability"}
            ],
            "published": "2021-12-10T00:00:00",
            "metrics": {
                "cvssMetricV31": [{
                    "cvssData": {
                        "baseScore": 10.0,
                        "baseSeverity": "CRITICAL"
                    }
                }]
            },
            "weaknesses": [{
                "description": [{"lang": "en", "value": "CWE-502"}]
            }]
        }
        
        result = parser.parse_nvd_response(cve_data)
        
        assert result["cve_id"] == "CVE-2021-44228"
        assert result["description"] == "Apache Log4j2 RCE vulnerability"
        assert result["cvss_v3"]["score"] == 10.0
        assert result["cvss_v3"]["severity"] == "CRITICAL"
        assert len(result["cwes"]) == 1
        assert result["cwes"][0]["id"] == "CWE-502"


# Exécution directe
if __name__ == "__main__":
    pytest.main([__file__, "-v"])

