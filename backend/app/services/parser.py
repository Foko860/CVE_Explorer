"""
Service Parser
===============
Parse et structure les données brutes des APIs.

Inclut le helper parse_cvss() pour normaliser les scores et sévérités.
"""

from typing import Dict, List, Any, Optional, Tuple


def parse_cvss(value: Any) -> Tuple[Optional[float], str]:
    """
    Parse une valeur CVSS et retourne le score normalisé avec la sévérité.
    
    Gère:
    - Nombres (int, float): 10, 10.0, 7.5
    - Strings numériques: "10.0", "7.5"
    - Valeurs invalides: None, "Unknown", ""
    
    Seuils de sévérité (NVD standard):
    - CVSS >= 9.0 → "CRITICAL"
    - 7.0 <= CVSS < 9.0 → "HIGH"
    - 4.0 <= CVSS < 7.0 → "MEDIUM"
    - 0.1 <= CVSS < 4.0 → "LOW"
    - CVSS == 0 → "NONE"
    - CVSS manquant/invalide → "UNKNOWN"
    
    Args:
        value: Score CVSS (float, int, str, ou None)
        
    Returns:
        Tuple (score: Optional[float], severity: str)
        
    Examples:
        >>> parse_cvss(10.0)
        (10.0, "CRITICAL")
        >>> parse_cvss("7.5")
        (7.5, "HIGH")
        >>> parse_cvss("Unknown")
        (None, "UNKNOWN")
        >>> parse_cvss(None)
        (None, "UNKNOWN")
    """
    # Cas None
    if value is None:
        return (None, "UNKNOWN")
    
    # Cas numérique direct
    if isinstance(value, (int, float)):
        score = float(value)
        return (score, _cvss_to_severity(score))
    
    # Cas string
    if isinstance(value, str):
        # Nettoyer
        cleaned = value.strip().lower()
        
        # Valeurs non-numériques connues
        if cleaned in ("unknown", "n/a", "na", "", "none", "null"):
            return (None, "UNKNOWN")
        
        # Tenter de parser comme float
        try:
            score = float(cleaned)
            return (score, _cvss_to_severity(score))
        except ValueError:
            return (None, "UNKNOWN")
    
    # Type non supporté
    return (None, "UNKNOWN")


def _cvss_to_severity(score: float) -> str:
    """
    Convertit un score CVSS en niveau de sévérité (standard NVD).
    
    Args:
        score: Score CVSS (0-10)
        
    Returns:
        Sévérité canonique en majuscules
    """
    if score >= 9.0:
        return "CRITICAL"
    elif score >= 7.0:
        return "HIGH"
    elif score >= 4.0:
        return "MEDIUM"
    elif score > 0:
        return "LOW"
    else:
        return "NONE"


def normalize_boolean(value: Any) -> bool:
    """
    Normalise une valeur en booléen.
    
    Args:
        value: Valeur à normaliser (bool, str, int, None)
        
    Returns:
        True ou False
    """
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        return value.lower() in ("true", "1", "yes", "y")
    if isinstance(value, (int, float)):
        return value > 0
    return False


class CVEParser:
    """
    Parse les réponses des APIs externes en format structuré.
    
    Garantit:
    - cvss_score: float ou None (jamais "Unknown" string)
    - severity: CRITICAL|HIGH|MEDIUM|LOW|NONE|UNKNOWN (majuscules)
    - is_exploited: bool (pas de string)
    """
    
    def parse_nvd_response(self, cve_data: Dict) -> Dict[str, Any]:
        """
        Parse la réponse NVD complète.
        
        Args:
            cve_data: Données brutes du CVE depuis NVD
            
        Returns:
            Dictionnaire structuré avec types normalisés
        """
        result = {
            "cve_id": cve_data.get("id", "Unknown"),
            "description": self._extract_description(cve_data),
            "published": cve_data.get("published"),
            "last_modified": cve_data.get("lastModified"),
            "cvss_v3": self._extract_cvss_v3(cve_data),
            "cwes": self._extract_cwes(cve_data),
            "references": self._extract_references(cve_data),
            "affected_products": self._extract_affected_products(cve_data)
        }
        
        return result
    
    def _extract_description(self, cve_data: Dict) -> str:
        """Extrait la description en anglais."""
        descriptions = cve_data.get("descriptions", [])
        for desc in descriptions:
            if desc.get("lang") == "en":
                return desc.get("value", "")
        return ""
    
    def _extract_cvss_v3(self, cve_data: Dict) -> Dict[str, Any]:
        """
        Extrait les métriques CVSS v3 avec sévérité corrigée.
        
        IMPORTANT: Si baseSeverity est absent ou "Unknown",
        on le calcule à partir du score.
        """
        metrics = cve_data.get("metrics", {})
        
        # Chercher CVSS v3.1 puis v3.0
        for version in ["cvssMetricV31", "cvssMetricV30"]:
            if version in metrics and metrics[version]:
                cvss_info = metrics[version][0]
                cvss_data = cvss_info.get("cvssData", {})
                
                # Parser et normaliser le score
                raw_score = cvss_data.get("baseScore")
                cvss_score, calculated_severity = parse_cvss(raw_score)
                
                # Utiliser la sévérité de l'API si valide, sinon calculée
                api_severity = cvss_data.get("baseSeverity", "")
                if api_severity and api_severity.upper() in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"):
                    severity = api_severity.upper()
                else:
                    severity = calculated_severity
                
                return {
                    "score": cvss_score,
                    "severity": severity,
                    "impact_score": cvss_info.get("impactScore"),
                    "exploitability_score": cvss_info.get("exploitabilityScore"),
                    "vector_string": cvss_data.get("vectorString"),
                    "attack_vector": cvss_data.get("attackVector"),
                    "attack_complexity": cvss_data.get("attackComplexity"),
                    "privileges_required": cvss_data.get("privilegesRequired"),
                    "user_interaction": cvss_data.get("userInteraction"),
                    "scope": cvss_data.get("scope"),
                    "confidentiality_impact": cvss_data.get("confidentialityImpact"),
                    "integrity_impact": cvss_data.get("integrityImpact"),
                    "availability_impact": cvss_data.get("availabilityImpact")
                }
        
        # Pas de CVSS v3 trouvé
        return {
            "score": None,
            "severity": "UNKNOWN"
        }
    
    def _extract_cwes(self, cve_data: Dict) -> List[Dict[str, str]]:
        """Extrait les CWE associés."""
        cwes = []
        weaknesses = cve_data.get("weaknesses", [])
        
        for weakness in weaknesses:
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en":
                    cwe_id = desc.get("value", "")
                    if cwe_id.startswith("CWE-"):
                        cwes.append({
                            "id": cwe_id,
                            "description": self._get_cwe_description(cwe_id)
                        })
        
        return cwes if cwes else [{"id": "Unknown", "description": "No CWE assigned"}]
    
    def _extract_references(self, cve_data: Dict) -> List[str]:
        """Extrait les URLs de référence."""
        references = cve_data.get("references", [])
        return [ref.get("url") for ref in references[:10] if ref.get("url")]
    
    def _extract_affected_products(self, cve_data: Dict) -> List[str]:
        """Extrait les produits affectés depuis les configurations."""
        products = []
        configurations = cve_data.get("configurations", [])
        
        for config in configurations:
            nodes = config.get("nodes", [])
            for node in nodes:
                cpe_matches = node.get("cpeMatch", [])
                for cpe in cpe_matches:
                    criteria = cpe.get("criteria", "")
                    if criteria:
                        # Parser le CPE pour extraire vendor:product
                        parts = criteria.split(":")
                        if len(parts) >= 5:
                            vendor = parts[3]
                            product = parts[4]
                            if vendor != "*" and product != "*":
                                products.append(f"{vendor}:{product}")
        
        # Dédupliquer et limiter
        return list(set(products))[:20]
    
    def _get_cwe_description(self, cwe_id: str) -> str:
        """Retourne une description pour les CWE courants."""
        cwe_map = {
            "CWE-79": "Cross-site Scripting (XSS)",
            "CWE-89": "SQL Injection",
            "CWE-94": "Code Injection",
            "CWE-78": "OS Command Injection",
            "CWE-20": "Improper Input Validation",
            "CWE-22": "Path Traversal",
            "CWE-352": "Cross-Site Request Forgery (CSRF)",
            "CWE-287": "Improper Authentication",
            "CWE-306": "Missing Authentication",
            "CWE-502": "Deserialization of Untrusted Data",
            "CWE-611": "XML External Entity (XXE)",
            "CWE-918": "Server-Side Request Forgery (SSRF)",
            "CWE-434": "Unrestricted File Upload",
            "CWE-119": "Buffer Overflow",
            "CWE-125": "Out-of-bounds Read",
            "CWE-787": "Out-of-bounds Write",
            "CWE-416": "Use After Free",
            "CWE-190": "Integer Overflow",
            "CWE-200": "Information Disclosure",
            "CWE-269": "Improper Privilege Management",
            "CWE-400": "Resource Exhaustion",
            "CWE-863": "Incorrect Authorization",
        }
        return cwe_map.get(cwe_id, "See MITRE CWE database")
