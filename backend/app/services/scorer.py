"""
Service Scorer
===============
Calcule le ThreatScore personnalisé pour les CVE.

Formule:
ThreatScore = 0.4 * CVSS + 0.3 * EPSS + 0.2 * exploit_status + 0.1 * anomaly_score
"""

from typing import Optional, Dict
from app.config import ScoringConfig


class ThreatScorer:
    """
    Calcule un score de menace personnalisé pour chaque CVE.
    
    Le ThreatScore combine:
    - CVSS (40%): Sévérité technique
    - EPSS (30%): Probabilité d'exploitation
    - KEV (20%): Exploitation active connue
    - Anomalie (10%): Caractère atypique détecté par ML
    """
    
    def __init__(self):
        """Initialise avec les poids de configuration."""
        self.w_cvss = ScoringConfig.WEIGHT_CVSS
        self.w_epss = ScoringConfig.WEIGHT_EPSS
        self.w_exploit = ScoringConfig.WEIGHT_EXPLOIT
        self.w_anomaly = ScoringConfig.WEIGHT_ANOMALY
    
    def calculate_threat_score(
        self,
        cvss_score: Optional[float],
        epss_score: Optional[float],
        is_exploited: bool,
        anomaly_score: Optional[float]
    ) -> Dict:
        """
        Calcule le ThreatScore composite.
        
        Args:
            cvss_score: Score CVSS (0-10)
            epss_score: Score EPSS (0-1)
            is_exploited: True si dans le KEV
            anomaly_score: Score d'anomalie ML (0-1)
            
        Returns:
            Dict avec threat_score, risk_level, et justification
        """
        # Normaliser les scores
        cvss_normalized = (cvss_score or 5.0) / 10.0  # Défaut: 5/10
        epss_normalized = epss_score or 0.1  # Défaut: 0.1
        exploit_normalized = 1.0 if is_exploited else 0.0
        anomaly_normalized = anomaly_score or 0.0
        
        # Calculer le score composite
        threat_score = (
            self.w_cvss * cvss_normalized +
            self.w_epss * epss_normalized +
            self.w_exploit * exploit_normalized +
            self.w_anomaly * anomaly_normalized
        )
        
        # Arrondir
        threat_score = round(threat_score, 4)
        
        # Déterminer le niveau de risque
        risk_level = self._get_risk_level(threat_score)
        
        # Générer la justification
        justification = self._generate_justification(
            cvss_score, epss_score, is_exploited, anomaly_score, risk_level
        )
        
        return {
            "threat_score": threat_score,
            "risk_level": risk_level,
            "justification": justification,
            "components": {
                "cvss_contribution": round(self.w_cvss * cvss_normalized, 4),
                "epss_contribution": round(self.w_epss * epss_normalized, 4),
                "exploit_contribution": round(self.w_exploit * exploit_normalized, 4),
                "anomaly_contribution": round(self.w_anomaly * anomaly_normalized, 4)
            }
        }
    
    def _get_risk_level(self, threat_score: float) -> str:
        """Détermine le niveau de risque selon le score."""
        if threat_score >= ScoringConfig.THRESHOLD_CRITICAL:
            return "CRITICAL"
        elif threat_score >= ScoringConfig.THRESHOLD_HIGH:
            return "HIGH"
        elif threat_score >= ScoringConfig.THRESHOLD_MEDIUM:
            return "MEDIUM"
        elif threat_score >= ScoringConfig.THRESHOLD_LOW:
            return "LOW"
        else:
            return "INFORMATIONAL"
    
    def _generate_justification(
        self,
        cvss: Optional[float],
        epss: Optional[float],
        is_exploited: bool,
        anomaly: Optional[float],
        risk_level: str
    ) -> str:
        """Génère une justification textuelle du score."""
        factors = []
        
        # CVSS
        if cvss:
            if cvss >= 9.0:
                factors.append(f"Sévérité CVSS critique ({cvss})")
            elif cvss >= 7.0:
                factors.append(f"Sévérité CVSS élevée ({cvss})")
            elif cvss >= 4.0:
                factors.append(f"Sévérité CVSS moyenne ({cvss})")
        
        # EPSS
        if epss:
            if epss >= 0.5:
                factors.append(f"Très haute probabilité d'exploitation (EPSS: {epss:.2%})")
            elif epss >= 0.1:
                factors.append(f"Probabilité d'exploitation significative (EPSS: {epss:.2%})")
        
        # KEV
        if is_exploited:
            factors.append("⚠️ Exploitation active confirmée (KEV)")
        
        # Anomalie
        if anomaly and anomaly >= 0.5:
            factors.append("Comportement atypique détecté par ML")
        
        if not factors:
            factors.append("Risque standard basé sur les métriques disponibles")
        
        return f"[{risk_level}] " + " | ".join(factors)

