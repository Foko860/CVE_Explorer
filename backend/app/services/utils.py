"""
Utilitaires
============
Fonctions helper pour le backend.
"""

from datetime import datetime, timedelta
from typing import Optional
import re


def parse_period(period: str) -> datetime:
    """
    Convertit une période en date de début.
    
    Args:
        period: Format court (1m, 3m, 6m, 1y) ou long (1 mois, 1 year)
        
    Returns:
        datetime correspondant au début de la période
    """
    now = datetime.utcnow()
    period_lower = period.lower().strip()
    
    mapping = {
        '1m': 30, '3m': 90, '6m': 180, '1y': 365, '5y': 1825,
        '1 mois': 30, '3 mois': 90, '6 mois': 180, '1 an': 365,
        '1 month': 30, '3 months': 90, '6 months': 180, '1 year': 365,
        'all': 3650, 'tout': 3650
    }
    
    days = mapping.get(period_lower, 90)
    return now - timedelta(days=days)


def validate_cve_format(cve_id: str) -> bool:
    """
    Valide le format d'un identifiant CVE.
    
    Args:
        cve_id: L'identifiant à valider
        
    Returns:
        True si le format est valide (CVE-YYYY-NNNNN)
    """
    pattern = r'^CVE-\d{4}-\d{4,}$'
    return bool(re.match(pattern, cve_id.upper()))


def normalize_score(value: float, min_val: float = 0, max_val: float = 10) -> float:
    """
    Normalise un score entre 0 et 1.
    
    Args:
        value: Valeur à normaliser
        min_val: Valeur minimale de l'échelle
        max_val: Valeur maximale de l'échelle
        
    Returns:
        Valeur normalisée entre 0 et 1
    """
    if max_val == min_val:
        return 0.5
    return (value - min_val) / (max_val - min_val)


def truncate_text(text: str, max_length: int = 200) -> str:
    """Tronque un texte avec ellipsis."""
    if not text:
        return ""
    if len(text) <= max_length:
        return text
    return text[:max_length] + "..."


def format_date(iso_date: Optional[str]) -> str:
    """Formate une date ISO en format lisible."""
    if not iso_date:
        return "N/A"
    try:
        dt = datetime.fromisoformat(iso_date.replace('Z', '+00:00'))
        return dt.strftime("%d %b %Y")
    except:
        return iso_date[:10] if len(iso_date) >= 10 else iso_date


def get_severity_color(severity: str) -> str:
    """Retourne la couleur hexadécimale pour une sévérité."""
    colors = {
        "CRITICAL": "#9e1b1b",
        "HIGH": "#f85149",
        "MEDIUM": "#d29922",
        "LOW": "#3fb950",
        "NONE": "#8b949e"
    }
    return colors.get(severity.upper(), "#8b949e")

