"""
Service Fetcher - Version 2.0
==============================
Récupère les données depuis les APIs externes:
- NVD (National Vulnerability Database)
- EPSS (Exploit Prediction Scoring System)  
- KEV (Known Exploited Vulnerabilities)

Optimisations:
- Cache KEV avec chargement préalable
- Requêtes EPSS en batch
- Filtrage par période
"""

import httpx
import asyncio
from typing import Dict, List, Optional, Any, Set
from datetime import datetime, timedelta
from urllib.parse import quote

from app.config import NVD_API_BASE, NVD_API_KEY, KEV_API_URL, EPSS_API_BASE, APIConfig


class CVEFetcher:
    """
    Client optimisé pour récupérer les données CVE.
    
    Features:
    - Cache KEV (catalogue complet en mémoire)
    - Batch EPSS (plusieurs CVE en une requête)
    - Filtrage par période (pubStartDate/pubEndDate)
    """
    
    # Cache KEV partagé (singleton pattern)
    _kev_cache: Optional[Dict[str, Dict]] = None
    _kev_cache_time: Optional[datetime] = None
    _kev_cache_duration = timedelta(hours=6)
    
    def __init__(self):
        """Initialise le fetcher."""
        pass
    
    # =========================================================================
    # NVD API
    # =========================================================================
    
    async def fetch_nvd(self, cve_id: str) -> Optional[Dict[str, Any]]:
        """
        Récupère les détails d'un CVE depuis l'API NVD.
        """
        try:
            url = f"{NVD_API_BASE}?cveId={cve_id.upper()}"
            headers = self._get_nvd_headers()
            
            async with httpx.AsyncClient(timeout=APIConfig.REQUEST_TIMEOUT) as client:
                response = await client.get(url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    if data.get("totalResults", 0) > 0:
                        return data["vulnerabilities"][0]["cve"]
                elif response.status_code == 403:
                    await asyncio.sleep(6)
                    response = await client.get(url, headers=headers)
                    if response.status_code == 200:
                        data = response.json()
                        if data.get("totalResults", 0) > 0:
                            return data["vulnerabilities"][0]["cve"]
                
                return None
                
        except Exception as e:
            print(f"[NVD] Erreur fetch {cve_id}: {e}")
            return None
    
    async def search_cves_by_keyword(
        self, 
        keyword: str, 
        period: str = "3m",
        limit: int = 100
    ) -> List[Dict]:
        """
        Recherche des CVE par mot-clé avec filtrage par période.
        
        Args:
            keyword: Vendor ou produit
            period: 1m, 3m, 6m, 1y, 5y, all
            limit: Nombre max de résultats
            
        Returns:
            Liste des CVE avec CVSS parsé
        """
        try:
            # Calculer les dates
            start_date, end_date = self._calculate_date_range(period)
            
            # Construire l'URL
            url = f"{NVD_API_BASE}?keywordSearch={quote(keyword)}&resultsPerPage={limit}"
            
            if start_date and end_date:
                url += f"&pubStartDate={start_date}&pubEndDate={end_date}"
            
            headers = self._get_nvd_headers()
            
            async with httpx.AsyncClient(timeout=90) as client:
                response = await client.get(url, headers=headers)
                
                if response.status_code == 200:
                    data = response.json()
                    total = data.get("totalResults", 0)
                    print(f"[NVD] Trouvé {total} CVE pour '{keyword}' (période: {period})")
                    
                    vulnerabilities = data.get("vulnerabilities", [])
                    results = []
                    
                    for vuln in vulnerabilities:
                        cve_data = vuln.get("cve", {})
                        parsed = self._parse_cve_full(cve_data)
                        if parsed:
                            results.append(parsed)
                    
                    return results
                    
                elif response.status_code == 403:
                    print(f"[NVD] Rate limited, attente...")
                    await asyncio.sleep(6)
                    return await self.search_cves_by_keyword(keyword, period, limit)
                else:
                    print(f"[NVD] Erreur {response.status_code}")
                    return []
                
        except Exception as e:
            print(f"[NVD] Erreur search '{keyword}': {e}")
            return []
    
    def _calculate_date_range(self, period: str) -> tuple:
        """Calcule les dates de début et fin pour la période."""
        now = datetime.utcnow()
        
        period_days = {
            "1m": 30,
            "3m": 90,
            "6m": 180,
            "1y": 365,
            "5y": 1825,
            "all": None
        }
        
        days = period_days.get(period.lower(), 90)
        
        if days is None:
            return None, None
        
        start = now - timedelta(days=days)
        
        # Format ISO 8601 requis par NVD
        start_str = start.strftime("%Y-%m-%dT00:00:00.000")
        end_str = now.strftime("%Y-%m-%dT23:59:59.999")
        
        return start_str, end_str
    
    def _parse_cve_full(self, cve_data: Dict) -> Optional[Dict]:
        """Parse complet d'un CVE avec tous les champs."""
        if not cve_data:
            return None
            
        cve_id = cve_data.get("id")
        if not cve_id:
            return None
        
        # Description
        descriptions = cve_data.get("descriptions", [])
        description = ""
        for d in descriptions:
            if d.get("lang") == "en":
                description = d.get("value", "")
                break
        
        # CVSS v3
        cvss_v3 = self._extract_cvss(cve_data)
        
        # CWE
        cwes = self._extract_cwes(cve_data)
        
        # Date de publication
        published = cve_data.get("published", "")
        
        return {
            "cve_id": cve_id,
            "description": description,
            "published": published,
            "cvss_v3": cvss_v3,
            "cwes": cwes
        }
    
    def _extract_cvss(self, cve_data: Dict) -> Dict:
        """Extrait les métriques CVSS v3."""
        metrics = cve_data.get("metrics", {})
        
        for version in ["cvssMetricV31", "cvssMetricV30", "cvssMetricV2"]:
            if version in metrics and metrics[version]:
                cvss_info = metrics[version][0]
                cvss_data = cvss_info.get("cvssData", {})
                
                return {
                    "score": cvss_data.get("baseScore"),
                    "severity": cvss_data.get("baseSeverity"),
                    "impact_score": cvss_info.get("impactScore"),
                    "exploitability_score": cvss_info.get("exploitabilityScore"),
                    "vector_string": cvss_data.get("vectorString")
                }
        
        return {}
    
    def _extract_cwes(self, cve_data: Dict) -> List[Dict]:
        """Extrait les CWE."""
        cwes = []
        for weakness in cve_data.get("weaknesses", []):
            for desc in weakness.get("description", []):
                if desc.get("lang") == "en":
                    cwe_val = desc.get("value", "")
                    if cwe_val.startswith("CWE-"):
                        cwes.append({"id": cwe_val})
        return cwes
    
    def _get_nvd_headers(self) -> Dict:
        """Headers pour l'API NVD."""
        headers = {"User-Agent": "CVE-Explorer/2.0"}
        if NVD_API_KEY:
            headers["apiKey"] = NVD_API_KEY
        return headers
    
    # =========================================================================
    # EPSS API
    # =========================================================================
    
    async def fetch_epss(self, cve_id: str) -> Optional[Dict[str, float]]:
        """Récupère le score EPSS pour un CVE."""
        try:
            url = f"{EPSS_API_BASE}?cve={cve_id.upper()}"
            
            async with httpx.AsyncClient(timeout=15) as client:
                response = await client.get(url)
                
                if response.status_code == 200:
                    data = response.json()
                    if data.get("total", 0) > 0:
                        epss_data = data["data"][0]
                        return {
                            "score": float(epss_data.get("epss", 0)),
                            "percentile": float(epss_data.get("percentile", 0))
                        }
                
                return None
                
        except Exception as e:
            print(f"[EPSS] Erreur {cve_id}: {e}")
            return None
    
    async def fetch_epss_batch(self, cve_ids: List[str]) -> Dict[str, Dict]:
        """
        Récupère les scores EPSS pour plusieurs CVE en une requête.
        
        Args:
            cve_ids: Liste des CVE IDs
            
        Returns:
            Dict {cve_id: {score, percentile}}
        """
        if not cve_ids:
            return {}
            
        results = {}
        
        try:
            # L'API EPSS accepte plusieurs CVE séparés par virgules
            cve_list = ",".join([c.upper() for c in cve_ids[:100]])  # Max 100
            url = f"{EPSS_API_BASE}?cve={cve_list}"
            
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(url)
                
                if response.status_code == 200:
                    data = response.json()
                    
                    for item in data.get("data", []):
                        cve_id = item.get("cve", "").upper()
                        if cve_id:
                            results[cve_id] = {
                                "score": float(item.get("epss", 0)),
                                "percentile": float(item.get("percentile", 0))
                            }
                    
                    print(f"[EPSS] Récupéré {len(results)}/{len(cve_ids)} scores")
                    
        except Exception as e:
            print(f"[EPSS] Erreur batch: {e}")
        
        return results
    
    # =========================================================================
    # KEV API
    # =========================================================================
    
    async def load_kev_catalog(self) -> None:
        """
        Charge le catalogue KEV complet en cache.
        Doit être appelé une fois au démarrage ou avant les checks.
        """
        if self._is_kev_cache_valid():
            return
        
        try:
            print("[KEV] Chargement du catalogue...")
            
            async with httpx.AsyncClient(timeout=30) as client:
                response = await client.get(KEV_API_URL)
                
                if response.status_code == 200:
                    data = response.json()
                    vulnerabilities = data.get("vulnerabilities", [])
                    
                    # Créer un dict pour accès O(1)
                    CVEFetcher._kev_cache = {}
                    for vuln in vulnerabilities:
                        cve_id = vuln.get("cveID", "").upper()
                        if cve_id:
                            CVEFetcher._kev_cache[cve_id] = {
                                "date_added": vuln.get("dateAdded"),
                                "due_date": vuln.get("dueDate"),
                                "known_ransomware_use": vuln.get("knownRansomwareCampaignUse"),
                                "vendor": vuln.get("vendorProject"),
                                "product": vuln.get("product")
                            }
                    
                    CVEFetcher._kev_cache_time = datetime.utcnow()
                    print(f"[KEV] {len(CVEFetcher._kev_cache)} CVE en cache")
                    
        except Exception as e:
            print(f"[KEV] Erreur chargement: {e}")
            CVEFetcher._kev_cache = {}
    
    async def check_kev(self, cve_id: str) -> Dict[str, Any]:
        """Vérifie si un CVE est dans le KEV."""
        # S'assurer que le cache est chargé
        if not self._is_kev_cache_valid():
            await self.load_kev_catalog()
        
        cve_upper = cve_id.upper()
        
        if CVEFetcher._kev_cache and cve_upper in CVEFetcher._kev_cache:
            return {
                "is_in_kev": True,
                **CVEFetcher._kev_cache[cve_upper]
            }
        
        return {"is_in_kev": False}
    
    def check_kev_sync(self, cve_id: str) -> bool:
        """Version synchrone pour check rapide (utilise le cache)."""
        if not CVEFetcher._kev_cache:
            return False
        return cve_id.upper() in CVEFetcher._kev_cache
    
    def get_kev_set(self) -> Set[str]:
        """Retourne l'ensemble des CVE dans le KEV."""
        if CVEFetcher._kev_cache:
            return set(CVEFetcher._kev_cache.keys())
        return set()
    
    @classmethod
    def _is_kev_cache_valid(cls) -> bool:
        """Vérifie si le cache KEV est valide."""
        if not cls._kev_cache or not cls._kev_cache_time:
            return False
        return (datetime.utcnow() - cls._kev_cache_time) < cls._kev_cache_duration
