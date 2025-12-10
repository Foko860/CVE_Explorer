"""
Pipeline ML Unifié pour CVE Explorer
=====================================

Architecture cohérente avec:
- Prétraitement combiné (numériques + texte)
- Pipeline sklearn unifié
- Auto-entraînement si modèles absents
- Fallback intelligent basé sur règles métier
"""

import numpy as np
import pickle
import os
from typing import Dict, List, Optional, Tuple, Any
from dataclasses import dataclass
from pathlib import Path

# Sklearn
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.cluster import KMeans
from sklearn.ensemble import IsolationForest
from sklearn.compose import ColumnTransformer
import warnings
warnings.filterwarnings('ignore')

from app.config import MLConfig, CVSS_VECTOR_MAPPING, CWE_CATEGORIES, ScoringConfig


@dataclass
class MLResult:
    """Résultat de l'analyse ML."""
    cluster: int
    cluster_name: str
    anomaly_score: float
    is_anomaly: bool
    threat_score: float
    risk_level: str
    keywords: List[str]
    justification: str
    features_used: int


class CVEMLPipeline:
    """
    Pipeline ML unifié pour l'analyse des CVE.
    
    Combine:
    - Extraction de features numériques (CVSS, CWE, EPSS, KEV)
    - Vectorisation TF-IDF des descriptions
    - Clustering KMeans
    - Détection d'anomalies Isolation Forest
    - Scoring de menaces personnalisé
    """
    
    # Noms des clusters (interprétation sémantique)
    CLUSTER_NAMES = {
        0: "Critical RCE",
        1: "High Severity",
        2: "Web Vulnerabilities",
        3: "Authentication Issues",
        4: "Memory Corruption",
        5: "Information Disclosure",
        6: "DoS Vulnerabilities",
        7: "Low Severity"
    }
    
    # Mots-clés de sécurité pour extraction
    SECURITY_KEYWORDS = {
        'remote code execution': 'RCE',
        'rce': 'RCE',
        'sql injection': 'SQL Injection',
        'sqli': 'SQL Injection',
        'cross-site scripting': 'XSS',
        'xss': 'XSS',
        'csrf': 'CSRF',
        'cross-site request forgery': 'CSRF',
        'ssrf': 'SSRF',
        'server-side request forgery': 'SSRF',
        'xxe': 'XXE',
        'xml external entity': 'XXE',
        'buffer overflow': 'Buffer Overflow',
        'heap overflow': 'Heap Overflow',
        'stack overflow': 'Stack Overflow',
        'privilege escalation': 'Privilege Escalation',
        'authentication bypass': 'Auth Bypass',
        'unauthorized access': 'Unauthorized Access',
        'denial of service': 'DoS',
        'dos': 'DoS',
        'information disclosure': 'Info Disclosure',
        'path traversal': 'Path Traversal',
        'directory traversal': 'Directory Traversal',
        'command injection': 'Command Injection',
        'code injection': 'Code Injection',
        'use after free': 'Use After Free',
        'use-after-free': 'Use After Free',
        'null pointer': 'Null Pointer',
        'memory corruption': 'Memory Corruption',
        'arbitrary code': 'Arbitrary Code Execution',
        'arbitrary file': 'Arbitrary File Access',
        'out-of-bounds': 'Out of Bounds',
        'integer overflow': 'Integer Overflow',
    }
    
    def __init__(self, auto_init: bool = True):
        """
        Initialise le pipeline ML.
        
        Args:
            auto_init: Si True, initialise les modèles automatiquement
        """
        self.scaler = StandardScaler()
        self.tfidf = TfidfVectorizer(
            max_features=200,  # Réduit pour performance
            stop_words='english',
            ngram_range=(1, 2),
            min_df=1,  # Accepte les termes uniques
            max_df=0.95
        )
        self.kmeans = KMeans(
            n_clusters=MLConfig.KMEANS_N_CLUSTERS,
            random_state=42,
            n_init=10
        )
        self.isolation_forest = IsolationForest(
            n_estimators=MLConfig.ISOLATION_N_ESTIMATORS,
            contamination=MLConfig.ISOLATION_CONTAMINATION,
            random_state=42
        )
        
        self.is_fitted = False
        self.models_path = MLConfig.MODELS_DIR
        
        if auto_init:
            self._initialize()
    
    def _initialize(self):
        """Initialise les modèles (charge ou génère)."""
        if self._load_models():
            print("[ML Pipeline] Modèles chargés depuis le disque")
        else:
            print("[ML Pipeline] Génération des modèles avec données synthétiques...")
            self._train_with_synthetic_data()
            self._save_models()
            print("[ML Pipeline] Modèles générés et sauvegardés")
    
    def _load_models(self) -> bool:
        """Charge les modèles depuis les fichiers pickle."""
        try:
            pipeline_path = self.models_path / "ml_pipeline.pkl"
            
            if pipeline_path.exists():
                with open(pipeline_path, 'rb') as f:
                    data = pickle.load(f)
                    self.scaler = data['scaler']
                    self.tfidf = data['tfidf']
                    self.kmeans = data['kmeans']
                    self.isolation_forest = data['isolation_forest']
                    self.is_fitted = True
                    return True
        except Exception as e:
            print(f"[ML Pipeline] Erreur chargement: {e}")
        
        return False
    
    def _save_models(self):
        """Sauvegarde les modèles."""
        try:
            self.models_path.mkdir(parents=True, exist_ok=True)
            
            pipeline_path = self.models_path / "ml_pipeline.pkl"
            
            with open(pipeline_path, 'wb') as f:
                pickle.dump({
                    'scaler': self.scaler,
                    'tfidf': self.tfidf,
                    'kmeans': self.kmeans,
                    'isolation_forest': self.isolation_forest
                }, f)
                
        except Exception as e:
            print(f"[ML Pipeline] Erreur sauvegarde: {e}")
    
    def _train_with_synthetic_data(self):
        """Génère des données synthétiques et entraîne les modèles."""
        np.random.seed(42)
        n_samples = 500
        
        # Générer des features numériques réalistes
        numeric_features = self._generate_synthetic_features(n_samples)
        
        # Générer des descriptions synthétiques
        descriptions = self._generate_synthetic_descriptions(n_samples)
        
        # Entraîner le scaler sur les features numériques
        self.scaler.fit(numeric_features)
        scaled_features = self.scaler.transform(numeric_features)
        
        # Entraîner le TF-IDF
        self.tfidf.fit(descriptions)
        text_features = self.tfidf.transform(descriptions).toarray()
        
        # Combiner les features
        combined_features = np.hstack([scaled_features, text_features])
        
        # Entraîner KMeans
        self.kmeans.fit(combined_features)
        
        # Entraîner Isolation Forest
        self.isolation_forest.fit(combined_features)
        
        self.is_fitted = True
    
    def _generate_synthetic_features(self, n_samples: int) -> np.ndarray:
        """Génère des features numériques synthétiques réalistes."""
        features = []
        
        for _ in range(n_samples):
            # CVSS score (distribution réaliste)
            cvss = np.clip(np.random.beta(5, 3) * 10, 0, 10)
            
            # Impact et Exploitability (corrélés au CVSS)
            impact = np.clip(cvss * 0.8 + np.random.normal(0, 1), 0, 10)
            exploitability = np.clip(np.random.uniform(1, 4), 0, 4)
            
            # CVSS vector components (8 features)
            cvss_vector = np.random.random(8)
            
            # CWE categories (7 features, sparse)
            cwe_features = np.zeros(7)
            cwe_features[np.random.randint(0, 7)] = 1.0
            
            # EPSS (distribution exponentielle)
            epss = np.clip(np.random.exponential(0.1), 0, 1) * 10
            
            # KEV (5% de chance)
            kev = 1.0 if np.random.random() < 0.05 else 0.0
            
            row = [cvss, impact, exploitability] + list(cvss_vector) + list(cwe_features) + [epss, kev]
            features.append(row)
        
        return np.array(features)
    
    def _generate_synthetic_descriptions(self, n_samples: int) -> List[str]:
        """Génère des descriptions de CVE synthétiques."""
        templates = [
            "A remote code execution vulnerability in {product} allows attackers to execute arbitrary code",
            "SQL injection vulnerability in {product} allows remote attackers to execute SQL commands",
            "Cross-site scripting vulnerability in {product} allows injection of malicious scripts",
            "Buffer overflow in {product} allows remote code execution via crafted input",
            "Authentication bypass in {product} allows unauthorized access to protected resources",
            "Denial of service vulnerability in {product} allows remote attackers to crash the service",
            "Information disclosure in {product} allows attackers to obtain sensitive information",
            "Privilege escalation in {product} allows local users to gain elevated privileges",
            "Path traversal vulnerability in {product} allows reading arbitrary files",
            "Use after free vulnerability in {product} leads to memory corruption"
        ]
        
        products = ["Apache", "Microsoft", "Linux", "Oracle", "Cisco", "Adobe", "Google Chrome", "Firefox", "nginx", "WordPress"]
        
        descriptions = []
        for _ in range(n_samples):
            template = np.random.choice(templates)
            product = np.random.choice(products)
            descriptions.append(template.format(product=product))
        
        return descriptions
    
    # =========================================================================
    # EXTRACTION DE FEATURES
    # =========================================================================
    
    def extract_numeric_features(self, cve_data: Dict) -> np.ndarray:
        """
        Extrait les features numériques d'un CVE.
        
        Total: 21 features
        - CVSS score (1)
        - Impact score (1)
        - Exploitability score (1)
        - CVSS vector components (8)
        - CWE categories (7)
        - EPSS score scaled (1)
        - KEV status (1)
        """
        features = []
        
        cvss = cve_data.get('cvss_v3', {}) or {}
        
        # 1. CVSS score
        cvss_score = cvss.get('score') or 5.0
        features.append(float(cvss_score))
        
        # 2. Impact et Exploitability
        features.append(float(cvss.get('impact_score') or 5.0))
        features.append(float(cvss.get('exploitability_score') or 2.0))
        
        # 3. CVSS vector (8 features)
        vector_features = self._parse_cvss_vector(cvss.get('vector_string', ''))
        features.extend(vector_features)
        
        # 4. CWE categories (7 features)
        cwes = [c.get('id', '') for c in cve_data.get('cwes', [])]
        cwe_features = self._encode_cwe_categories(cwes)
        features.extend(cwe_features)
        
        # 5. EPSS (scaled to 0-10)
        epss = cve_data.get('epss', {}) or {}
        epss_score = (epss.get('score') or 0.1) * 10
        features.append(float(epss_score))
        
        # 6. KEV status
        kev = cve_data.get('kev', {}) or {}
        is_kev = 1.0 if kev.get('is_in_kev', False) else 0.0
        features.append(is_kev)
        
        return np.array(features, dtype=np.float64)
    
    def _parse_cvss_vector(self, vector_string: str) -> List[float]:
        """Parse le vecteur CVSS en 8 features numériques."""
        features = [0.5] * 8  # Valeurs par défaut
        
        if not vector_string:
            return features
        
        components = ['AV', 'AC', 'PR', 'UI', 'S', 'C', 'I', 'A']
        
        for part in vector_string.split('/'):
            for i, comp in enumerate(components):
                if part.startswith(comp + ':'):
                    features[i] = CVSS_VECTOR_MAPPING.get(part, 0.5)
                    break
        
        return features
    
    def _encode_cwe_categories(self, cwes: List[str]) -> List[float]:
        """Encode les CWE en catégories (7 features)."""
        features = [0.0] * len(CWE_CATEGORIES)
        
        for i, (category, cwe_list) in enumerate(CWE_CATEGORIES.items()):
            for cwe in cwes:
                if cwe in cwe_list:
                    features[i] = 1.0
                    break
        
        return features
    
    def extract_keywords(self, description: str) -> List[str]:
        """Extrait les mots-clés de sécurité d'une description."""
        if not description:
            return []
        
        text_lower = description.lower()
        found = set()
        
        for keyword, label in self.SECURITY_KEYWORDS.items():
            if keyword in text_lower:
                found.add(label)
        
        return list(found)[:10]
    
    # =========================================================================
    # ANALYSE ML
    # =========================================================================
    
    def analyze(self, cve_data: Dict) -> MLResult:
        """
        Analyse complète d'un CVE avec ML.
        
        Args:
            cve_data: Données du CVE parsées
            
        Returns:
            MLResult avec tous les résultats
        """
        description = cve_data.get('description', '') or ''
        
        # Extraire les features
        numeric_features = self.extract_numeric_features(cve_data)
        keywords = self.extract_keywords(description)
        
        # Si modèles entraînés, utiliser ML
        if self.is_fitted:
            try:
                result = self._analyze_with_ml(numeric_features, description, cve_data)
                result.keywords = keywords
                return result
            except Exception as e:
                print(f"[ML Pipeline] Erreur analyse ML: {e}")
        
        # Fallback intelligent
        return self._analyze_with_rules(numeric_features, cve_data, keywords)
    
    def _analyze_with_ml(
        self, 
        numeric_features: np.ndarray, 
        description: str,
        cve_data: Dict
    ) -> MLResult:
        """Analyse avec les modèles ML entraînés."""
        
        # Transformer les features numériques
        scaled_numeric = self.scaler.transform(numeric_features.reshape(1, -1))
        
        # Transformer le texte
        text_features = self.tfidf.transform([description]).toarray()
        
        # Combiner
        combined = np.hstack([scaled_numeric, text_features])
        
        # Prédictions
        cluster = int(self.kmeans.predict(combined)[0])
        
        # Anomaly score (Isolation Forest)
        # score_samples retourne des valeurs négatives (plus négatif = plus anormal)
        raw_anomaly = self.isolation_forest.score_samples(combined)[0]
        # Convertir en 0-1 (plus élevé = plus anormal)
        anomaly_score = self._normalize_anomaly_score(raw_anomaly)
        is_anomaly = self.isolation_forest.predict(combined)[0] == -1
        
        # Calculer le ThreatScore
        threat_score, risk_level, justification = self._calculate_threat_score(
            cve_data, anomaly_score
        )
        
        return MLResult(
            cluster=cluster,
            cluster_name=self.CLUSTER_NAMES.get(cluster, f"Cluster {cluster}"),
            anomaly_score=round(anomaly_score, 4),
            is_anomaly=is_anomaly,
            threat_score=threat_score,
            risk_level=risk_level,
            keywords=[],  # Sera rempli après
            justification=justification,
            features_used=combined.shape[1]
        )
    
    def _normalize_anomaly_score(self, raw_score: float) -> float:
        """
        Normalise le score Isolation Forest en [0, 1].
        
        Isolation Forest score_samples:
        - Valeurs proches de 0 = normal
        - Valeurs très négatives = anomalie
        
        On convertit pour que:
        - 0 = normal
        - 1 = très anormal
        """
        # Score typique va de -0.5 (très anormal) à 0.5 (très normal)
        # On inverse et normalise
        normalized = 0.5 - raw_score
        return float(np.clip(normalized, 0, 1))
    
    def _analyze_with_rules(
        self, 
        numeric_features: np.ndarray,
        cve_data: Dict,
        keywords: List[str]
    ) -> MLResult:
        """
        Analyse basée sur des règles métier (fallback intelligent).
        
        Plus sophistiqué que le simple seuil CVSS.
        """
        cvss = cve_data.get('cvss_v3', {}) or {}
        cvss_score = cvss.get('score') or 5.0
        epss = cve_data.get('epss', {}) or {}
        epss_score = epss.get('score') or 0.1
        kev = cve_data.get('kev', {}) or {}
        is_kev = kev.get('is_in_kev', False)
        
        # Cluster basé sur les caractéristiques
        cluster = self._rule_based_cluster(cvss_score, keywords, cve_data)
        
        # Anomaly basée sur des combinaisons inhabituelles
        anomaly_score = self._rule_based_anomaly(cvss_score, epss_score, is_kev, keywords)
        is_anomaly = anomaly_score > 0.5
        
        # ThreatScore
        threat_score, risk_level, justification = self._calculate_threat_score(
            cve_data, anomaly_score
        )
        
        return MLResult(
            cluster=cluster,
            cluster_name=self.CLUSTER_NAMES.get(cluster, f"Cluster {cluster}"),
            anomaly_score=round(anomaly_score, 4),
            is_anomaly=is_anomaly,
            threat_score=threat_score,
            risk_level=risk_level,
            keywords=keywords,
            justification=justification + " [Rule-based]",
            features_used=len(numeric_features)
        )
    
    def _rule_based_cluster(
        self, 
        cvss_score: float, 
        keywords: List[str],
        cve_data: Dict
    ) -> int:
        """Clustering basé sur des règles sémantiques."""
        
        # Priorité aux mots-clés
        if 'RCE' in keywords or 'Arbitrary Code Execution' in keywords:
            return 0  # Critical RCE
        
        if 'SQL Injection' in keywords or 'Command Injection' in keywords:
            return 2  # Web Vulnerabilities
        
        if 'XSS' in keywords or 'CSRF' in keywords or 'SSRF' in keywords:
            return 2  # Web Vulnerabilities
        
        if 'Auth Bypass' in keywords or 'Unauthorized Access' in keywords:
            return 3  # Authentication Issues
        
        if 'Buffer Overflow' in keywords or 'Use After Free' in keywords or 'Memory Corruption' in keywords:
            return 4  # Memory Corruption
        
        if 'Info Disclosure' in keywords:
            return 5  # Information Disclosure
        
        if 'DoS' in keywords:
            return 6  # DoS
        
        # Fallback sur CVSS
        if cvss_score >= 9.0:
            return 0
        elif cvss_score >= 7.0:
            return 1
        elif cvss_score >= 4.0:
            return 2
        else:
            return 7  # Low Severity
    
    def _rule_based_anomaly(
        self,
        cvss_score: float,
        epss_score: float,
        is_kev: bool,
        keywords: List[str]
    ) -> float:
        """Détection d'anomalie basée sur des règles."""
        
        anomaly = 0.0
        
        # CVSS très élevé sans keywords dangereux = suspect
        if cvss_score >= 9.5 and len(keywords) == 0:
            anomaly += 0.3
        
        # CVSS bas mais EPSS élevé = exploit facile malgré score bas
        if cvss_score < 5.0 and epss_score > 0.5:
            anomaly += 0.4
        
        # Dans KEV = plus important
        if is_kev:
            anomaly += 0.2
        
        # CVSS parfait 10.0 = rare
        if cvss_score == 10.0:
            anomaly += 0.2
        
        # Combinaison RCE + high EPSS
        if 'RCE' in keywords and epss_score > 0.3:
            anomaly += 0.2
        
        return min(1.0, anomaly)
    
    def _calculate_threat_score(
        self, 
        cve_data: Dict,
        anomaly_score: float
    ) -> Tuple[float, str, str]:
        """
        Calcule le ThreatScore personnalisé.
        
        Formule: 0.4*CVSS + 0.3*EPSS + 0.2*KEV + 0.1*Anomaly
        """
        cvss = cve_data.get('cvss_v3', {}) or {}
        cvss_score = cvss.get('score') or 5.0
        
        epss = cve_data.get('epss', {}) or {}
        epss_score = epss.get('score') or 0.1
        
        kev = cve_data.get('kev', {}) or {}
        is_kev = kev.get('is_in_kev', False)
        
        # Normaliser
        cvss_norm = cvss_score / 10.0
        epss_norm = epss_score  # Déjà 0-1
        kev_norm = 1.0 if is_kev else 0.0
        anomaly_norm = anomaly_score  # Déjà 0-1
        
        # Score composite
        threat_score = (
            ScoringConfig.WEIGHT_CVSS * cvss_norm +
            ScoringConfig.WEIGHT_EPSS * epss_norm +
            ScoringConfig.WEIGHT_EXPLOIT * kev_norm +
            ScoringConfig.WEIGHT_ANOMALY * anomaly_norm
        )
        
        threat_score = round(threat_score, 4)
        
        # Risk level
        if threat_score >= ScoringConfig.THRESHOLD_CRITICAL:
            risk_level = "CRITICAL"
        elif threat_score >= ScoringConfig.THRESHOLD_HIGH:
            risk_level = "HIGH"
        elif threat_score >= ScoringConfig.THRESHOLD_MEDIUM:
            risk_level = "MEDIUM"
        elif threat_score >= ScoringConfig.THRESHOLD_LOW:
            risk_level = "LOW"
        else:
            risk_level = "INFORMATIONAL"
        
        # Justification
        factors = []
        if cvss_score >= 9.0:
            factors.append(f"CVSS critique ({cvss_score})")
        elif cvss_score >= 7.0:
            factors.append(f"CVSS élevé ({cvss_score})")
        
        if epss_score >= 0.5:
            factors.append(f"EPSS très élevé ({epss_score:.1%})")
        elif epss_score >= 0.1:
            factors.append(f"EPSS significatif ({epss_score:.1%})")
        
        if is_kev:
            factors.append("🔥 Exploitation active (KEV)")
        
        if anomaly_score >= 0.5:
            factors.append("Comportement atypique")
        
        justification = f"[{risk_level}] " + (" | ".join(factors) if factors else "Score standard")
        
        return threat_score, risk_level, justification


# Singleton pour éviter de recharger les modèles
_pipeline_instance: Optional[CVEMLPipeline] = None


def get_ml_pipeline() -> CVEMLPipeline:
    """Retourne l'instance singleton du pipeline ML."""
    global _pipeline_instance
    if _pipeline_instance is None:
        _pipeline_instance = CVEMLPipeline(auto_init=True)
    return _pipeline_instance

