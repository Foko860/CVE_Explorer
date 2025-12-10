/**
 * CVE Explorer - API Client
 * ==========================
 * Module JavaScript pour communiquer avec le backend FastAPI.
 * Fournit des fonctions optimisées pour Chart.js.
 */

// =============================================================================
// CONFIGURATION
// =============================================================================

const API_BASE_URL = 'http://localhost:8000';

// Couleurs pour les graphiques
const CHART_COLORS = {
    critical: 'rgba(158, 27, 27, 0.9)',
    high: 'rgba(248, 81, 73, 0.8)',
    medium: 'rgba(210, 153, 34, 0.8)',
    low: 'rgba(63, 185, 80, 0.8)',
    info: 'rgba(88, 166, 255, 0.8)',
    default: 'rgba(139, 148, 158, 0.8)'
};

// =============================================================================
// FONCTIONS API PRINCIPALES
// =============================================================================

/**
 * Récupère les détails de plusieurs CVE.
 * 
 * @param {string[]} cveList - Liste des CVE IDs
 * @returns {Promise<Object>} Données des CVE
 */
async function getCVEDetails(cveList) {
    try {
        const response = await fetch(`${API_BASE_URL}/cve/details`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ cve_ids: cveList })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        return await response.json();
        
    } catch (error) {
        console.error('[API] Erreur getCVEDetails:', error);
        throw error;
    }
}

/**
 * Analyse des CVE avec Machine Learning.
 * 
 * @param {string[]} cveList - Liste des CVE IDs
 * @returns {Promise<Object>} Résultats d'analyse ML
 */
async function getCVEAnalysis(cveList) {
    try {
        const response = await fetch(`${API_BASE_URL}/cve/analysis`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ cve_ids: cveList })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        // Formater pour Chart.js
        return formatAnalysisForCharts(data);
        
    } catch (error) {
        console.error('[API] Erreur getCVEAnalysis:', error);
        throw error;
    }
}

/**
 * Récupère l'aperçu des menaces pour un vendor.
 * 
 * @param {string} vendor - Nom du vendor/produit
 * @param {string} period - Période (1m, 3m, 6m, 1y)
 * @returns {Promise<Object>} Données d'overview formatées pour Chart.js
 */
async function getVendorOverview(vendor, period = '3m') {
    try {
        const response = await fetch(`${API_BASE_URL}/overview`, {
            method: 'POST',
            headers: {
                'Content-Type': 'application/json'
            },
            body: JSON.stringify({ vendor, period })
        });
        
        if (!response.ok) {
            throw new Error(`HTTP error! status: ${response.status}`);
        }
        
        const data = await response.json();
        
        // Formater pour Chart.js
        return formatOverviewForCharts(data);
        
    } catch (error) {
        console.error('[API] Erreur getVendorOverview:', error);
        throw error;
    }
}

/**
 * Vérifie le statut de l'API.
 * 
 * @returns {Promise<Object>} Statut de l'API
 */
async function checkAPIHealth() {
    try {
        const response = await fetch(`${API_BASE_URL}/health`);
        return await response.json();
    } catch (error) {
        console.error('[API] Backend non disponible:', error);
        return { status: 'error', message: error.message };
    }
}

// =============================================================================
// FORMATAGE POUR CHART.JS
// =============================================================================

/**
 * Formate les résultats d'analyse pour Chart.js.
 * 
 * @param {Object} data - Données brutes de l'API
 * @returns {Object} Données formatées avec datasets Chart.js
 */
function formatAnalysisForCharts(data) {
    const results = data.results || [];
    
    // Graphique CVSS vs EPSS vs ThreatScore
    const comparisonChart = {
        labels: results.map(r => r.cve_id),
        datasets: [
            {
                label: 'CVSS Score',
                data: results.map(r => r.cvss_score || 0),
                backgroundColor: CHART_COLORS.critical,
                borderWidth: 1
            },
            {
                label: 'EPSS (%)',
                data: results.map(r => (r.epss_score || 0) * 100),
                backgroundColor: CHART_COLORS.medium,
                borderWidth: 1
            },
            {
                label: 'ThreatScore (%)',
                data: results.map(r => (r.threat_score || 0) * 100),
                backgroundColor: CHART_COLORS.info,
                borderWidth: 1
            }
        ]
    };
    
    // Graphique Radar pour les métriques
    const radarChart = results.length > 0 ? {
        labels: ['CVSS', 'EPSS x10', 'Anomaly x10', 'Threat x10'],
        datasets: results.slice(0, 3).map((r, i) => ({
            label: r.cve_id,
            data: [
                r.cvss_score || 0,
                (r.epss_score || 0) * 10,
                (r.anomaly_score || 0) * 10,
                (r.threat_score || 0) * 10
            ],
            borderColor: Object.values(CHART_COLORS)[i],
            backgroundColor: Object.values(CHART_COLORS)[i].replace('0.8', '0.2')
        }))
    } : null;
    
    // Distribution des clusters
    const clusterCounts = {};
    results.forEach(r => {
        const cluster = r.cluster ?? 'Unknown';
        clusterCounts[cluster] = (clusterCounts[cluster] || 0) + 1;
    });
    
    const clusterChart = {
        labels: Object.keys(clusterCounts).map(c => `Cluster ${c}`),
        datasets: [{
            data: Object.values(clusterCounts),
            backgroundColor: Object.values(CHART_COLORS)
        }]
    };
    
    // Distribution des risk levels
    const riskCounts = {};
    results.forEach(r => {
        const level = r.risk_level || 'Unknown';
        riskCounts[level] = (riskCounts[level] || 0) + 1;
    });
    
    const riskChart = {
        labels: Object.keys(riskCounts),
        datasets: [{
            data: Object.values(riskCounts),
            backgroundColor: Object.keys(riskCounts).map(level => 
                CHART_COLORS[level.toLowerCase()] || CHART_COLORS.default
            )
        }]
    };
    
    return {
        ...data,
        charts: {
            comparison: comparisonChart,
            radar: radarChart,
            clusters: clusterChart,
            riskLevels: riskChart
        }
    };
}

/**
 * Formate l'overview pour Chart.js.
 * 
 * @param {Object} data - Données brutes de l'API
 * @returns {Object} Données formatées avec datasets Chart.js
 */
function formatOverviewForCharts(data) {
    // Si l'API retourne déjà chart_data, l'utiliser
    if (data.chart_data) {
        return data;
    }
    
    const overview = data.overview || data;
    
    // Top CVSS Bar Chart (horizontal)
    const top10Cvss = overview.top_10_cvss || [];
    const cvssBarChart = {
        labels: top10Cvss.map(c => c.cve_id),
        datasets: [{
            label: 'CVSS Score',
            data: top10Cvss.map(c => c.cvss_score),
            backgroundColor: top10Cvss.map(c => getCVSSColor(c.cvss_score)),
            borderWidth: 0,
            borderRadius: 4
        }]
    };
    
    // CWE Pie Chart
    const cweDistribution = overview.cwe_distribution || [];
    const cwePieChart = {
        labels: cweDistribution.map(c => c.cwe_id),
        datasets: [{
            data: cweDistribution.map(c => c.count),
            backgroundColor: [
                CHART_COLORS.critical,
                CHART_COLORS.high,
                CHART_COLORS.medium,
                CHART_COLORS.low,
                CHART_COLORS.info,
                CHART_COLORS.default
            ]
        }]
    };
    
    // Severity Doughnut
    const severity = overview.severity_distribution || {};
    const severityChart = {
        labels: Object.keys(severity),
        datasets: [{
            data: Object.values(severity),
            backgroundColor: [
                CHART_COLORS.critical,
                CHART_COLORS.high,
                CHART_COLORS.medium,
                CHART_COLORS.low
            ]
        }]
    };
    
    // Stats cards data
    const stats = {
        totalCVEs: overview.total_cves || 0,
        avgCVSS: overview.average_cvss?.toFixed(1) || 'N/A',
        avgEPSS: overview.average_epss ? (overview.average_epss * 100).toFixed(2) + '%' : 'N/A',
        exploitedCount: overview.exploited_count || 0,
        exploitedPct: overview.exploited_percentage?.toFixed(1) + '%' || '0%',
        topCWE: overview.most_common_cwe || 'N/A'
    };
    
    return {
        ...data,
        stats,
        charts: {
            cvssBar: cvssBarChart,
            cwePie: cwePieChart,
            severity: severityChart
        }
    };
}

// =============================================================================
// UTILITAIRES
// =============================================================================

/**
 * Retourne la couleur selon le score CVSS.
 */
function getCVSSColor(score) {
    if (score >= 9.0) return CHART_COLORS.critical;
    if (score >= 7.0) return CHART_COLORS.high;
    if (score >= 4.0) return CHART_COLORS.medium;
    return CHART_COLORS.low;
}

/**
 * Formate une date ISO en format lisible.
 */
function formatDate(isoDate) {
    if (!isoDate) return 'N/A';
    return new Date(isoDate).toLocaleDateString('fr-FR', {
        year: 'numeric',
        month: 'short',
        day: 'numeric'
    });
}

/**
 * Retourne le badge de sévérité.
 */
function getSeverityBadge(severity) {
    const badges = {
        'CRITICAL': '<span class="badge bg-danger">CRITICAL</span>',
        'HIGH': '<span class="badge bg-warning text-dark">HIGH</span>',
        'MEDIUM': '<span class="badge bg-info">MEDIUM</span>',
        'LOW': '<span class="badge bg-success">LOW</span>'
    };
    return badges[severity?.toUpperCase()] || '<span class="badge bg-secondary">N/A</span>';
}

// =============================================================================
// EXPORTS
// =============================================================================

// Pour utilisation avec modules ES6
if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
        getCVEDetails,
        getCVEAnalysis,
        getVendorOverview,
        checkAPIHealth,
        formatAnalysisForCharts,
        formatOverviewForCharts,
        getCVSSColor,
        formatDate,
        getSeverityBadge,
        CHART_COLORS
    };
}

