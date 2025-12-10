/**
 * CVE Explorer - Frontend JavaScript
 * ===================================
 * Compatible avec le backend FastAPI + ML
 */

// =============================================================================
// CONFIGURATION
// =============================================================================

const API_BASE_URL = 'http://localhost:8000';

// Instances des graphiques
let charts = {
    cvssEpss: null,
    riskLevel: null,
    cvssRadar: null,
    topCvss: null,
    cwePie: null
};

// =============================================================================
// INITIALISATION
// =============================================================================

document.addEventListener('DOMContentLoaded', () => {
    setupNavigation();
    setupEventListeners();
    checkAPIStatus();
});

/**
 * Configure les event listeners
 */
function setupEventListeners() {
    // Boutons
    document.getElementById('analyze-btn').addEventListener('click', analyzeCVEs);
    document.getElementById('overview-btn').addEventListener('click', generateOverview);
    
    // Enter key
    document.getElementById('cve-input').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') analyzeCVEs();
    });
    
    document.getElementById('keyword-input').addEventListener('keypress', (e) => {
        if (e.key === 'Enter') generateOverview();
    });
}

/**
 * Vérifie le statut de l'API
 */
async function checkAPIStatus() {
    const statusEl = document.getElementById('api-status');
    
    try {
        const response = await fetch(`${API_BASE_URL}/health`, { timeout: 5000 });
        if (response.ok) {
            statusEl.classList.remove('offline');
            statusEl.querySelector('.status-text').textContent = 'API OK';
        } else {
            throw new Error('API error');
        }
    } catch (e) {
        statusEl.classList.add('offline');
        statusEl.querySelector('.status-text').textContent = 'Offline';
    }
}

// =============================================================================
// NAVIGATION
// =============================================================================

function setupNavigation() {
    const navLinks = document.querySelectorAll('[data-section]');
    
    navLinks.forEach(link => {
        link.addEventListener('click', (e) => {
            e.preventDefault();
            navLinks.forEach(l => l.classList.remove('active'));
            link.classList.add('active');
            
            const sectionId = link.getAttribute('data-section');
            showSection(sectionId);
        });
    });
}

function showSection(sectionId) {
    document.querySelectorAll('.section-content').forEach(section => {
        section.classList.toggle('d-none', section.id !== sectionId);
    });
}

// =============================================================================
// CVE ANALYSIS (ML)
// =============================================================================

async function analyzeCVEs() {
    const input = document.getElementById('cve-input').value.trim();
    
    if (!input) {
        showError('cve', 'Veuillez entrer au moins un CVE ID');
        return;
    }
    
    // Parser les CVE IDs
    const cveIds = input
        .split(/[,\s\n]+/)
        .map(id => id.trim().toUpperCase())
        .filter(id => id.match(/^CVE-\d{4}-\d{4,}$/));
    
    if (cveIds.length === 0) {
        showError('cve', 'Aucun CVE ID valide trouvé (format: CVE-YYYY-NNNNN)');
        return;
    }
    
    showLoading('cve', true);
    hideError('cve');
    clearCVEResults();
    
    try {
        // Appel API FastAPI POST /cve/analysis
        const response = await fetch(`${API_BASE_URL}/cve/analysis`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ cve_ids: cveIds })
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.detail || data.error || 'Erreur serveur');
        }
        
        if (data.results && data.results.length > 0) {
            displayMLSummary(data.results);
            displayCVEResults(data.results);
            updateCVECharts(data.results);
        } else {
            showError('cve', 'Aucun CVE trouvé. Vérifiez les IDs.');
        }
        
    } catch (error) {
        console.error('API Error:', error);
        showError('cve', `Erreur: ${error.message}`);
    } finally {
        showLoading('cve', false);
    }
}

/**
 * Affiche le résumé ML
 */
function displayMLSummary(results) {
    const summaryEl = document.getElementById('ml-summary');
    summaryEl.classList.remove('d-none');
    
    // ThreatScore moyen
    const avgThreat = results.reduce((sum, r) => sum + (r.threat_score || 0), 0) / results.length;
    document.getElementById('summary-threat-avg').textContent = `${(avgThreat * 100).toFixed(0)}%`;
    
    // Clusters uniques
    const clusters = new Set(results.map(r => r.cluster).filter(c => c !== null));
    document.getElementById('summary-clusters').textContent = clusters.size;
    
    // Anomalies (score > 0.5)
    const anomalies = results.filter(r => r.anomaly_score && r.anomaly_score > 0.5).length;
    document.getElementById('summary-anomalies').textContent = anomalies;
    
    // KEV count
    const kevCount = results.filter(r => r.is_exploited).length;
    document.getElementById('summary-kev').textContent = kevCount;
}

/**
 * Affiche les résultats CVE
 */
function displayCVEResults(results) {
    const container = document.getElementById('cve-results');
    container.innerHTML = '';
    
    results.forEach((cve, index) => {
        const card = document.createElement('div');
        card.className = 'col-lg-6';
        card.style.animationDelay = `${index * 0.05}s`;
        
        const scoreClass = getScoreClass(cve.cvss_score);
        const riskClass = getRiskClass(cve.risk_level);
        
        card.innerHTML = `
            <div class="cve-card">
                <div class="cve-card-header">
                    <div>
                        <div class="cve-id">${cve.cve_id}</div>
                        <div class="cve-date">${cve.risk_level ? `<span class="risk-badge ${riskClass}">${cve.risk_level}</span>` : ''}</div>
                    </div>
                    <div class="score-badge ${scoreClass}">
                        ${cve.cvss_score?.toFixed(1) || 'N/A'}
                    </div>
                </div>
                
                <div class="cve-card-body">
                    <p class="cve-description">
                        ${truncate(cve.description, 180)}
                    </p>
                    
                    <!-- ML Section -->
                    ${cve.threat_score !== undefined ? `
                    <div class="ml-section">
                        <div class="ml-section-title">
                            <i class="bi bi-cpu"></i> Analyse Machine Learning
                            ${cve.is_anomaly ? '<span class="badge bg-warning ms-2">⚠️ Anomalie</span>' : ''}
                        </div>
                        <div class="ml-metrics">
                            <div class="ml-metric">
                                <div class="ml-metric-value text-danger">${(cve.threat_score * 100).toFixed(0)}%</div>
                                <div class="ml-metric-label">ThreatScore</div>
                            </div>
                            <div class="ml-metric">
                                <div class="ml-metric-value text-info">${cve.cluster ?? 'N/A'}</div>
                                <div class="ml-metric-label">${cve.cluster_name || 'Cluster'}</div>
                            </div>
                            <div class="ml-metric">
                                <div class="ml-metric-value text-warning">${cve.anomaly_score ? (cve.anomaly_score * 100).toFixed(0) + '%' : 'N/A'}</div>
                                <div class="ml-metric-label">Anomaly</div>
                            </div>
                        </div>
                        ${cve.keywords?.length ? `
                        <div class="keywords-list">
                            ${cve.keywords.map(k => `<span class="keyword-tag">${k}</span>`).join('')}
                        </div>
                        ` : ''}
                    </div>
                    ` : ''}
                    
                    <!-- Metrics Grid -->
                    <div class="metrics-grid">
                        <div class="metric-item">
                            <div class="metric-label">EPSS</div>
                            <div class="metric-value text-success">${formatEPSS(cve.epss_score)}</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-label">Impact</div>
                            <div class="metric-value text-warning">${cve.impact_score?.toFixed(1) || 'N/A'}</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-label">Exploitabilité</div>
                            <div class="metric-value text-info">${cve.exploitability_score?.toFixed(1) || 'N/A'}</div>
                        </div>
                        <div class="metric-item">
                            <div class="metric-label">EPSS %ile</div>
                            <div class="metric-value text-purple">${cve.epss_percentile ? (cve.epss_percentile * 100).toFixed(0) + '%' : 'N/A'}</div>
                        </div>
                    </div>
                    
                    <!-- CWE Tags -->
                    <div class="cwe-list">
                        ${(cve.cwes || []).map(cwe => `<span class="cwe-tag">${cwe}</span>`).join('') || '<span class="cwe-tag">No CWE</span>'}
                    </div>
                    
                    <!-- KEV Status -->
                    ${cve.is_exploited ? `
                        <div class="kev-alert">
                            <i class="bi bi-exclamation-triangle-fill"></i>
                            <span>Exploitation active confirmée (KEV)</span>
                        </div>
                    ` : `
                        <div class="kev-safe">
                            <i class="bi bi-shield-check"></i>
                            <span>Non listé dans le KEV</span>
                        </div>
                    `}
                </div>
            </div>
        `;
        
        container.appendChild(card);
    });
}

/**
 * Met à jour les graphiques CVE
 */
function updateCVECharts(results) {
    document.getElementById('cve-charts').classList.remove('d-none');
    
    const labels = results.map(r => r.cve_id.replace('CVE-', ''));
    
    // Chart 1: Comparaison scores
    const ctx1 = document.getElementById('cvss-epss-chart').getContext('2d');
    if (charts.cvssEpss) charts.cvssEpss.destroy();
    
    charts.cvssEpss = new Chart(ctx1, {
        type: 'bar',
        data: {
            labels: labels,
            datasets: [
                {
                    label: 'CVSS',
                    data: results.map(r => r.cvss_score || 0),
                    backgroundColor: 'rgba(239, 68, 68, 0.8)',
                    borderRadius: 4
                },
                {
                    label: 'ThreatScore x10',
                    data: results.map(r => (r.threat_score || 0) * 10),
                    backgroundColor: 'rgba(139, 92, 246, 0.8)',
                    borderRadius: 4
                }
            ]
        },
        options: getChartOptions()
    });
    
    // Chart 2: Risk Level Distribution
    const riskCounts = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFORMATIONAL: 0 };
    results.forEach(r => {
        if (r.risk_level && riskCounts[r.risk_level] !== undefined) {
            riskCounts[r.risk_level]++;
        }
    });
    
    const ctx2 = document.getElementById('risk-level-chart').getContext('2d');
    if (charts.riskLevel) charts.riskLevel.destroy();
    
    charts.riskLevel = new Chart(ctx2, {
        type: 'doughnut',
        data: {
            labels: Object.keys(riskCounts),
            datasets: [{
                data: Object.values(riskCounts),
                backgroundColor: [
                    'rgba(239, 68, 68, 0.9)',
                    'rgba(249, 115, 22, 0.9)',
                    'rgba(245, 158, 11, 0.9)',
                    'rgba(16, 185, 129, 0.9)',
                    'rgba(107, 114, 128, 0.9)'
                ],
                borderWidth: 0
            }]
        },
        options: {
            ...getChartOptions(),
            cutout: '60%',
            plugins: {
                legend: { position: 'bottom', labels: { color: '#8b949e', padding: 15 } }
            }
        }
    });
    
    // Chart 3: Radar
    const firstCVE = results[0];
    if (firstCVE) {
        const ctx3 = document.getElementById('cvss-radar-chart').getContext('2d');
        if (charts.cvssRadar) charts.cvssRadar.destroy();
        
        charts.cvssRadar = new Chart(ctx3, {
            type: 'radar',
            data: {
                labels: ['CVSS', 'EPSS x10', 'Threat x10', 'Anomaly x10'],
                datasets: [{
                    label: firstCVE.cve_id,
                    data: [
                        firstCVE.cvss_score || 0,
                        (firstCVE.epss_score || 0) * 10,
                        (firstCVE.threat_score || 0) * 10,
                        (firstCVE.anomaly_score || 0) * 10
                    ],
                    backgroundColor: 'rgba(139, 92, 246, 0.2)',
                    borderColor: 'rgba(139, 92, 246, 1)',
                    pointBackgroundColor: 'rgba(139, 92, 246, 1)'
                }]
            },
            options: {
                ...getChartOptions(),
                scales: {
                    r: {
                        beginAtZero: true,
                        max: 10,
                        ticks: { color: '#8b949e', backdropColor: 'transparent' },
                        grid: { color: 'rgba(255,255,255,0.1)' },
                        pointLabels: { color: '#e6edf3' }
                    }
                }
            }
        });
    }
}

function clearCVEResults() {
    document.getElementById('cve-results').innerHTML = '';
    document.getElementById('cve-charts').classList.add('d-none');
    document.getElementById('ml-summary').classList.add('d-none');
}

// =============================================================================
// THREAT OVERVIEW
// =============================================================================

async function generateOverview() {
    const keyword = document.getElementById('keyword-input').value.trim();
    const period = document.getElementById('period-select').value;
    
    if (!keyword) {
        showError('overview', 'Veuillez entrer un mot-clé');
        return;
    }
    
    showLoading('overview', true);
    hideError('overview');
    hideOverviewResults();
    
    try {
        // Appel API FastAPI POST /overview
        const response = await fetch(`${API_BASE_URL}/overview`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ vendor: keyword, period: period })
        });
        
        const data = await response.json();
        
        if (!response.ok) {
            throw new Error(data.detail || data.error || 'Erreur serveur');
        }
        
        displayOverviewResults(data);
        
    } catch (error) {
        console.error('API Error:', error);
        showError('overview', `Erreur: ${error.message}`);
    } finally {
        showLoading('overview', false);
    }
}

function displayOverviewResults(data) {
    // Stats
    document.getElementById('stat-total-cves').textContent = data.total_cves || 0;
    document.getElementById('stat-avg-cvss').textContent = data.average_cvss?.toFixed(1) || 'N/A';
    document.getElementById('stat-avg-epss').textContent = data.average_epss ? (data.average_epss * 100).toFixed(2) + '%' : 'N/A';
    document.getElementById('stat-exploited').textContent = data.exploited_count || 0;
    document.getElementById('stat-top-cwe').textContent = data.most_common_cwe || '-';
    document.getElementById('stat-exploited-pct').textContent = (data.exploited_percentage || 0).toFixed(1) + '%';
    
    // Show sections
    document.getElementById('overview-stats').classList.remove('d-none');
    document.getElementById('overview-charts').classList.remove('d-none');
    document.getElementById('top-cve-list').classList.remove('d-none');
    
    updateOverviewCharts(data);
    updateTopCVETable(data.top_10_cvss || []);
}

function updateOverviewCharts(data) {
    const top10 = data.top_10_cvss || [];
    
    // Top CVSS Chart
    const ctx1 = document.getElementById('top-cvss-chart').getContext('2d');
    if (charts.topCvss) charts.topCvss.destroy();
    
    charts.topCvss = new Chart(ctx1, {
        type: 'bar',
        data: {
            labels: top10.map(c => c.cve_id?.replace('CVE-', '') || ''),
            datasets: [{
                label: 'CVSS',
                data: top10.map(c => c.cvss_score || 0),
                backgroundColor: top10.map(c => getCVSSColor(c.cvss_score)),
                borderRadius: 4
            }]
        },
        options: {
            ...getChartOptions(),
            indexAxis: 'y',
            plugins: { legend: { display: false } }
        }
    });
    
    // CWE Pie
    const cwes = data.cwe_distribution || [];
    const ctx2 = document.getElementById('cwe-pie-chart').getContext('2d');
    if (charts.cwePie) charts.cwePie.destroy();
    
    charts.cwePie = new Chart(ctx2, {
        type: 'doughnut',
        data: {
            labels: cwes.map(c => c.cwe_id),
            datasets: [{
                data: cwes.map(c => c.count),
                backgroundColor: [
                    'rgba(239, 68, 68, 0.8)',
                    'rgba(245, 158, 11, 0.8)',
                    'rgba(16, 185, 129, 0.8)',
                    'rgba(59, 130, 246, 0.8)',
                    'rgba(139, 92, 246, 0.8)',
                    'rgba(236, 72, 153, 0.8)',
                    'rgba(20, 184, 166, 0.8)',
                    'rgba(251, 146, 60, 0.8)',
                    'rgba(167, 139, 250, 0.8)',
                    'rgba(74, 222, 128, 0.8)'
                ],
                borderWidth: 0
            }]
        },
        options: {
            ...getChartOptions(),
            cutout: '55%',
            plugins: {
                legend: { position: 'bottom', labels: { color: '#8b949e', padding: 12, usePointStyle: true } }
            }
        }
    });
}

function updateTopCVETable(topCVEs) {
    const tbody = document.getElementById('top-cve-tbody');
    tbody.innerHTML = '';
    
    topCVEs.forEach((cve, index) => {
        const row = document.createElement('tr');
        const badgeClass = getBadgeClass(cve.cvss_score);
        
        row.innerHTML = `
            <td>${index + 1}</td>
            <td><code>${cve.cve_id || 'N/A'}</code></td>
            <td><span class="badge ${badgeClass}">${cve.cvss_score?.toFixed(1) || 'N/A'}</span></td>
            <td>${cve.severity || 'Unknown'}</td>
            <td class="text-muted small">${truncate(cve.description, 80)}</td>
        `;
        tbody.appendChild(row);
    });
}

function hideOverviewResults() {
    document.getElementById('overview-stats').classList.add('d-none');
    document.getElementById('overview-charts').classList.add('d-none');
    document.getElementById('top-cve-list').classList.add('d-none');
}

// =============================================================================
// HELPERS
// =============================================================================

function showLoading(section, show) {
    document.getElementById(`${section}-loading`).classList.toggle('d-none', !show);
}

function showError(section, message) {
    const el = document.getElementById(`${section}-error`);
    document.getElementById(`${section}-error-text`).textContent = message;
    el.classList.remove('d-none');
}

function hideError(section) {
    document.getElementById(`${section}-error`).classList.add('d-none');
}

function getScoreClass(score) {
    if (!score) return 'score-low';
    if (score >= 9.0) return 'score-critical';
    if (score >= 7.0) return 'score-high';
    if (score >= 4.0) return 'score-medium';
    return 'score-low';
}

function getRiskClass(level) {
    const map = {
        'CRITICAL': 'risk-critical',
        'HIGH': 'risk-high',
        'MEDIUM': 'risk-medium',
        'LOW': 'risk-low',
        'INFORMATIONAL': 'risk-info'
    };
    return map[level] || 'risk-info';
}

function getBadgeClass(score) {
    if (!score) return 'bg-secondary';
    if (score >= 9.0) return 'bg-danger';
    if (score >= 7.0) return 'bg-warning text-dark';
    if (score >= 4.0) return 'bg-info';
    return 'bg-success';
}

function getCVSSColor(score) {
    if (!score) return 'rgba(107, 114, 128, 0.8)';
    if (score >= 9.0) return 'rgba(239, 68, 68, 0.9)';
    if (score >= 7.0) return 'rgba(249, 115, 22, 0.9)';
    if (score >= 4.0) return 'rgba(245, 158, 11, 0.9)';
    return 'rgba(16, 185, 129, 0.9)';
}

function formatEPSS(score) {
    if (score === null || score === undefined) return 'N/A';
    return (score * 100).toFixed(2) + '%';
}

function truncate(text, maxLen) {
    if (!text) return '';
    return text.length <= maxLen ? text : text.substring(0, maxLen) + '...';
}

function getChartOptions() {
    return {
        responsive: true,
        maintainAspectRatio: false,
        plugins: {
            legend: { labels: { color: '#8b949e' } }
        },
        scales: {
            x: { ticks: { color: '#8b949e' }, grid: { color: 'rgba(255,255,255,0.05)' } },
            y: { ticks: { color: '#8b949e' }, grid: { color: 'rgba(255,255,255,0.05)' } }
        }
    };
}
