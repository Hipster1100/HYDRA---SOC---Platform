/**
 * AI Based SOC Dashboard — API Client
 * All communication with the Flask backend.
 */

const API_BASE = window.location.origin;

const API = {
  async get(path) {
    const res = await fetch(`${API_BASE}${path}`);
    if (!res.ok) throw new Error(`API error ${res.status}`);
    return res.json();
  },

  async post(path, body) {
    const res = await fetch(`${API_BASE}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error(`API error ${res.status}`);
    return res.json();
  },

  async patch(path, body) {
    const res = await fetch(`${API_BASE}${path}`, {
      method: 'PATCH',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(body)
    });
    if (!res.ok) throw new Error(`API error ${res.status}`);
    return res.json();
  },

  /* ---------- Endpoints ---------- */

  async health()                  { return this.get('/api/health'); },
  async stats()                   { return this.get('/api/stats/summary'); },
  async incidents(limit = 100, filters = {}) {
    let url = `/api/incidents?limit=${limit}`;
    for (const [key, value] of Object.entries(filters)) {
      if (value) url += `&${key}=${encodeURIComponent(value)}`;
    }
    return this.get(url);
  },
  async insiderEvents(limit = 50) { return this.get(`/api/insider-events?limit=${limit}`); },
  async topIPs()                  { return this.get('/api/stats/top-ips'); },
  async timeline()                { return this.get('/api/stats/timeline'); },
  async mlInfo()                  { return this.get('/api/ml/info'); },
  async shiftBrief()              { return this.get('/api/shift-brief'); },
  async assets()                  { return this.get('/api/assets'); },
  async suppressionRules()        { return this.get('/api/suppression-rules'); },

  async predictivePath(incidentId) {
    return this.get(`/api/predictive/path/${incidentId}`);
  },

  async report(hours = 24) {
    return this.get(`/api/report?hours=${hours}`);
  },

  async correlatedIncidents() {
    return this.get('/api/correlated-incidents');
  },

  async scanNetwork() {
    return this.post('/api/machines/scan', {});
  },

  async contain(incidentId, action) {
    return this.post('/api/contain', { incident_id: incidentId, action });
  },

  async blockIP(ip) {
    return this.post('/api/block-ip', { ip });
  },

  async updateIncident(id, status, notes) {
    return this.patch(`/api/incidents/${id}`, { status, notes });
  },

  async updateIncidentStatus(id, status) {
    return this.patch(`/api/incidents/${id}`, { status });
  },

  async dismissIncident(incidentId, reason, confidence, analyst = 'analyst') {
    return this.post('/api/dismiss', {
      incident_id: incidentId,
      reason_category: reason,
      confidence_rating: confidence,
      analyst
    });
  },

  async approveRule(id) {
    return this.post(`/api/suppression-rules/${id}/approve`, {});
  },

  async rejectRule(id) {
    return this.post(`/api/suppression-rules/${id}/reject`, {});
  },

  async systemMode(mode) {
    return this.post('/api/system/mode', { mode });
  },

  async systemIntegrations() {
    return this.get('/api/system/integrations');
  },

  async purgeData() {
    return this.post('/api/system/purge', {});
  },

  async injectDemo() {
    return this.post('/api/demo/inject', {});
  },

  async chat(message) {
    // Build context-aware prompt and call shift-brief or narrate via Groq
    // For now call a dedicated endpoint; fallback to rule-based if unavailable
    try {
      return this.post('/api/copilot', { message });
    } catch {
      return { response: this._localCopilot(message) };
    }
  },

  _localCopilot(msg) {
    const m = msg.toLowerCase();
    if (m.includes('status') || m.includes('summary')) return 'System is online. The traffic simulator is generating events continuously. Check the Dashboard tab for live stats.';
    if (m.includes('block')) return 'To block an IP, open an incident and click the "Block IP" button in the Containment Panel.';
    if (m.includes('incident')) return 'Use the Incidents tab to view all network incidents. Click any row to see full details with XAI explanations.';
    if (m.includes('insider')) return 'Check the Insider Threats tab to view behavioral anomalies detected by the UBA engine.';
    if (m.includes('mitre')) return 'MITRE ATT&CK enrichment is applied automatically to every incident. Open any incident to see the technique mapping.';
    if (m.includes('model') || m.includes('ml') || m.includes('accuracy')) return 'The ML model (Random Forest) was trained on CICIDS2017 with 250,000 samples and achieves 99.6% accuracy across 9 attack classes.';
    return 'I am here to help you investigate threats. Try asking: "What is the current system status?" or "How do I block an IP?"';
  }
};
