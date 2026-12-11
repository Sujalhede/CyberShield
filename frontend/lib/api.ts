import axios from 'axios';

const API_BASE = (process.env.NEXT_PUBLIC_API_URL || 'http://127.0.0.1:8000').replace(/\/$/, '');
const WS_BASE = API_BASE.replace(/^http/, 'ws');

const axiosInstance = axios.create({
  baseURL: API_BASE,
});

axiosInstance.interceptors.request.use((config) => {
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem('token');
    if (token) {
      config.headers.Authorization = `Bearer ${token}`;
    }
  }
  return config;
});

axiosInstance.interceptors.response.use(
  (response) => response,
  (error) => {
    if (error.response && error.response.status === 401) {
      if (typeof window !== 'undefined') {
        localStorage.removeItem('token');
        const path = window.location.pathname;
        if (path !== '/login' && path !== '/') {
          window.location.href = '/login';
        }
      }
    }
    return Promise.reject(error);
  }
);

export const api = {
  // Auth
  login: async (email: string, password: string) => {
    const formData = new URLSearchParams();
    formData.append('username', email);
    formData.append('password', password);
    const res = await axiosInstance.post('/login', formData, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    });
    return res.data;
  },

  signup: async (email: string, password: string, role: string = 'analyst') => {
    const res = await axiosInstance.post('/signup', { email, password, role });
    return res.data;
  },

  getMe: async () => {
    const res = await axiosInstance.get('/api/auth/me');
    return res.data;
  },

  // Telemetry & Legacy Dashboard
  getStats: async (streamMode = 'live') => {
    const res = await axiosInstance.get(`/stats?stream_mode=${encodeURIComponent(streamMode)}`);
    return res.data;
  },

  getLogs: async (limit = 50, attackOnly = false, streamMode = 'live') => {
    const res = await axiosInstance.get(
      `/logs?limit=${limit}&attack_only=${attackOnly}&stream_mode=${encodeURIComponent(streamMode)}`
    );
    return res.data;
  },

  getActions: async () => {
    const res = await axiosInstance.get('/actions');
    return res.data;
  },

  blockIP: async (ip: string, durationMinutes = 30, reason = 'Manual operator simulated quarantine') => {
    const res = await axiosInstance.post('/action', {
      ip,
      action: 'block',
      duration_minutes: durationMinutes,
      reason,
    });
    return res.data;
  },

  unblockIP: async (ip: string) => {
    const res = await axiosInstance.post('/action', { ip, action: 'unblock' });
    return res.data;
  },

  getJail: async () => {
    const res = await axiosInstance.get('/api/jail');
    return res.data;
  },

  startSim: async () => (await axiosInstance.post('/api/simulator/start')).data,
  stopSim: async () => (await axiosInstance.post('/api/simulator/stop')).data,
  getSimStatus: async () => (await axiosInstance.get('/api/simulator/status')).data,
  setSimSpeed: async (speed: number) => (await axiosInstance.post('/api/simulator/speed', { speed })).data,
  sendSummaryReport: async () => (await axiosInstance.post('/api/send_summary')).data,
  scanSystem: async () => (await axiosInstance.post('/api/system/scan')).data,
  clearLogs: async (streamMode = 'live') =>
    (await axiosInstance.post(`/api/system/clear?stream_mode=${encodeURIComponent(streamMode)}`)).data,

  startSniffer: async () => (await axiosInstance.post('/api/sniffer/start')).data,
  stopSniffer: async () => (await axiosInstance.post('/api/sniffer/stop')).data,
  getSnifferStatus: async () => (await axiosInstance.get('/api/sniffer/status')).data,

  // Event Pipeline & Importers
  importSuricata: async (payload: {
    content: string;
    stream_mode?: string;
    scenario_id?: string;
    capture_id?: string;
    correlation_window_sec?: number;
  }) => (await axiosInstance.post('/api/import/suricata', payload)).data,

  importZeek: async (payload: {
    content: string;
    log_kind?: string;
    stream_mode?: string;
    scenario_id?: string;
    capture_id?: string;
  }) => (await axiosInstance.post('/api/import/zeek', payload)).data,

  getEvents: async (params: Record<string, string | number | boolean | undefined> = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '') qs.set(k, String(v));
    });
    return (await axiosInstance.get(`/api/events?${qs.toString()}`)).data;
  },

  getEventDetail: async (eventId: number) => (await axiosInstance.get(`/api/events/${eventId}`)).data,

  // Incidents & Investigation
  getIncidents: async (params: Record<string, string | undefined> = {}) => {
    const qs = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== '' && v !== 'ALL') qs.set(k, v);
    });
    return (await axiosInstance.get(`/api/incidents?${qs.toString()}`)).data;
  },

  getIncidentDetail: async (incidentId: number | string) =>
    (await axiosInstance.get(`/api/incidents/${incidentId}`)).data,

  updateIncidentWorkflow: async (
    incidentId: number | string,
    payload: { status?: string; owner?: string; reason?: string; resolution_notes?: string }
  ) => (await axiosInstance.patch(`/api/incidents/${incidentId}/workflow`, payload)).data,

  regenerateIncidentBrief: async (incidentId: number | string) =>
    (await axiosInstance.post(`/api/incidents/${incidentId}/brief`)).data,

  // Assets
  getAssets: async (criticality?: string) => {
    const qs = criticality && criticality !== 'ALL' ? `?criticality=${encodeURIComponent(criticality)}` : '';
    return (await axiosInstance.get(`/api/assets${qs}`)).data;
  },

  createAsset: async (payload: {
    hostname: string;
    ip_address: string;
    owner: string;
    location: string;
    criticality: string;
    os_info?: string;
    notes?: string;
  }) => (await axiosInstance.post('/api/assets', payload)).data,

  updateAsset: async (assetId: number, payload: Record<string, string>) =>
    (await axiosInstance.patch(`/api/assets/${assetId}`, payload)).data,

  // Analyst Feedback & Simulated Responses
  submitEventFeedback: async (eventId: number, verdict: 'confirmed' | 'false_positive' | 'uncertain', note?: string) =>
    (await axiosInstance.post(`/api/events/${eventId}/feedback`, { verdict, note })).data,

  getResponses: async (incidentId?: number) => {
    const qs = incidentId !== undefined ? `?incident_id=${incidentId}` : '';
    return (await axiosInstance.get(`/api/responses${qs}`)).data;
  },

  proposeResponse: async (payload: {
    incident_id?: number;
    action_type: string;
    target_ip: string;
    target_hostname?: string;
    reason: string;
    duration_minutes?: number;
    idempotency_key?: string;
  }) => (await axiosInstance.post('/api/responses/propose', payload)).data,

  decideResponse: async (responseId: number, decision: 'approve' | 'reject' | 'simulate' | 'release', reason?: string) =>
    (await axiosInstance.post(`/api/responses/${responseId}/decision`, { decision, reason })).data,

  // Thresholds
  getThresholds: async () => (await axiosInstance.get('/api/thresholds')).data,
  previewThreshold: async (threshold: number, detectorMode?: string) =>
    (await axiosInstance.post('/api/thresholds/preview', { threshold, detector_mode: detectorMode })).data,
  saveThresholds: async (globalAttackThreshold: number) =>
    (await axiosInstance.post('/api/thresholds/save', { global_attack_threshold: globalAttackThreshold })).data,

  // Replay & Benchmarks
  getReplayScenarios: async () => (await axiosInstance.get('/api/replay/scenarios')).data,
  getReplayStatus: async () => (await axiosInstance.get('/api/replay/status')).data,
  startReplay: async (scenarioId: string, speed = 1.0, detectorMode?: string, synchronous = false) =>
    (await axiosInstance.post('/api/replay/start', { scenario_id: scenarioId, speed, detector_mode: detectorMode, synchronous })).data,
  pauseReplay: async () => (await axiosInstance.post('/api/replay/pause')).data,
  resumeReplay: async () => (await axiosInstance.post('/api/replay/resume')).data,
  setReplaySpeed: async (speed: number) => (await axiosInstance.post('/api/replay/speed', { speed })).data,
  resetReplay: async (scenarioId?: string) => (await axiosInstance.post('/api/replay/reset', { scenario_id: scenarioId })).data,

  getBenchmarks: async () => (await axiosInstance.get('/api/benchmarks')).data,
  runBenchmark: async (payload: {
    scenario_id: string;
    detector_mode?: string;
    ml_threshold?: number;
    fusion_policy?: string;
    correlation_window_sec?: number;
  }) => (await axiosInstance.post('/api/benchmarks/run', payload)).data,

  // Detector Health & Seeded College Lab Demo
  getDetectorHealth: async () => (await axiosInstance.get('/api/detector-health')).data,
  switchActiveDetector: async (detectorName: string) =>
    (await axiosInstance.post('/api/detector-health/active', { detector_name: detectorName })).data,
  seedCollegeLabDemo: async () => (await axiosInstance.post('/api/demo/college-lab')).data,
};

export const createWebSocket = (onMessage: (data: Record<string, unknown>) => void, streamMode = 'live') => {
  let tokenStr = '';
  if (typeof window !== 'undefined') {
    const token = localStorage.getItem('token');
    tokenStr = token ? `?token=${encodeURIComponent(token)}&stream_mode=${encodeURIComponent(streamMode)}` : '';
  }
  const ws = new WebSocket(`${WS_BASE}/ws/stream${tokenStr}`);
  ws.onmessage = (e) => {
    try {
      const data = JSON.parse(e.data);
      onMessage(data);
    } catch (err) {
      console.error('WS parse error:', err);
    }
  };
  ws.onerror = (e) => console.error('WebSocket error:', e);
  return ws;
};
