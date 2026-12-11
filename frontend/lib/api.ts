// lib/api.ts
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
        window.location.href = '/login';
      }
    }
    return Promise.reject(error);
  }
);

export const api = {
  login: async (email: string, password: string) => {
    const formData = new URLSearchParams();
    formData.append('username', email); // OAuth2 expects username
    formData.append('password', password);
    const res = await axiosInstance.post(`/login`, formData, {
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' }
    });
    return res.data;
  },

  signup: async (email: string, password: string) => {
    const res = await axiosInstance.post(`/signup`, { email, password });
    return res.data;
  },

  getStats: async () => {
    const res = await axiosInstance.get(`/stats`);
    return res.data;
  },

  getLogs: async (limit = 50, attackOnly = false) => {
    const res = await axiosInstance.get(
      `/logs?limit=${limit}&attack_only=${attackOnly}`
    );
    return res.data;
  },

  getActions: async () => {
    const res = await axiosInstance.get(`/actions`);
    return res.data;
  },

  blockIP: async (ip: string, durationMinutes = 30) => {
    const res = await axiosInstance.post(`/action`, {
      ip,
      action: 'block',
      duration_minutes: durationMinutes
    });
    return res.data;
  },

  unblockIP: async (ip: string) => {
    const res = await axiosInstance.post(`/action`, {
      ip,
      action: 'unblock'
    });
    return res.data;
  },

  startSim: async () => {
    const res = await axiosInstance.post(`/api/simulator/start`);
    return res.data;
  },

  stopSim: async () => {
    const res = await axiosInstance.post(`/api/simulator/stop`);
    return res.data;
  },

  getSimStatus: async () => {
    const res = await axiosInstance.get(`/api/simulator/status`);
    return res.data;
  },

  setSimSpeed: async (speed: number) => {
    const res = await axiosInstance.post(`/api/simulator/speed`, { speed });
    return res.data;
  },

  sendSummaryReport: async () => {
    const res = await axiosInstance.post(`/api/send_summary`);
    return res.data;
  },

  getJail: async () => {
    const res = await axiosInstance.get(`/api/jail`);
    return res.data;
  },
  
  scanSystem: async () => {
    const res = await axiosInstance.post(`/api/system/scan`);
    return res.data;
  },

  clearLogs: async () => {
    const res = await axiosInstance.post(`/api/system/clear`);
    return res.data;
  },

  startSniffer: async () => {
    const res = await axiosInstance.post(`/api/sniffer/start`);
    return res.data;
  },

  stopSniffer: async () => {
    const res = await axiosInstance.post(`/api/sniffer/stop`);
    return res.data;
  },

  getSnifferStatus: async () => {
    const res = await axiosInstance.get(`/api/sniffer/status`);
    return res.data;
  }
};

export const createWebSocket = (onMessage: (data: any) => void) => {
  // Websocket doesn't easily support headers in browser standard API, 
  // since this dashboard is simple we assume it connects. (Optionally add token to query)
  let tokenStr = "";
  if (typeof window !== 'undefined') {
     const token = localStorage.getItem('token');
     tokenStr = token ? `?token=${token}` : "";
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
