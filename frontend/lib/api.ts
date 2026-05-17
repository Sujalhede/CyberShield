// lib/api.ts
import axios from 'axios';

const API_BASE = 'http://localhost:8000';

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

  blockIP: async (ip: string) => {
    const res = await axiosInstance.post(`/action`, {
      ip,
      action: 'block'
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
  const ws = new WebSocket(`ws://localhost:8000/ws/stream${tokenStr}`);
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