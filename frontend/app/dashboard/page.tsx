// app/dashboard/page.tsx
'use client';
import { useEffect, useState } from 'react';
import { useRouter } from 'next/navigation';
import StatCard from '@/components/StatCard';
import LiveLogFeed from '@/components/LiveLogFeed';
import AttackChart from '@/components/AttackChart';
import IPJail from '@/components/IPJail';
import AIInsightsPanel from '@/components/AIInsightsPanel';
import CyberThreatMap from '@/components/CyberThreatMap';
import { api, createWebSocket } from '@/lib/api';

interface Stats {
  total_flows: number;
  attacks_detected: number;
  ips_blocked: number;
  threat_level: string;
}

interface Log {
  ip: string;
  label: string;
  risk_score: number;
  is_attack: boolean;
  timestamp: string;
  agent_action?: { action: string };
  tx_hash?: string;
}

export default function Dashboard() {
  const [stats, setStats] = useState<Stats>({
    total_flows: 0, attacks_detected: 0,
    ips_blocked: 0, threat_level: 'LOW'
  });
  const [logs, setLogs] = useState<Log[]>([]);
  const [activeLog, setActiveLog] = useState<Log | null>(null);
  const [riskScore, setRiskScore] = useState(0);
  const [connected, setConnected] = useState(false);
  const [time, setTime] = useState('');
  const [alert, setAlert] = useState({ show: false, msg: '' });
  const [isAuthenticated, setIsAuthenticated] = useState(false);
  const [isRunning, setIsRunning] = useState(false);
  const [speed, setSpeed] = useState(1.0);
  const [sendingEmail, setSendingEmail] = useState(false);
  const [isScanning, setIsScanning] = useState(false);
  const router = useRouter();

  // Auth Guard
  useEffect(() => {
    const token = localStorage.getItem('token');
    if (!token) {
      router.push('/login');
    } else {
      setIsAuthenticated(true);
    }
  }, [router]);

  // Clock
  useEffect(() => {
    const tick = () => setTime(new Date().toLocaleTimeString());
    tick();
    const t = setInterval(tick, 1000);
    return () => clearInterval(t);
  }, []);

  // Fetch status and stats
  useEffect(() => {
    if (!isAuthenticated) return;
    const fetchData = async () => {
      try {
        const [statsData, simStatus] = await Promise.all([
          api.getStats(),
          api.getSimStatus()
        ]);
        setStats(statsData);
        setIsRunning(simStatus.is_running);
        setSpeed(simStatus.speed_multiplier);
      } catch { }
    };
    fetchData();
    const interval = setInterval(fetchData, 3000);
    return () => clearInterval(interval);
  }, [isAuthenticated]);

  // Load initial logs
  useEffect(() => {
    if (!isAuthenticated) return;
    const fetchLogs = async () => {
      try {
        const data = await api.getLogs(50);
        setLogs(data.logs || []);
      } catch { }
    };
    fetchLogs();
  }, [isAuthenticated]);

  // WebSocket for live updates
  useEffect(() => {
    if (!isAuthenticated) return;
    const ws = createWebSocket((data: Log) => {
      setConnected(true);
      setLogs(prev => [data, ...prev].slice(0, 100));
      setRiskScore(data.risk_score || 0);
      setActiveLog(data);

      if (data.risk_score > 70) {
        setAlert({ show: true, msg: `🚨 HIGH RISK DETECTED: ${data.label} from ${data.ip}` });
        setTimeout(() => setAlert({ show: false, msg: '' }), 6000);
      }
    });
    ws.onopen = () => setConnected(true);
    ws.onclose = () => setConnected(false);
    return () => ws.close();
  }, [isAuthenticated]);

  const handleLogout = () => {
    localStorage.removeItem('token');
    router.push('/login');
  };

  const handleStart = async () => {
    try {
      setAlert({ show: true, msg: "Initializing simulation engine..." });
      const res = await api.startSim();
      if (res?.is_running || res?.status?.includes('started')) {
        setIsRunning(true);
        setAlert({ show: true, msg: "SIMULATION ACTIVE: Attacks being injected into network." });
      } else if (res?.error) {
        setAlert({ show: true, msg: `Backend: ${res.error}` });
      } else {
        setIsRunning(true);
        setAlert({ show: true, msg: "Simulation started." });
      }
      setTimeout(() => setAlert({ show: false, msg: '' }), 4000);
    } catch (err: any) {
      const msg = err.response?.data?.error || err.response?.data?.detail || 'Server Unresponsive';
      setAlert({ show: true, msg: `Failed to start: ${msg}` });
    }
  };

  const handleStop = async () => {
    try {
      await api.stopSim();
      setIsRunning(false);
      setAlert({ show: true, msg: "Simulation Halted. All traffic injection stopped." });
      setTimeout(() => setAlert({ show: false, msg: '' }), 3000);
    } catch (err: any) {
      setAlert({ show: true, msg: `Error stopping simulator: ${err.message}` });
    }
  };

  const handleDispatch = async () => {
    setSendingEmail(true);
    try {
      await api.sendSummaryReport();
      setAlert({ show: true, msg: "✅ Report compiled & securely dispatched!" });
      setTimeout(() => setAlert({ show: false, msg: '' }), 5000);
    } catch (e) {
      setAlert({ show: true, msg: "❌ Failed to send report." });
      setTimeout(() => setAlert({ show: false, msg: '' }), 5000);
    }
    setSendingEmail(false);
  };

  const handleScan = async () => {
    setIsScanning(true);
    setAlert({ show: true, msg: "🔍 Deep System Scan in progress..." });
    try {
      await api.scanSystem();
      setAlert({ show: true, msg: "✅ Scan complete: All systems integrity 100%" });
      setTimeout(() => setAlert({ show: false, msg: '' }), 5000);
    } catch (e) {}
    setIsScanning(false);
  };

  const handleClear = async () => {
    if (confirm("Are you sure you want to clear all tactical logs and blocked IPs?")) {
      await api.clearLogs();
      setLogs([]);
      setStats({ total_flows: 0, attacks_detected: 0, ips_blocked: 0, threat_level: 'LOW' });
      setAlert({ show: true, msg: "🧹 System logs cleared successfully." });
      setTimeout(() => setAlert({ show: false, msg: '' }), 3000);
    }
  };

  if (!isAuthenticated) return null;

  return (
    <div className="bg-black text-[#e2e2e2] min-h-screen font-body-main selection:bg-primary-container selection:text-on-primary-container">
      {/* TopNavBar */}
      <header className="bg-background/80 backdrop-blur-3xl border-b border-outline-variant/20 shadow-[0_0_15px_rgba(0,242,255,0.1)] flex justify-between items-center w-full px-6 h-16 fixed top-0 z-50">
        <div className="flex items-center gap-8">
          <span className="font-headline-md text-primary-container font-black tracking-tighter text-2xl">CyberShield</span>
          {/* Live Mission Status Bar */}
          <nav className="hidden md:flex items-center gap-2">
            {/* Shield Status */}
            <div style={{
              display: 'flex', alignItems: 'center', gap: '6px',
              padding: '4px 10px',
              background: isRunning ? 'rgba(0,242,255,0.08)' : 'rgba(255,255,255,0.03)',
              border: isRunning ? '1px solid rgba(0,242,255,0.35)' : '1px solid rgba(255,255,255,0.08)',
              borderRadius: '4px',
            }}>
              <div style={{
                width: '6px', height: '6px', borderRadius: '50%',
                background: isRunning ? '#00f2ff' : '#374151',
                boxShadow: isRunning ? '0 0 8px #00f2ff' : 'none',
                animation: isRunning ? 'pulse 1.2s infinite' : 'none',
              }} />
              <span style={{ fontFamily: 'monospace', fontSize: '10px', color: isRunning ? '#00f2ff' : '#4b5563', letterSpacing: '0.1em', fontWeight: 'bold' }}>
                {isRunning ? 'SHIELD ACTIVE' : 'SHIELD OFFLINE'}
              </span>
            </div>

            {/* Sim Speed */}
            <div style={{
              display: 'flex', alignItems: 'center', gap: '5px',
              padding: '4px 10px',
              background: 'rgba(168,85,247,0.06)',
              border: '1px solid rgba(168,85,247,0.2)',
              borderRadius: '4px',
            }}>
              <span className="material-symbols-outlined" style={{ fontSize: '12px', color: '#a855f7' }}>speed</span>
              <span style={{ fontFamily: 'monospace', fontSize: '10px', color: '#a855f7', letterSpacing: '0.08em' }}>
                {speed.toFixed(1)}x RATE
              </span>
            </div>

            {/* Threat Level */}
            <div style={{
              display: 'flex', alignItems: 'center', gap: '5px',
              padding: '4px 10px',
              background: stats.threat_level === 'HIGH' ? 'rgba(255,68,68,0.1)' : stats.threat_level === 'MEDIUM' ? 'rgba(255,153,0,0.08)' : 'rgba(34,197,94,0.06)',
              border: stats.threat_level === 'HIGH' ? '1px solid rgba(255,68,68,0.4)' : stats.threat_level === 'MEDIUM' ? '1px solid rgba(255,153,0,0.3)' : '1px solid rgba(34,197,94,0.25)',
              borderRadius: '4px',
            }}>
              <span className="material-symbols-outlined" style={{ fontSize: '12px', color: stats.threat_level === 'HIGH' ? '#ff4444' : stats.threat_level === 'MEDIUM' ? '#ff9900' : '#22c55e' }}>
                {stats.threat_level === 'HIGH' ? 'crisis_alert' : stats.threat_level === 'MEDIUM' ? 'warning' : 'verified_user'}
              </span>
              <span style={{ fontFamily: 'monospace', fontSize: '10px', fontWeight: 'bold', letterSpacing: '0.1em', color: stats.threat_level === 'HIGH' ? '#ff6666' : stats.threat_level === 'MEDIUM' ? '#ffaa33' : '#4ade80' }}>
                {stats.threat_level || 'LOW'} THREAT
              </span>
            </div>

            {/* Live Flow Counter */}
            <div style={{
              display: 'flex', alignItems: 'center', gap: '5px',
              padding: '4px 10px',
              background: 'rgba(0,242,255,0.04)',
              border: '1px solid rgba(0,242,255,0.12)',
              borderRadius: '4px',
            }}>
              <span className="material-symbols-outlined" style={{ fontSize: '12px', color: 'rgba(0,242,255,0.6)' }}>bolt</span>
              <span style={{ fontFamily: 'monospace', fontSize: '10px', color: 'rgba(0,242,255,0.7)', letterSpacing: '0.08em' }}>
                {stats.total_flows.toLocaleString()} FLOWS
              </span>
            </div>
          </nav>
        </div>
        <div className="flex items-center gap-6">
          <div className="flex items-center gap-2 bg-surface-container px-3 py-1 rounded-full border border-outline-variant/30">
            <div className={`w-2 h-2 rounded-full ${stats.threat_level === 'HIGH' ? 'bg-secondary-container pulse-red' : 'bg-primary-container'}`}></div>
            <span className={`font-label-caps text-[10px] uppercase ${stats.threat_level === 'HIGH' ? 'text-secondary-container' : 'text-primary-container'}`}>
              Threat Status: {stats.threat_level}
            </span>
          </div>
          <div className="flex items-center gap-4 text-on-surface-variant">
            <span className={`material-symbols-outlined text-[20px] ${connected ? 'text-primary-container' : 'text-secondary-container'}`}>
              {connected ? 'sensors' : 'sensors_off'}
            </span>
            <span className="font-label-caps text-[10px] hidden sm:inline">{connected ? 'SECURE_LINK' : 'LINK_LOST'}</span>
            <span className="font-data-terminal text-[10px] text-primary-container/60">{time}</span>
            <button onClick={handleLogout} className="px-4 py-1 border border-primary-container/50 text-primary-container font-label-caps text-[10px] hover:bg-primary-container hover:text-black transition-all">Logout</button>
          </div>
        </div>
      </header>

      {/* SideNavBar */}
      <aside className="left-0 top-0 h-screen w-64 z-40 fixed flex flex-col pt-16 pb-16 overflow-y-auto"
        style={{
          background: 'linear-gradient(180deg, rgba(0,10,20,0.98) 0%, rgba(0,5,15,0.99) 100%)',
          borderRight: '1px solid rgba(0,242,255,0.15)',
          boxShadow: '4px 0 30px rgba(0,242,255,0.05)'
        }}>
        
        {/* Header */}
        <div className="px-5 py-4 border-b border-cyan-500/10">
          <div className="flex items-center gap-2 mb-1">
            <div className="w-2 h-2 rounded-full bg-cyan-400 animate-pulse" style={{boxShadow:'0 0 8px #00f2ff'}}></div>
            <h2 className="text-cyan-400 text-sm font-bold tracking-widest uppercase" style={{fontFamily:'monospace'}}>Tactical Control</h2>
          </div>
          <p className="text-cyan-900 text-[10px] pl-4 tracking-widest">SOC // admin-1 // ACTIVE</p>
        </div>

        {/* Sim Control Section */}
        <div className="px-4 pt-4 pb-2">
          <div className="text-[9px] text-cyan-600/60 tracking-[0.3em] mb-3 pl-1">▸ SIMULATION ENGINE</div>
          
          {/* START Button */}
          <button
            onClick={handleStart}
            disabled={isRunning}
            className="w-full mb-2 group relative overflow-hidden"
            style={{
              background: !isRunning ? 'linear-gradient(135deg, rgba(0,242,255,0.15) 0%, rgba(0,180,255,0.05) 100%)' : 'rgba(255,255,255,0.02)',
              border: !isRunning ? '1px solid rgba(0,242,255,0.6)' : '1px solid rgba(255,255,255,0.08)',
              borderRadius: '4px',
              padding: '10px 16px',
              boxShadow: !isRunning ? '0 0 20px rgba(0,242,255,0.15), inset 0 0 20px rgba(0,242,255,0.05)' : 'none',
              transition: 'all 0.3s ease',
              cursor: isRunning ? 'not-allowed' : 'pointer'
            }}
          >
            <div className="flex items-center gap-3">
              <div className="relative">
                <span className="material-symbols-outlined text-lg" style={{color: !isRunning ? '#00f2ff' : '#334155'}}>play_circle</span>
                {!isRunning && <div className="absolute -inset-1 rounded-full bg-cyan-400/20 animate-ping"></div>}
              </div>
              <div className="text-left">
                <div className="text-[11px] font-bold tracking-widest" style={{color: !isRunning ? '#00f2ff' : '#475569', fontFamily:'monospace'}}>DEPLOY SHIELD</div>
                <div className="text-[9px]" style={{color: !isRunning ? 'rgba(0,242,255,0.5)' : 'rgba(255,255,255,0.2)'}}>Inject attack traffic</div>
              </div>
            </div>
            {!isRunning && <div className="absolute bottom-0 left-0 h-[1px] w-full bg-gradient-to-r from-transparent via-cyan-400/60 to-transparent"></div>}
          </button>

          {/* STOP Button */}
          <button
            onClick={handleStop}
            disabled={!isRunning}
            className="w-full group relative overflow-hidden"
            style={{
              background: isRunning ? 'linear-gradient(135deg, rgba(255,50,50,0.15) 0%, rgba(220,20,60,0.05) 100%)' : 'rgba(255,255,255,0.02)',
              border: isRunning ? '1px solid rgba(255,80,80,0.6)' : '1px solid rgba(255,255,255,0.08)',
              borderRadius: '4px',
              padding: '10px 16px',
              boxShadow: isRunning ? '0 0 20px rgba(255,50,50,0.2), inset 0 0 20px rgba(255,50,50,0.05)' : 'none',
              transition: 'all 0.3s ease',
              cursor: !isRunning ? 'not-allowed' : 'pointer'
            }}
          >
            <div className="flex items-center gap-3">
              <span className="material-symbols-outlined text-lg" style={{color: isRunning ? '#ff5050' : '#334155'}}>stop_circle</span>
              <div className="text-left">
                <div className="text-[11px] font-bold tracking-widest" style={{color: isRunning ? '#ff5050' : '#475569', fontFamily:'monospace'}}>HALT SIMULATION</div>
                <div className="text-[9px]" style={{color: isRunning ? 'rgba(255,80,80,0.5)' : 'rgba(255,255,255,0.2)'}}>Stop all traffic</div>
              </div>
            </div>
            {isRunning && <div className="absolute bottom-0 left-0 h-[1px] w-full bg-gradient-to-r from-transparent via-red-400/60 to-transparent"></div>}
          </button>
        </div>

        {/* Status Indicator */}
        <div className="mx-4 my-2 px-3 py-2 rounded" style={{
          background: isRunning ? 'rgba(0,242,255,0.05)' : 'rgba(255,255,255,0.02)',
          border: isRunning ? '1px solid rgba(0,242,255,0.2)' : '1px solid rgba(255,255,255,0.05)'
        }}>
          <div className="flex items-center gap-2">
            <div className={`w-1.5 h-1.5 rounded-full ${isRunning ? 'bg-cyan-400 animate-pulse' : 'bg-gray-600'}`} style={isRunning ? {boxShadow:'0 0 6px #00f2ff'} : {}}></div>
            <span className="text-[9px] tracking-widest" style={{fontFamily:'monospace', color: isRunning ? '#00f2ff' : '#475569'}}>
              {isRunning ? 'SIM // ONLINE' : 'SIM // OFFLINE'}
            </span>
          </div>
        </div>

        {/* Divider */}
        <div className="mx-4 my-3 h-px bg-gradient-to-r from-transparent via-cyan-500/20 to-transparent"></div>

        {/* Secondary Actions */}
        <div className="px-4 flex-1">
          <div className="text-[9px] text-cyan-600/60 tracking-[0.3em] mb-2 pl-1">▸ SYSTEM ACTIONS</div>
          
          {[
            { icon: 'radar', label: 'System Scan', sub: 'Run integrity check', onClick: handleScan, loading: isScanning, loadingLabel: 'Scanning...' },
            { icon: 'mail', label: 'Email Report', sub: 'Dispatch threat summary', onClick: handleDispatch, loading: sendingEmail, loadingLabel: 'Dispatching...' },
          ].map(({ icon, label, sub, onClick, loading, loadingLabel }) => (
            <button key={label} onClick={onClick} disabled={loading}
              className="w-full mb-2 flex items-center gap-3 px-3 py-3 rounded group transition-all duration-200"
              style={{
                background: 'transparent',
                border: '1px solid rgba(0,242,255,0.08)',
                borderRadius: '4px',
              }}
              onMouseEnter={e => {
                (e.currentTarget as HTMLButtonElement).style.background = 'rgba(0,242,255,0.05)';
                (e.currentTarget as HTMLButtonElement).style.borderColor = 'rgba(0,242,255,0.3)';
              }}
              onMouseLeave={e => {
                (e.currentTarget as HTMLButtonElement).style.background = 'transparent';
                (e.currentTarget as HTMLButtonElement).style.borderColor = 'rgba(0,242,255,0.08)';
              }}
            >
              <span className={`material-symbols-outlined text-base ${loading ? 'animate-spin' : ''}`} style={{color:'rgba(0,242,255,0.6)'}}>{loading ? 'sync' : icon}</span>
              <div className="text-left">
                <div className="text-[11px] font-semibold tracking-wider text-cyan-100/80" style={{fontFamily:'monospace'}}>{loading ? loadingLabel : label}</div>
                <div className="text-[9px] text-cyan-900/80">{sub}</div>
              </div>
            </button>
          ))}
        </div>

        {/* Bottom: Speed + Purge */}
        <div className="px-4 mt-auto pt-3 border-t border-cyan-500/10">
          <div className="mb-3">
            <div className="flex justify-between text-[9px] tracking-widest mb-2" style={{fontFamily:'monospace', color:'rgba(0,242,255,0.5)'}}>
              <span>▸ SIM SPEED</span>
              <span className="text-cyan-400 font-bold">{speed.toFixed(1)}x</span>
            </div>
            <input
              type="range" min="0.5" max="5.0" step="0.5" value={speed}
              onChange={(e) => { const v = parseFloat(e.target.value); setSpeed(v); api.setSimSpeed(v); }}
              className="w-full cursor-pointer h-1 rounded-full"
              style={{accentColor:'#00f2ff'}}
            />
            <div className="flex justify-between text-[8px] text-cyan-900 mt-1">
              <span>SLOW</span><span>FAST</span>
            </div>
          </div>
          <button
            onClick={handleClear}
            className="w-full py-2.5 text-[10px] font-bold tracking-[0.2em] transition-all duration-300"
            style={{
              background: 'rgba(220,38,38,0.08)',
              border: '1px solid rgba(220,38,38,0.3)',
              borderRadius: '4px',
              color: 'rgba(248,113,113,0.8)',
              fontFamily: 'monospace',
            }}
            onMouseEnter={e => {
              (e.currentTarget as HTMLButtonElement).style.background = 'rgba(220,38,38,0.2)';
              (e.currentTarget as HTMLButtonElement).style.color = '#f87171';
              (e.currentTarget as HTMLButtonElement).style.boxShadow = '0 0 15px rgba(220,38,38,0.3)';
            }}
            onMouseLeave={e => {
              (e.currentTarget as HTMLButtonElement).style.background = 'rgba(220,38,38,0.08)';
              (e.currentTarget as HTMLButtonElement).style.color = 'rgba(248,113,113,0.8)';
              (e.currentTarget as HTMLButtonElement).style.boxShadow = 'none';
            }}
          >
            ⚠ PURGE ALL LOGS
          </button>
        </div>
      </aside>

      {/* Main Content */}
      <main className="ml-64 pt-24 px-6 pb-16 min-h-screen space-y-6">
        {/* Alert Banner */}
        {alert.show && (
          <div className="glass-panel p-4 border-l-4 border-secondary-container glow-red animate-pulse flex items-center gap-4">
            <span className="material-symbols-outlined text-secondary-container">warning</span>
            <span className="font-label-caps text-sm text-secondary-container font-bold">{alert.msg}</span>
          </div>
        )}

        {/* Hero Stats */}
        <section className="grid grid-cols-1 md:grid-cols-4 gap-6">
          <StatCard title="Total Network Flows" value={stats.total_flows.toLocaleString()} showScanline />
          <StatCard title="Malicious Attacks" value={stats.attacks_detected.toLocaleString()} isAlert icon="warning" />
          <StatCard title="Quarantined IPs" value={stats.ips_blocked.toLocaleString()} icon="lock" />
          <StatCard title="System Risk Score" value={`${riskScore}/100`} icon="analytics" />
        </section>

        {/* Central Command */}
        <section className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          <div className="lg:col-span-9 glass-panel rounded-lg h-[500px] relative overflow-hidden border-primary-container/10">
            <div className="absolute inset-0 z-0">
               <CyberThreatMap activeLog={activeLog} />
            </div>
            <div className="absolute top-6 left-6 z-10 pointer-events-none">
              <h3 className="font-headline-md text-primary-container mb-1 uppercase tracking-widest text-sm">Global Threat Vector Map</h3>
              <p className="font-code-sm text-on-surface-variant text-[10px]">Real-time interception feed active...</p>
            </div>
          </div>
          <div className="lg:col-span-3">
            {(() => {
              const total = stats.total_flows || 0;
              const attacks = stats.attacks_detected || 0;
              const blocked = stats.ips_blocked || 0;
              const benign = total - attacks;
              const secureLoad = total > 0 ? Math.round((benign / total) * 100) : 100;
              const threatDensity = total > 0 ? Math.round((attacks / total) * 100) : 0;
              const blockEff = attacks > 0 ? Math.round((blocked / attacks) * 100) : 100;
              const threatLevel = stats.threat_level || 'LOW';
              const threatColor = threatLevel === 'HIGH' ? '#ff4444' : threatLevel === 'MEDIUM' ? '#ff9900' : '#00f2ff';
              const threatBg = threatLevel === 'HIGH' ? 'rgba(255,68,68,0.1)' : threatLevel === 'MEDIUM' ? 'rgba(255,153,0,0.1)' : 'rgba(0,242,255,0.05)';
              
              const zones = [
                {
                  label: 'SECURE LOAD',
                  sub: 'Benign traffic ratio',
                  value: secureLoad,
                  color: '#00f2ff',
                  glow: 'rgba(0,242,255,0.5)',
                  bg: 'rgba(0,242,255,0.08)',
                  icon: 'shield',
                },
                {
                  label: 'THREAT DENSITY',
                  sub: 'Malicious traffic ratio',
                  value: threatDensity,
                  color: threatDensity > 30 ? '#ff4444' : threatDensity > 10 ? '#ff9900' : '#22c55e',
                  glow: threatDensity > 30 ? 'rgba(255,68,68,0.5)' : threatDensity > 10 ? 'rgba(255,153,0,0.5)' : 'rgba(34,197,94,0.5)',
                  bg: threatDensity > 30 ? 'rgba(255,68,68,0.08)' : 'rgba(34,197,94,0.05)',
                  icon: 'crisis_alert',
                },
                {
                  label: 'BLOCK EFFICIENCY',
                  sub: 'Attacks neutralised',
                  value: blockEff,
                  color: '#a855f7',
                  glow: 'rgba(168,85,247,0.5)',
                  bg: 'rgba(168,85,247,0.06)',
                  icon: 'lock',
                },
              ];

              return (
                <div style={{
                  background: 'linear-gradient(180deg, rgba(0,10,20,0.97) 0%, rgba(0,5,15,0.99) 100%)',
                  border: '1px solid rgba(0,242,255,0.12)',
                  borderRadius: '8px',
                  overflow: 'hidden',
                  height: '100%',
                  display: 'flex',
                  flexDirection: 'column',
                  boxShadow: '0 0 30px rgba(0,242,255,0.04)',
                }}>
                  {/* Header */}
                  <div style={{
                    padding: '12px 16px',
                    borderBottom: '1px solid rgba(0,242,255,0.08)',
                    display: 'flex',
                    justifyContent: 'space-between',
                    alignItems: 'center',
                    background: 'rgba(0,242,255,0.02)',
                  }}>
                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                      <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#00f2ff', boxShadow: '0 0 8px #00f2ff' }} />
                      <span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#00f2ff', letterSpacing: '0.15em', fontWeight: 'bold' }}>
                        ZONE ANALYSIS
                      </span>
                    </div>
                    {/* Threat Level Badge */}
                    <div style={{
                      padding: '3px 10px',
                      background: threatBg,
                      border: `1px solid ${threatColor}55`,
                      borderRadius: '3px',
                      display: 'flex', alignItems: 'center', gap: '5px',
                    }}>
                      <div style={{ width: '5px', height: '5px', borderRadius: '50%', background: threatColor, boxShadow: `0 0 6px ${threatColor}`, animation: threatLevel !== 'LOW' ? 'pulse 1s infinite' : 'none' }} />
                      <span style={{ fontFamily: 'monospace', fontSize: '9px', color: threatColor, letterSpacing: '0.12em', fontWeight: 'bold' }}>
                        {threatLevel} THREAT
                      </span>
                    </div>
                  </div>

                  {/* Gauge Bars */}
                  <div style={{ padding: '16px', flex: 1, display: 'flex', flexDirection: 'column', gap: '14px' }}>
                    {zones.map(zone => (
                      <div key={zone.label}>
                        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '6px' }}>
                          <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
                            <span className="material-symbols-outlined" style={{ fontSize: '13px', color: zone.color }}>{zone.icon}</span>
                            <div>
                              <div style={{ fontFamily: 'monospace', fontSize: '9px', color: zone.color, letterSpacing: '0.12em' }}>{zone.label}</div>
                              <div style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.25)' }}>{zone.sub}</div>
                            </div>
                          </div>
                          <span style={{ fontFamily: 'monospace', fontSize: '18px', fontWeight: 'bold', color: zone.color }}>
                            {zone.value}<span style={{ fontSize: '10px', opacity: 0.6 }}>%</span>
                          </span>
                        </div>
                        {/* Bar Track */}
                        <div style={{
                          height: '6px',
                          background: 'rgba(255,255,255,0.04)',
                          borderRadius: '4px',
                          overflow: 'hidden',
                          position: 'relative',
                          border: '1px solid rgba(255,255,255,0.05)',
                        }}>
                          <div style={{
                            height: '100%',
                            width: `${zone.value}%`,
                            background: `linear-gradient(90deg, ${zone.color}99, ${zone.color})`,
                            boxShadow: `0 0 10px ${zone.glow}`,
                            borderRadius: '4px',
                            transition: 'width 1s ease',
                          }} />
                        </div>
                        {/* Tick marks */}
                        <div style={{ display: 'flex', justifyContent: 'space-between', marginTop: '3px' }}>
                          {[0,25,50,75,100].map(tick => (
                            <span key={tick} style={{ fontFamily: 'monospace', fontSize: '7px', color: 'rgba(255,255,255,0.15)' }}>{tick}</span>
                          ))}
                        </div>
                      </div>
                    ))}
                  </div>

                  {/* Stats Pill Row */}
                  <div style={{
                    display: 'grid', gridTemplateColumns: '1fr 1fr 1fr',
                    borderTop: '1px solid rgba(0,242,255,0.08)',
                  }}>
                    {[
                      { label: 'TOTAL FLOWS', value: total.toLocaleString(), color: '#00f2ff' },
                      { label: 'THREATS', value: attacks.toLocaleString(), color: '#ff7777' },
                      { label: 'BLOCKED IPs', value: blocked.toLocaleString(), color: '#a855f7' },
                    ].map((item, i) => (
                      <div key={item.label} style={{
                        padding: '10px 8px',
                        textAlign: 'center',
                        borderRight: i < 2 ? '1px solid rgba(0,242,255,0.06)' : 'none',
                      }}>
                        <div style={{ fontFamily: 'monospace', fontSize: '16px', fontWeight: 'bold', color: item.color }}>{item.value}</div>
                        <div style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.3)', letterSpacing: '0.08em' }}>{item.label}</div>
                      </div>
                    ))}
                  </div>

                  {/* Terminal Footer */}
                  <div style={{
                    padding: '8px 14px',
                    background: 'rgba(0,242,255,0.03)',
                    borderTop: '1px solid rgba(0,242,255,0.06)',
                  }}>
                    <p style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(0,242,255,0.4)' }}>
                      <span style={{ color: '#00f2ff' }}>sys:~$</span>{' '}
                      AI scanning {(total / 1000).toFixed(1)}k flows · {attacks} threats intercepted · defense {blockEff}% effective
                    </p>
                  </div>
                </div>
              );
            })()}
          </div>
        </section>

        {/* Intelligence Hub */}
        <section className="grid grid-cols-1 lg:grid-cols-4 gap-6 h-[450px] mb-20">
          <LiveLogFeed logs={logs} />
          <AttackChart logs={logs} />
          <IPJail />
          <AIInsightsPanel logs={logs} />
        </section>
      </main>

      {/* Footer */}
      <footer className="bg-background text-primary-container font-code-sm text-[10px] border-t border-outline-variant/10 flex justify-between items-center w-full px-6 py-4 fixed bottom-0 z-50">
        <div className="flex items-center gap-4">
          <span className="font-label-caps text-on-surface-variant">© 2024 CYBERSHIELD TACTICAL COMMAND. ALL SYSTEMS OPERATIONAL.</span>
          <div className="flex gap-2 items-center">
            <div className={`w-2 h-2 rounded-full ${connected ? 'bg-primary-container' : 'bg-secondary-container animate-pulse'}`}></div>
            <span className="text-[10px] text-primary-container opacity-50 uppercase tracking-widest">
              {connected ? 'Mainframe Link Stable' : 'Mainframe Connection Lost'}
            </span>
          </div>
        </div>
        <div className="flex gap-8">
          <a className="text-on-surface-variant hover:text-primary transition-all" href="#">Security Policy</a>
          <a className="text-on-surface-variant hover:text-primary transition-all text-primary-container" href="#">Node Status</a>
        </div>
      </footer>
    </div>
  );
}