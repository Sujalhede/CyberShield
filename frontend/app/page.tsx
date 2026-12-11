
"use client";

import { useState, useEffect } from "react";
import Link from "next/link";
import Globe3D from "@/components/Globe3D";
import ParallaxFingerprint from "@/components/ParallaxFingerprint";

export default function LandingPage() {
  const [telemetry, setTelemetry] = useState({
    latency: 0.24,
    analyzed: 1248591,
    blocks: 24912,
    threatsToday: 182
  });

  const [threatLogs, setThreatLogs] = useState([
    { id: 1, type: 'DDoS Attack', ip: '185.190.140.22', action: 'QUARANTINED', severity: 'HIGH', port: 443, time: '18:49:02' },
    { id: 2, type: 'PortScan Detect', ip: '195.201.44.11', action: 'BLOCKED', severity: 'MEDIUM', port: 8080, time: '18:48:45' },
    { id: 3, type: 'API Code Injection', ip: '84.200.69.80', action: 'FILTERED', severity: 'CRITICAL', port: 8443, time: '18:47:12' },
  ]);

  useEffect(() => {
    const interval = setInterval(() => {
      // randomly update stats slightly to look active
      setTelemetry(prev => ({
        latency: parseFloat((0.20 + Math.random() * 0.12).toFixed(2)),
        analyzed: prev.analyzed + Math.floor(Math.random() * 5) + 1,
        blocks: prev.blocks + (Math.random() > 0.85 ? 1 : 0),
        threatsToday: prev.threatsToday + (Math.random() > 0.90 ? 1 : 0)
      }));

      // randomly add a new threat log
      if (Math.random() > 0.6) {
        const attackTypes = ['SQL Injection', 'Brute Force Attempt', 'PortScan Detect', 'DDoS Attack', 'XSS Injection'];
        const ips = ['192.168.1.105', '10.0.0.4', '185.220.101.4', '82.165.12.98', '198.51.100.42'];
        const actions = ['BLOCKED', 'QUARANTINED', 'FILTERED', 'SHIELDED'];
        const severities = ['MEDIUM', 'HIGH', 'CRITICAL'];
        const ports = [80, 22, 443, 8080, 21];
        
        const pad = (n: number) => n.toString().padStart(2, '0');
        const now = new Date();
        const timeStr = `${pad(now.getHours())}:${pad(now.getMinutes())}:${pad(now.getSeconds())}`;

        const newLog = {
          id: Date.now(),
          type: attackTypes[Math.floor(Math.random() * attackTypes.length)],
          ip: ips[Math.floor(Math.random() * ips.length)],
          action: actions[Math.floor(Math.random() * actions.length)],
          severity: severities[Math.floor(Math.random() * severities.length)],
          port: ports[Math.floor(Math.random() * ports.length)],
          time: timeStr
        };

        setThreatLogs(prev => [newLog, ...prev.slice(0, 4)]);
      }
    }, 1500);

    return () => clearInterval(interval);
  }, []);

  return (
    <>
      <style dangerouslySetInnerHTML={{ __html: `
        .glass-card {
            background: rgba(255, 255, 255, 0.05);
            backdrop-filter: blur(24px);
            border: 1px solid rgba(0, 242, 255, 0.2);
            transition: all 150ms linear;
        }
        .glass-card:hover {
            transform: translateY(-8px);
            box-shadow: 0 0 20px rgba(0, 242, 255, 0.2);
            border-color: rgba(0, 242, 255, 0.6);
        }
        .hero-glow {
            background: radial-gradient(circle at center, rgba(0, 242, 255, 0.15) 0%, transparent 70%);
            filter: blur(60px);
        }
        .cyber-glow-border {
            box-shadow: 0 0 8px rgba(0, 242, 255, 0.3);
        }
        .parallax-container {
            perspective: 1000px;
        }
        .logo-cloud img {
            filter: grayscale(100%) opacity(50%);
            transition: all 0.3s ease;
        }
        .logo-cloud img:hover {
            filter: grayscale(0%) opacity(100%);
        }
        @keyframes subtle-float {
            0%, 100% { transform: translateY(0); }
            50% { transform: translateY(-20px); }
        }
        .floating-element {
            animation: subtle-float 6s ease-in-out infinite;
        }
        html {
            scroll-behavior: smooth;
        }
      `}} />
      
{/* TopNavBar */}
<nav className="rounded-full mt-6 mx-auto w-[90%] max-width sticky top-6 z-50 bg-white/5 backdrop-blur-xl border border-white/10 shadow-[0_0_20px_rgba(0,242,255,0.1)] flex justify-between items-center px-8 py-3">
<div className="flex items-center gap-2">
<span className="material-symbols-outlined text-primary-container" style={{"fontVariationSettings":"'FILL' 1"}}>shield</span>
<span className="font-headline-lg text-headline-lg font-bold text-on-surface">CyberShield</span>
</div>
<div className="hidden md:flex items-center gap-8">
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#telemetry">Live Telemetry</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#capabilities">Capabilities</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#architecture">Architecture</a>
<a className="font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150" href="#tools">Tools & Stack</a>
</div>
<div className="flex items-center gap-4">
<Link href="/login"><button className="hidden sm:block font-body-md text-body-md text-on-surface-variant hover:text-primary transition-all duration-150 active:scale-95">Login</button></Link>
<Link href="/login?signup=true"><button className="hidden sm:block border border-white/20 text-white px-5 py-2 rounded-full hover:bg-white/10 hover:border-white/40 transition-all duration-150 active:scale-95 text-xs font-bold font-mono">Sign Up</button></Link>
<Link href="/dashboard"><button className="bg-white text-black px-6 py-2 rounded-full font-bold hover:shadow-[0_0_15px_rgba(0,242,255,0.5)] transition-all duration-150 active:scale-95">Get Started</button></Link>
</div>
</nav>
{/* Hero Section */}
<section className="relative pt-32 pb-20 px-margin-mobile md:px-margin-desktop overflow-hidden min-h-screen flex flex-col items-center justify-center text-center">
{/* 3D Global Placeholder / Background Glow */}
<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[1200px] h-[1200px] hero-glow z-0 pointer-events-none"></div>
<div className="absolute top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[800px] h-[800px] z-0 pointer-events-none"><Globe3D /></div>
<div className="relative z-10 max-w-4xl mx-auto space-y-8">
<div className="inline-block px-4 py-1.5 rounded-full border border-primary-container/20 bg-primary-container/5 backdrop-blur-md">
<span className="font-label-mono text-label-mono text-primary-container uppercase tracking-widest">NEXT-GEN DEFENSE PROTOCOL</span>
</div>
<h1 className="font-headline-xl text-headline-xl md:text-[80px] leading-[1] text-on-surface tracking-tighter">
                Rock-solid security, <br/>
<span className="text-transparent bg-clip-text bg-gradient-to-r from-primary-container to-white">everywhere.</span>
</h1>
<p className="text-on-surface-variant text-xl max-w-2xl mx-auto leading-relaxed">
                Experience absolute precision in threat detection. CyberShield provides enterprise-grade infrastructure protection with a zero-latency command deck.
            </p>
<div className="flex flex-col sm:flex-row items-center justify-center gap-6 pt-4">
<Link href="/dashboard"><button className="w-full sm:w-auto px-10 py-4 bg-white text-black font-headline-lg rounded-full hover:scale-105 hover:shadow-[0_0_30px_rgba(0,242,255,0.4)] transition-all duration-300">Deploy Shield</button></Link>
<Link href="/login?signup=true"><button className="w-full sm:w-auto px-10 py-4 border border-white text-white font-headline-lg rounded-full hover:bg-white/10 transition-all duration-300">
                    Register Operative
                </button></Link>
</div>
</div>
</section>
{/* Live Intrusion Telemetry Deck */}
<section id="telemetry" className="py-20 border-y border-outline-variant/30 bg-black/40 backdrop-blur-md relative overflow-hidden">
  {/* Cyber Grid Lines Effect */}
  <div className="absolute inset-0 bg-[linear-gradient(rgba(0,242,255,0.02)_1px,transparent_1px),linear-gradient(90deg,rgba(0,242,255,0.02)_1px,transparent_1px)] bg-[size:32px_32px] pointer-events-none"></div>

  <div className="max-width mx-auto px-margin-mobile md:px-margin-desktop relative z-10">
    <div className="text-center mb-12">
      <span className="inline-block px-3 py-1 rounded-full border border-[#00f2ff]/20 bg-[#00f2ff]/5 text-[#00f2ff] font-mono text-[10px] uppercase tracking-widest mb-3 animate-pulse">
        ● TACTICAL CORE SHIELD ACTIVE
      </span>
      <h2 className="font-mono text-2xl md:text-3xl font-bold tracking-tight text-white uppercase">
        Live Pre-emptive Telemetry
      </h2>
      <p className="text-on-surface-variant text-sm max-w-xl mx-auto mt-2 leading-relaxed">
        Real-time attack vector neutralization stream monitored by our Random Forest ML engine.
      </p>
    </div>

    <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
      {/* Metrics Section */}
      <div className="lg:col-span-5 grid grid-cols-2 gap-4">
        <div className="bg-white/5 border border-white/10 rounded-xl p-5 hover:border-[#00f2ff]/30 transition-all flex flex-col justify-between group">
          <div>
            <span className="font-mono text-[10px] uppercase text-on-surface-variant/70 block mb-1">
              IPS Response Latency
            </span>
            <div className="w-6 h-1.5 rounded-full bg-[#00f2ff]/20 mb-3 overflow-hidden">
              <div className="h-full bg-[#00f2ff] animate-pulse" style={{ width: '80%' }}></div>
            </div>
          </div>
          <span className="font-mono text-3xl font-bold text-[#00f2ff] tracking-tight group-hover:scale-105 transition-transform origin-left">
            {telemetry.latency}ms
          </span>
        </div>

        <div className="bg-white/5 border border-white/10 rounded-xl p-5 hover:border-[#00f2ff]/30 transition-all flex flex-col justify-between group">
          <div>
            <span className="font-mono text-[10px] uppercase text-on-surface-variant/70 block mb-1">
              Packets Screened
            </span>
            <div className="w-6 h-1.5 rounded-full bg-emerald-500/20 mb-3 overflow-hidden">
              <div className="h-full bg-emerald-500 animate-pulse" style={{ width: '90%' }}></div>
            </div>
          </div>
          <span className="font-mono text-2xl font-bold text-emerald-400 tracking-tight">
            {telemetry.analyzed.toLocaleString()}
          </span>
        </div>

        <div className="bg-white/5 border border-white/10 rounded-xl p-5 hover:border-[#00f2ff]/30 transition-all flex flex-col justify-between group">
          <div>
            <span className="font-mono text-[10px] uppercase text-on-surface-variant/70 block mb-1">
              Quarantine Blocks
            </span>
            <div className="w-6 h-1.5 rounded-full bg-red-500/20 mb-3 overflow-hidden">
              <div className="h-full bg-red-500 animate-pulse" style={{ width: '75%' }}></div>
            </div>
          </div>
          <span className="font-mono text-3xl font-bold text-red-500 tracking-tight">
            {telemetry.blocks.toLocaleString()}
          </span>
        </div>

        <div className="bg-white/5 border border-white/10 rounded-xl p-5 hover:border-[#00f2ff]/30 transition-all flex flex-col justify-between group">
          <div>
            <span className="font-mono text-[10px] uppercase text-on-surface-variant/70 block mb-1">
              Threats Deflected
            </span>
            <div className="w-6 h-1.5 rounded-full bg-amber-500/20 mb-3 overflow-hidden">
              <div className="h-full bg-amber-500 animate-pulse" style={{ width: '65%' }}></div>
            </div>
          </div>
          <span className="font-mono text-3xl font-bold text-amber-400 tracking-tight">
            {telemetry.threatsToday}
          </span>
        </div>
      </div>

      {/* Terminal Section */}
      <div className="lg:col-span-7 bg-[#030712]/90 border border-white/10 rounded-xl p-5 md:p-6 font-mono text-xs flex flex-col justify-between shadow-2xl relative">
        <div className="absolute top-3 right-4 flex gap-1.5 pointer-events-none">
          <div className="w-2.5 h-2.5 rounded-full bg-red-500/30"></div>
          <div className="w-2.5 h-2.5 rounded-full bg-yellow-500/30"></div>
          <div className="w-2.5 h-2.5 rounded-full bg-green-500/30"></div>
        </div>

        <div className="flex items-center gap-2 text-on-surface-variant/60 border-b border-white/5 pb-3 mb-4">
          <span className="material-symbols-outlined text-sm animate-pulse text-[#00f2ff]">terminal</span>
          <span>KERNEL_IPS_STREAM_LOGGER v1.0.4</span>
        </div>

        <div className="space-y-3 flex-grow overflow-y-auto max-h-[160px] pr-2">
          {threatLogs.map((log) => (
            <div key={log.id} className="flex flex-wrap items-center gap-2 border-b border-white/5 pb-2 animate-fadeIn">
              <span className="text-on-surface-variant/40">[{log.time}]</span>
              <span className="text-[#00f2ff] font-bold">SEC_AGENT_OK</span>
              <span className="text-white/80">
                Intercepted <strong className="text-white font-bold">{log.type}</strong> on port {log.port} from <span className="underline decoration-white/20">{log.ip}</span>
              </span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                log.action === 'BLOCKED' ? 'bg-red-500/10 text-red-400 border border-red-500/20' :
                log.action === 'QUARANTINED' ? 'bg-amber-500/10 text-amber-400 border border-amber-500/20' :
                'bg-emerald-500/10 text-emerald-400 border border-emerald-500/20'
              }`}>
                {log.action}
              </span>
              <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                log.severity === 'CRITICAL' ? 'bg-red-950/40 text-red-500' :
                log.severity === 'HIGH' ? 'bg-orange-950/40 text-orange-400' :
                'bg-cyan-950/40 text-cyan-400'
              }`}>
                {log.severity}
              </span>
            </div>
          ))}
        </div>
      </div>
    </div>
  </div>
</section>
{/* Feature Grid */}
<section id="capabilities" className="py-32 px-margin-mobile md:px-margin-desktop max-width mx-auto">
<div className="mb-16">
<span className="font-label-mono text-label-mono text-primary-container mb-4 block">CORE CAPABILITIES</span>
<h2 className="font-headline-xl text-headline-xl text-on-surface">Precision instruments for total defense.</h2>
</div>
<div className="grid grid-cols-1 md:grid-cols-2 gap-8">
  {/* Card 1 */}
  <div className="glass-card p-10 rounded-xl space-y-6 relative overflow-hidden group hover:border-[#d946ef]/40 hover:-translate-y-2 hover:shadow-[0_0_30px_rgba(217,70,239,0.15)] transition-all duration-300">
    <div className="absolute top-4 right-6 font-mono text-[10px] text-[#d946ef] bg-[#d946ef]/10 border border-[#d946ef]/20 px-2 py-0.5 rounded tracking-widest uppercase animate-pulse">
      ● MODEL: RUNNING
    </div>
    
    <div className="w-14 h-14 rounded-lg bg-[#d946ef]/10 border border-[#d946ef]/30 flex items-center justify-center text-[#d946ef] group-hover:scale-110 group-hover:bg-[#d946ef]/20 transition-all duration-300">
      {/* Bespoke AI Mesh SVG */}
      <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M12 11c0 1.105-1.12 2-2.5 2S7 12.105 7 11s1.12-2 2.5-2 2.5.895 2.5 2zM17.5 16.5c0 .828-.672 1.5-1.5 1.5s-1.5-.672-1.5-1.5.672-1.5 1.5-1.5 1.5.672 1.5 1.5zM6.5 16.5c0 .828-.672 1.5-1.5 1.5s-1.5-.672-1.5-1.5.672-1.5 1.5-1.5 1.5.672 1.5 1.5zM17.5 5.5c0 .828-.672 1.5-1.5 1.5s-1.5-.672-1.5-1.5.672-1.5 1.5-1.5 1.5.672 1.5 1.5z" />
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1" strokeDasharray="3 3" d="M9.5 11l5.5 5.5M9.5 11l-3 5.5M9.5 11l5.5-5.5" />
      </svg>
    </div>

    <h3 className="font-headline-lg text-headline-lg text-on-surface group-hover:text-white transition-colors">Adaptive Threat Analysis</h3>
    <p className="text-on-surface-variant leading-relaxed text-sm">
      Utilizing advanced machine learning models to predict, reconstruct, and neutralize emerging network vulnerabilities before they penetrate your local parameter.
    </p>
    <div className="pt-4 border-t border-white/10 flex items-center gap-2 text-[#d946ef] font-bold cursor-pointer group/link">
      <span className="text-xs uppercase tracking-wider font-mono">Learn about AI protocols</span>
      <svg className="w-4 h-4 transform group-hover/link:translate-x-1.5 transition-transform duration-300" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M14 5l7 7m0 0l-7 7m7-7H3"></path>
      </svg>
    </div>
  </div>

  {/* Card 2 */}
  <div className="glass-card p-10 rounded-xl space-y-6 relative overflow-hidden group hover:border-[#00f2ff]/40 hover:-translate-y-2 hover:shadow-[0_0_30px_rgba(0,242,255,0.15)] transition-all duration-300">
    <div className="absolute top-4 right-6 font-mono text-[10px] text-[#00f2ff] bg-[#00f2ff]/10 border border-[#00f2ff]/20 px-2 py-0.5 rounded tracking-widest uppercase">
      ● LATENCY: 0.24MS
    </div>
    
    <div className="w-14 h-14 rounded-lg bg-[#00f2ff]/10 border border-[#00f2ff]/30 flex items-center justify-center text-[#00f2ff] group-hover:scale-110 group-hover:bg-[#00f2ff]/20 transition-all duration-300">
      {/* Bespoke Interactive Terminal SVG */}
      <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M8 9l3 3-3 3m5 0h3M5 20h14a2 2 0 002-2V6a2 2 0 00-2-2H5a2 2 0 00-2 2v12a2 2 0 002 2z" />
      </svg>
    </div>

    <h3 className="font-headline-lg text-headline-lg text-on-surface group-hover:text-white transition-colors">Zero-Latency Command</h3>
    <p className="text-on-surface-variant leading-relaxed text-sm">
      A premium tactical control deck providing absolute oversight of security endpoints in real-time, backed by instant WebSocket communication and threat graphs.
    </p>
    <div className="pt-4 border-t border-white/10 flex items-center gap-2 text-[#00f2ff] font-bold cursor-pointer group/link">
      <span className="text-xs uppercase tracking-wider font-mono">Explore the dashboard</span>
      <svg className="w-4 h-4 transform group-hover/link:translate-x-1.5 transition-transform duration-300" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M14 5l7 7m0 0l-7 7m7-7H3"></path>
      </svg>
    </div>
  </div>

  {/* Card 3 */}
  <div className="glass-card p-10 rounded-xl space-y-6 relative overflow-hidden group hover:border-[#10b981]/40 hover:-translate-y-2 hover:shadow-[0_0_30px_rgba(16,185,129,0.15)] transition-all duration-300">
    <div className="absolute top-4 right-6 font-mono text-[10px] text-[#10b981] bg-[#10b981]/10 border border-[#10b981]/20 px-2 py-0.5 rounded tracking-widest uppercase">
      ● SHIELDS: ONLINE
    </div>
    
    <div className="w-14 h-14 rounded-lg bg-[#10b981]/10 border border-[#10b981]/30 flex items-center justify-center text-[#10b981] group-hover:scale-110 group-hover:bg-[#10b981]/20 transition-all duration-300">
      {/* Bespoke Resilient Server Cloud SVG */}
      <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M3 15a4 4 0 004 4h9a5 5 0 10-.1-9.999 5.002 5.002 0 10-9.78 2.096A4.001 4.001 0 003 15z" />
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M9 13l2 2 4-4" />
      </svg>
    </div>

    <h3 className="font-headline-lg text-headline-lg text-on-surface group-hover:text-white transition-colors">Edge-Cloud Resilience</h3>
    <p className="text-on-surface-variant leading-relaxed text-sm">
      Distributed network integrity structures designed to sustain operations under high-intensity DDoS, infrastructure disruption, or physical interface attacks.
    </p>
    <div className="pt-4 border-t border-white/10 flex items-center gap-2 text-[#10b981] font-bold cursor-pointer group/link">
      <span className="text-xs uppercase tracking-wider font-mono">Deployment strategy</span>
      <svg className="w-4 h-4 transform group-hover/link:translate-x-1.5 transition-transform duration-300" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M14 5l7 7m0 0l-7 7m7-7H3"></path>
      </svg>
    </div>
  </div>

  {/* Card 4 */}
  <div className="glass-card p-10 rounded-xl space-y-6 relative overflow-hidden group hover:border-[#f59e0b]/40 hover:-translate-y-2 hover:shadow-[0_0_30px_rgba(245,158,11,0.15)] transition-all duration-300">
    <div className="absolute top-4 right-6 font-mono text-[10px] text-[#f59e0b] bg-[#f59e0b]/10 border border-[#f59e0b]/20 px-2 py-0.5 rounded tracking-widest uppercase">
      ● BLOCKCHAIN: SYNCED
    </div>
    
    <div className="w-14 h-14 rounded-lg bg-[#f59e0b]/10 border border-[#f59e0b]/30 flex items-center justify-center text-[#f59e0b] group-hover:scale-110 group-hover:bg-[#f59e0b]/20 transition-all duration-300">
      {/* Bespoke Encryption Shield SVG */}
      <svg className="w-8 h-8" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="1.5" d="M12 15v2m-6 4h12a2 2 0 002-2v-6a2 2 0 00-2-2H6a2 2 0 00-2 2v6a2 2 0 002 2zm10-10V7a4 4 0 00-8 0v4h8z" />
      </svg>
    </div>

    <h3 className="font-headline-lg text-headline-lg text-on-surface group-hover:text-white transition-colors">Quantum-Grade Encryption</h3>
    <p className="text-on-surface-variant leading-relaxed text-sm">
      Cryptographic signatures backed by hyper-secure keys that are theoretically mathematically unbreakable, shielding user credentials and session profiles.
    </p>
    <div className="pt-4 border-t border-white/10 flex items-center gap-2 text-[#f59e0b] font-bold cursor-pointer group/link">
      <span className="text-xs uppercase tracking-wider font-mono">Security standards</span>
      <svg className="w-4 h-4 transform group-hover/link:translate-x-1.5 transition-transform duration-300" fill="none" stroke="currentColor" viewBox="0 0 24 24" xmlns="http://www.w3.org/2000/svg">
        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth="2" d="M14 5l7 7m0 0l-7 7m7-7H3"></path>
      </svg>
    </div>
  </div>
</div>
</section>

{/* Tactical Architecture Section */}
<section id="architecture" className="py-32 px-margin-mobile md:px-margin-desktop max-width mx-auto border-t border-white/10 scroll-mt-24">
  <div className="grid grid-cols-1 lg:grid-cols-12 gap-12 items-center">
    {/* Architecture Overview */}
    <div className="lg:col-span-6 space-y-8 text-left">
      <div>
        <span className="font-label-mono text-label-mono text-primary-container tracking-widest uppercase mb-2 block">System Flow & Integration</span>
        <h2 className="font-headline-xl text-headline-xl text-on-surface leading-[1.1] tracking-tight">
          Modular Security <br/>
          <span className="text-transparent bg-clip-text bg-gradient-to-r from-[#00f2ff] to-[#a855f7]">Architecture.</span>
        </h2>
      </div>
      <p className="text-on-surface-variant text-base leading-relaxed">
        CyberShield operates as a live kernel-level listener integrated with a high-throughput machine learning inference core. Every network transaction flows through a multi-tiered validation chain.
      </p>
      
      {/* Design bullet points explaining key architectural highlights */}
      <div className="space-y-4">
        <div className="flex items-start gap-4">
          <div className="w-8 h-8 rounded-full bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center text-cyan-400 flex-shrink-0 mt-0.5">
            <span className="material-symbols-outlined text-sm">speed</span>
          </div>
          <div>
            <h4 className="text-sm font-bold text-white font-headline-sm uppercase">Sub-Millisecond Inference</h4>
            <p className="text-xs text-on-surface-variant leading-relaxed">Our pre-compiled pipeline performs classification and feature calculation in under 0.24ms, guaranteeing zero overhead to standard packet round-trip times.</p>
          </div>
        </div>

        <div className="flex items-start gap-4">
          <div className="w-8 h-8 rounded-full bg-purple-500/10 border border-purple-500/20 flex items-center justify-center text-purple-400 flex-shrink-0 mt-0.5">
            <span className="material-symbols-outlined text-sm">shield_lock</span>
          </div>
          <div>
            <h4 className="text-sm font-bold text-white font-headline-sm uppercase">Automated Edge Jailing</h4>
            <p className="text-xs text-on-surface-variant leading-relaxed">Active threat mitigation maps dynamic firewall actions on detected attackers, completely isolating malicious IPs before connection persistence is achieved.</p>
          </div>
        </div>
      </div>
    </div>

    {/* Visual Flow diagram inside a glass block */}
    <div className="lg:col-span-6 bg-[#030712]/90 border border-white/10 rounded-2xl p-6 md:p-8 font-mono text-[11px] space-y-4 shadow-2xl relative">
      <div className="absolute top-4 right-4 flex gap-1.5 pointer-events-none">
        <div className="w-2.5 h-2.5 rounded-full bg-cyan-500/40"></div>
        <div className="w-2.5 h-2.5 rounded-full bg-purple-500/40"></div>
      </div>
      <div className="text-on-surface-variant/50 border-b border-white/5 pb-3 uppercase tracking-wider text-[9px]">
        ▸ DATA PIPELINE SCHEMATIC
      </div>
      <div className="space-y-4">
        <div className="flex items-center gap-2 text-cyan-400">
          <span className="bg-cyan-500/10 border border-cyan-500/20 px-1.5 py-0.5 rounded text-[9px] font-bold">STEP 01</span>
          <span>Raw NIC Packet Capture (Scapy)</span>
        </div>
        <div className="pl-6 border-l border-white/10 text-on-surface-variant/60 leading-relaxed">
          Captures raw Ethernet & IP frames in promiscuous mode from the physical interface card.
        </div>
        
        <div className="flex items-center gap-2 text-purple-400">
          <span className="bg-purple-500/10 border border-purple-500/20 px-1.5 py-0.5 rounded text-[9px] font-bold">STEP 02</span>
          <span>Flow Feature Reconstructor</span>
        </div>
        <div className="pl-6 border-l border-white/10 text-on-surface-variant/60 leading-relaxed">
          Assembles packets into 78 distinct network feature vectors matching the CSE-CIC-IDS2018 model inputs.
        </div>

        <div className="flex items-center gap-2 text-[#d946ef]">
          <span className="bg-[#d946ef]/10 border border-[#d946ef]/20 px-1.5 py-0.5 rounded text-[9px] font-bold">STEP 03</span>
          <span>ML Random Forest Inference</span>
        </div>
        <div className="pl-6 border-l border-white/10 text-on-surface-variant/60 leading-relaxed">
          Classifies network flow vectors as BENIGN or malicious ATTACK vectors in real-time.
        </div>

        <div className="flex items-center gap-2 text-emerald-400">
          <span className="bg-emerald-500/10 border border-emerald-500/20 px-1.5 py-0.5 rounded text-[9px] font-bold">STEP 04</span>
          <span>Active Firewall Mitigation (IP Jail)</span>
        </div>
        <div className="pl-6 text-on-surface-variant/60 leading-relaxed">
          Triggers windows Netsh command driver rule to drop all incoming packets from the malicious host IP.
        </div>
      </div>
    </div>
  </div>
</section>

{/* Tactical Tools & Stack Section */}
<section id="tools" className="py-32 px-margin-mobile md:px-margin-desktop max-width mx-auto border-t border-white/10 scroll-mt-24">
  <div className="space-y-12">
    {/* Section Header */}
    <div className="text-center max-w-2xl mx-auto space-y-4">
      <span className="font-label-mono text-label-mono text-[#a855f7] tracking-widest uppercase block animate-pulse">Operative Tech Stack</span>
      <h3 className="font-headline-xl text-headline-xl text-on-surface">Intrusion Defense Toolkit</h3>
      <p className="text-on-surface-variant text-sm leading-relaxed">
        Every tactical component inside the CyberShield suite is custom-engineered and calibrated to ensure maximum defense coordination and visual fidelity.
      </p>
    </div>

    {/* Tools Grid */}
    <div className="grid grid-cols-1 md:grid-cols-2 gap-8">
      {/* Tool 1 */}
      <div className="bg-[#0b0f19]/40 border border-white/10 p-8 rounded-2xl hover:border-cyan-500/40 hover:shadow-[0_0_30px_rgba(6,182,212,0.15)] hover:bg-white/[0.04] transition-all duration-300 group text-left">
        <div className="flex items-center justify-between mb-6">
          <div className="w-14 h-14 rounded-xl bg-cyan-500/10 border border-cyan-500/20 flex items-center justify-center group-hover:scale-110 group-hover:bg-cyan-500/20 transition-all duration-300">
            <svg className="w-8 h-8 text-cyan-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="2" y="2" width="20" height="8" rx="2" ry="2" />
              <rect x="2" y="14" width="20" height="8" rx="2" ry="2" />
              <line x1="6" y1="6" x2="6.01" y2="6" />
              <line x1="6" y1="18" x2="6.01" y2="18" />
              <line x1="20" y1="6" x2="20.01" y2="6" />
              <line x1="20" y1="18" x2="20.01" y2="18" />
            </svg>
          </div>
          <span className="font-mono text-[9px] bg-cyan-500/15 text-cyan-400 border border-cyan-500/20 px-2 py-0.5 rounded uppercase font-bold tracking-wider">
            NPCAP DRIVER (LAYER 2 & 3)
          </span>
        </div>
        <h4 className="font-headline-md text-lg font-bold text-white mb-3">Python & Scapy Packet Sniffer</h4>
        <p className="text-on-surface-variant text-sm leading-relaxed">
          Hooks directly into raw windows hardware network drivers using Npcap. Sniffs packet streams in live promiscuous mode, calculating custom durations, packet length statistical variances, and bidirectional transmission delays.
        </p>
      </div>

      {/* Tool 2 */}
      <div className="bg-[#0b0f19]/40 border border-white/10 p-8 rounded-2xl hover:border-purple-500/40 hover:shadow-[0_0_30px_rgba(168,85,247,0.15)] hover:bg-white/[0.04] transition-all duration-300 group text-left">
        <div className="flex items-center justify-between mb-6">
          <div className="w-14 h-14 rounded-xl bg-purple-500/10 border border-purple-500/20 flex items-center justify-center group-hover:scale-110 group-hover:bg-purple-500/20 transition-all duration-300">
            <svg className="w-8 h-8 text-purple-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
              <circle cx="12" cy="12" r="3" />
              <circle cx="6" cy="5" r="2.5" />
              <circle cx="18" cy="5" r="2.5" />
              <circle cx="6" cy="19" r="2.5" />
              <circle cx="18" cy="19" r="2.5" />
              <line x1="8.5" y1="6.5" x2="10" y2="10" />
              <line x1="15.5" y1="6.5" x2="14" y2="10" />
              <line x1="8.5" y1="17.5" x2="10" y2="14" />
              <line x1="15.5" y1="17.5" x2="14" y2="14" />
            </svg>
          </div>
          <span className="font-mono text-[9px] bg-purple-500/15 text-purple-400 border border-purple-500/20 px-2 py-0.5 rounded uppercase font-bold tracking-wider">
            SCIKIT-LEARN ML CORE
          </span>
        </div>
        <h4 className="font-headline-md text-lg font-bold text-white mb-3">Random Forest AI Engine</h4>
        <p className="text-on-surface-variant text-sm leading-relaxed">
          Supervised machine learning model trained on over 1.2 million flows from the standardized CSE-CIC-IDS2018 dataset. Formulates high-probability threat scoring based on multi-layered network parameter patterns.
        </p>
      </div>

      {/* Tool 3 */}
      <div className="bg-[#0b0f19]/40 border border-white/10 p-8 rounded-2xl hover:border-[#d946ef]/40 hover:shadow-[0_0_30px_rgba(217,70,239,0.15)] hover:bg-white/[0.04] transition-all duration-300 group text-left">
        <div className="flex items-center justify-between mb-6">
          <div className="w-14 h-14 rounded-xl bg-[#d946ef]/10 border border-[#d946ef]/20 flex items-center justify-center group-hover:scale-110 group-hover:bg-[#d946ef]/20 transition-all duration-300">
            <svg className="w-8 h-8 text-[#d946ef]" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2" />
            </svg>
          </div>
          <span className="font-mono text-[9px] bg-[#d946ef]/15 text-[#d946ef] border border-[#d946ef]/20 px-2 py-0.5 rounded uppercase font-bold tracking-wider">
            ASGI WEBSOCKET GATEWAY
          </span>
        </div>
        <h4 className="font-headline-md text-lg font-bold text-white mb-3">FastAPI Streaming Backplane</h4>
        <p className="text-on-surface-variant text-sm leading-relaxed">
          High-throughput asynchronous backend streaming live packet logs, active AI insights, threat level calculations, and IP mitigation events to the browser client with near-zero queue latency.
        </p>
      </div>

      {/* Tool 4 */}
      <div className="bg-[#0b0f19]/40 border border-white/15 p-8 rounded-2xl hover:border-emerald-500/40 hover:shadow-[0_0_30px_rgba(16,185,129,0.15)] hover:bg-white/[0.04] transition-all duration-300 group text-left">
        <div className="flex items-center justify-between mb-6">
          <div className="w-14 h-14 rounded-xl bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center group-hover:scale-110 group-hover:bg-emerald-500/20 transition-all duration-300">
            <svg className="w-8 h-8 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round">
              <rect x="2" y="3" width="20" height="14" rx="2" ry="2" />
              <line x1="8" y1="21" x2="16" y2="21" />
              <line x1="12" y1="17" x2="12" y2="21" />
              <path d="M6 8l3 3 3-3 6 6" />
            </svg>
          </div>
          <span className="font-mono text-[9px] bg-emerald-500/15 text-emerald-400 border border-emerald-500/20 px-2 py-0.5 rounded uppercase font-bold tracking-wider">
            THREE.JS HUD DECK
          </span>
        </div>
        <h4 className="font-headline-md text-lg font-bold text-white mb-3">Next.js Tactical Dashboard</h4>
        <p className="text-on-surface-variant text-sm leading-relaxed">
          Immersive digital command center featuring an interactive 3D WebGL cyber threat globe, real-time Recharts monitoring metrics, active IP quarantining grids, and responsive SVG elements.
        </p>
      </div>
    </div>
  </div>
</section>

{/* Parallax Section */}
<section className="relative h-[80vh] overflow-hidden flex items-center justify-center bg-black">
<div className="absolute inset-0 z-0 opacity-40">
<ParallaxFingerprint />
</div>
<div className="relative z-10 text-center space-y-6 px-4">
<h2 className="font-headline-xl text-headline-xl md:text-[64px] text-white tracking-tighter">Your Identity, Locked.</h2>
<p className="text-primary-container font-stats-lg text-stats-lg">99.9999% VERIFICATION ACCURACY</p>
<div className="h-1 w-24 bg-primary-container mx-auto rounded-full cyber-glow-border"></div>
</div>
</section>
{/* CTA Section */}
<section className="py-32 px-margin-mobile md:px-margin-desktop text-center relative overflow-hidden">
<div className="absolute -bottom-20 left-1/2 -translate-x-1/2 w-full max-w-4xl h-96 hero-glow -z-10"></div>
<div className="max-w-3xl mx-auto space-y-10">
<h2 className="font-headline-xl text-headline-xl text-white">Ready to secure your future?</h2>
<p className="text-on-surface-variant text-lg">Join the 4,000+ organizations already utilizing the CyberShield command deck to protect their digital assets.</p>
<div className="flex flex-col sm:flex-row gap-4 justify-center">
<button className="px-12 py-5 bg-white text-black font-bold rounded-full hover:shadow-[0_0_20px_rgba(255,255,255,0.4)] transition-all">Get Started Free</button>
<button className="px-12 py-5 border border-outline text-white font-bold rounded-full hover:bg-white/5 transition-all">Speak to Sales</button>
</div>
</div>
</section>
{/* Footer */}
<footer className="w-full py-12 px-margin-desktop border-t border-outline-variant bg-background">
<div className="max-width mx-auto flex flex-col md:flex-row justify-between items-center gap-unit">
<div className="flex flex-col items-center md:items-start gap-4">
<div className="flex items-center gap-2">
<span className="material-symbols-outlined text-primary-container">shield</span>
<span className="font-headline-lg text-headline-lg text-on-surface">CyberShield</span>
</div>
<p className="font-label-mono text-label-mono uppercase text-on-surface-variant">© 2024 CyberShield. All rights reserved.</p>
</div>
<div className="flex flex-wrap justify-center gap-8 py-8 md:py-0">
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Privacy Policy</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Terms of Service</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Compliance</a>
<a className="font-label-mono text-label-mono uppercase text-on-surface-variant hover:text-primary transition-colors duration-150" href="#">Contact</a>
</div>
<div className="flex gap-4">
<div className="w-10 h-10 rounded-full border border-outline-variant flex items-center justify-center hover:border-primary-container cursor-pointer transition-colors">
<span className="material-symbols-outlined text-sm">language</span>
</div>
<div className="w-10 h-10 rounded-full border border-outline-variant flex items-center justify-center hover:border-primary-container cursor-pointer transition-colors">
<span className="material-symbols-outlined text-sm">security</span>
</div>
</div>
</div>
</footer>

    </>
  );
}
