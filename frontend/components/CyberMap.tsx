// components/CyberMap.tsx
'use client';
import React, { useEffect, useState } from 'react';

// Hardcoded geolocations mapped mathematically to a custom CSS grid overlay map
const IP_COORDS: Record<string, { top: string, left: string, region: string }> = {
  "192.168.1.10": { top: '35%', left: '22%', region: 'NA-WEST' },
  "192.168.1.45": { top: '38%', left: '28%', region: 'NA-EAST' },
  "10.0.0.23":    { top: '45%', left: '25%', region: 'NA-CENTR' },
  "172.16.0.5":   { top: '65%', left: '32%', region: 'SA-MAIN' },
  "192.168.2.88": { top: '30%', left: '48%', region: 'EU-WEST' },
  "10.10.10.1":   { top: '25%', left: '55%', region: 'EU-EAST' },
  "203.0.113.42": { top: '28%', left: '75%', region: 'AS-NORT' },
  "198.51.100.7": { top: '45%', left: '80%', region: 'AS-EAST' },
  "192.0.2.15":   { top: '60%', left: '85%', region: 'OC-MAIN' },
  "172.31.0.99":  { top: '55%', left: '60%', region: 'AF-MAIN' }
};

interface PingData {
  id: number;
  ip: string;
  isAttack: boolean;
  score: number;
}

export default function CyberMap({ activeLog }: { activeLog: any }) {
  const [pings, setPings] = useState<PingData[]>([]);

  useEffect(() => {
    if (activeLog && activeLog.ip && IP_COORDS[activeLog.ip]) {
      const pingId = Date.now() + Math.random();
      const newPing = {
        id: pingId,
        ip: activeLog.ip,
        isAttack: activeLog.is_attack,
        score: activeLog.risk_score
      };
      
      setPings((prev) => [...prev, newPing]);

      // Remove ping after animation completes (2 seconds)
      setTimeout(() => {
        setPings((prev) => prev.filter(p => p.id !== pingId));
      }, 2000);
    }
  }, [activeLog]);

  return (
    <div className="relative w-full h-full overflow-hidden bg-black/20">
      {/* Background Grid */}
      <div className="absolute inset-0 z-0 opacity-20 pointer-events-none">
        <svg width="100%" height="100%" xmlns="http://www.w3.org/2000/svg">
          <defs>
            <pattern id="grid" width="40" height="40" patternUnits="userSpaceOnUse">
              <path d="M 40 0 L 0 0 0 40" fill="none" stroke="rgba(0, 242, 255, 0.2)" strokeWidth="1"/>
            </pattern>
          </defs>
          <rect width="100%" height="100%" fill="url(#grid)" />
        </svg>
      </div>

      {/* Map Points */}
      <div className="absolute inset-0 z-10">
        {Object.entries(IP_COORDS).map(([ip, coords]) => (
          <div key={ip} className="absolute" style={{ top: coords.top, left: coords.left }}>
            <div className="w-1.5 h-1.5 bg-primary-container/30 rounded-full glow-cyan" />
            <span className="absolute top-3 left-1/2 -translate-x-1/2 font-label-caps text-[8px] text-primary-container/40 whitespace-nowrap">
              {coords.region}
            </span>
          </div>
        ))}
      </div>

      {/* Active Pings */}
      <div className="absolute inset-0 z-20 pointer-events-none">
        {pings.map((ping) => {
          const coords = IP_COORDS[ping.ip];
          if (!coords) return null;
          
          return (
            <div key={ping.id} className="absolute" style={{ top: coords.top, left: coords.left }}>
              {/* Ripple Effect */}
              <div className={`absolute -translate-x-1/2 -translate-y-1/2 w-20 h-20 border-2 rounded-full animate-ping-slow ${ping.isAttack ? 'border-secondary-container' : 'border-primary-container'}`} />
              
              {/* Core Point */}
              <div className={`absolute -translate-x-1/2 -translate-y-1/2 w-3 h-3 rounded-full glow-active ${ping.isAttack ? 'bg-secondary-container' : 'bg-primary-container'}`} />
              
              {/* Data Tag */}
              <div className="absolute top-4 left-4 glass-panel p-2 rounded flex flex-col gap-1 min-w-[100px] border-primary-container/20">
                <span className="font-data-terminal text-[10px] text-primary-container">{ping.ip}</span>
                <span className={`font-label-caps text-[8px] ${ping.isAttack ? 'text-secondary-container' : 'text-primary-container'}`}>
                  {ping.isAttack ? 'MALICIOUS_FLOW' : 'SECURE_TRANSIT'}
                </span>
                <div className="w-full bg-white/5 h-1 rounded-full overflow-hidden">
                  <div 
                    className={`h-full ${ping.isAttack ? 'bg-secondary-container' : 'bg-primary-container'}`} 
                    style={{ width: `${ping.score}%` }} 
                  />
                </div>
              </div>
            </div>
          );
        })}
      </div>

      <style jsx>{`
        @keyframes ping-slow {
          0% { transform: translate(-50%, -50%) scale(0.1); opacity: 1; }
          100% { transform: translate(-50%, -50%) scale(2); opacity: 0; }
        }
        .animate-ping-slow {
          animation: ping-slow 2s cubic-bezier(0, 0, 0.2, 1) infinite;
        }
        .glow-active {
          box-shadow: 0 0 15px 5px currentColor;
        }
      `}</style>
    </div>
  );
}
