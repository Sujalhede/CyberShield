'use client';
import React from 'react';

export interface TooltipData {
  x: number;
  y: number;
  origin: string;
  target: string;
  type: string;
  risk: number;
  severity: string;
  color: string;
  timestamp: string;
}

export function ThreatTooltip({ data }: { data: TooltipData | null }) {
  if (!data) return null;
  return (
    <div style={{
      position: 'absolute',
      left: data.x + 14,
      top: data.y - 10,
      zIndex: 2000,
      pointerEvents: 'none',
      background: 'rgba(0,8,18,0.95)',
      border: `1px solid ${data.color}55`,
      borderRadius: '4px',
      padding: '10px 14px',
      boxShadow: `0 0 20px ${data.color}33`,
      minWidth: '180px',
      fontFamily: 'monospace',
    }}>
      <div style={{ color: data.color, fontSize: '10px', letterSpacing: '0.15em', marginBottom: '8px', borderBottom: `1px solid ${data.color}22`, paddingBottom: '6px' }}>
        ▸ {data.type.toUpperCase()}
      </div>
      {[
        { label: 'ORIGIN', val: data.origin },
        { label: 'TARGET', val: data.target },
        { label: 'SEVERITY', val: data.severity },
        { label: 'RISK SCORE', val: `${data.risk}/100` },
        { label: 'TIMESTAMP', val: new Date(data.timestamp).toLocaleTimeString() },
      ].map(row => (
        <div key={row.label} style={{ display: 'flex', justifyContent: 'space-between', gap: '12px', marginBottom: '3px' }}>
          <span style={{ color: 'rgba(255,255,255,0.35)', fontSize: '9px' }}>{row.label}</span>
          <span style={{ color: '#e2e2e2', fontSize: '9px', fontWeight: 'bold' }}>{row.val}</span>
        </div>
      ))}
    </div>
  );
}
