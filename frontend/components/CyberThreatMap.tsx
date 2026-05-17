'use client';
import dynamic from 'next/dynamic';

interface Log {
  label: string;
  risk_score: number;
  is_attack: boolean;
  ip?: string;
  timestamp: string;
}

const CyberMapInner = dynamic(() => import('./CyberMapInner'), {
  ssr: false,
  loading: () => (
    <div style={{
      width: '100%', height: '100%',
      display: 'flex', flexDirection: 'column',
      alignItems: 'center', justifyContent: 'center',
      background: 'linear-gradient(135deg, #000a14 0%, #000509 100%)',
      gap: '12px',
    }}>
      <div style={{
        width: '36px', height: '36px',
        border: '2px solid rgba(0,242,255,0.15)',
        borderTop: '2px solid #00f2ff',
        borderRadius: '50%',
      }} className="animate-spin" />
      <span style={{ fontFamily: 'monospace', fontSize: '10px', color: 'rgba(0,242,255,0.5)', letterSpacing: '0.25em' }}>
        INITIALIZING THREAT GRID...
      </span>
    </div>
  ),
});

export default function CyberThreatMap({ activeLog }: { activeLog: Log | null }) {
  return (
    <div style={{ width: '100%', height: '100%', position: 'relative' }}>
      <CyberMapInner activeLog={activeLog} />
    </div>
  );
}
