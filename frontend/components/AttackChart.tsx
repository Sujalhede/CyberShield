// components/AttackChart.tsx
'use client';
import React, { useMemo } from 'react';
import {
  ResponsiveContainer, BarChart, Bar, Cell,
  XAxis, YAxis, Tooltip, CartesianGrid
} from 'recharts';

interface Log {
  label: string;
  risk_score: number;
  is_attack: boolean;
  timestamp: string;
}

interface AttackChartProps {
  logs: Log[];
  totalLogs?: number;
}

const ATTACK_COLORS: Record<string, { bar: string; glow: string; text: string }> = {
  DDoS:          { bar: '#ff4444', glow: 'rgba(255,68,68,0.4)',   text: '#ff7777' },
  BruteForce:    { bar: '#ff9900', glow: 'rgba(255,153,0,0.4)',   text: '#ffbb44' },
  PortScan:      { bar: '#00f2ff', glow: 'rgba(0,242,255,0.4)',   text: '#66f7ff' },
  Bot:           { bar: '#a855f7', glow: 'rgba(168,85,247,0.4)',  text: '#c084fc' },
  WebAttack:     { bar: '#22c55e', glow: 'rgba(34,197,94,0.4)',   text: '#4ade80' },
  SQLi:          { bar: '#f43f5e', glow: 'rgba(244,63,94,0.4)',   text: '#fb7185' },
  XSS:           { bar: '#ec4899', glow: 'rgba(236,72,153,0.4)',  text: '#f472b6' },
  PathTraversal: { bar: '#d946ef', glow: 'rgba(217,70,239,0.4)',  text: '#e879f9' },
  BENIGN:        { bar: '#334155', glow: 'rgba(51,65,85,0.3)',    text: '#64748b' },
};

const CustomTooltip = ({ active, payload, label }: any) => {
  if (active && payload && payload.length) {
    const color = ATTACK_COLORS[label] || ATTACK_COLORS.BENIGN;
    return (
      <div style={{
        background: 'rgba(0,10,20,0.95)',
        border: `1px solid ${color.bar}`,
        borderRadius: '4px',
        padding: '8px 12px',
        boxShadow: `0 0 20px ${color.glow}`,
        fontFamily: 'monospace',
      }}>
        <p style={{ color: color.text, fontSize: '11px', fontWeight: 'bold', marginBottom: '2px' }}>{label}</p>
        <p style={{ color: '#ffffff', fontSize: '13px' }}>
          <span style={{ color: color.text }}>{payload[0].value}</span> events
        </p>
      </div>
    );
  }
  return null;
};

export default function AttackChart({ logs, totalLogs = 0 }: AttackChartProps) {
  const [mounted, setMounted] = React.useState(false);
  React.useEffect(() => {
    setMounted(true);
  }, []);

  const attackLogs = logs.filter(l => l.is_attack);

  // Count each attack type from real logs
  const data = useMemo(() => {
    const counts: Record<string, number> = {};
    attackLogs.forEach(l => {
      let key = l.label || 'Unknown';
      
      // Group unknown zero-days under 'Unknown'
      if (key.includes('Unknown')) key = 'Unknown';
      
      if (!(key in counts)) {
        counts[key] = 0;
      }
      counts[key] += 1;
    });
    return Object.entries(counts).map(([name, value]) => ({ name, value }));
  }, [logs]);

  const totalFlowsCount = totalLogs > 0 ? totalLogs : (logs.length || 1);
  const blockRate = totalFlowsCount > 0 ? ((attackLogs.length / totalFlowsCount) * 100).toFixed(1) : '0.0';
  
  const topThreat = useMemo(() => {
    if (attackLogs.length === 0) return 'NONE';
    const counts: Record<string, number> = {};
    attackLogs.forEach(l => {
      const key = l.label || 'Unknown';
      counts[key] = (counts[key] || 0) + 1;
    });
    return Object.entries(counts).sort((a, b) => b[1] - a[1])[0]?.[0] || 'NONE';
  }, [logs]);

  const topThreatColor = ATTACK_COLORS[topThreat]?.text || '#64748b';
  const avgRisk = attackLogs.length > 0
    ? (attackLogs.reduce((s, l) => s + l.risk_score, 0) / attackLogs.length).toFixed(0)
    : '0';

  const isEmpty = attackLogs.length === 0;

  if (!mounted) {
    return (
      <div style={{
        background: 'linear-gradient(180deg, rgba(0,10,20,0.97) 0%, rgba(0,5,15,0.99) 100%)',
        border: '1px solid rgba(0,242,255,0.12)',
        borderRadius: '8px',
        height: '100%',
        minHeight: '340px',
      }} />
    );
  }

  return (
    <div style={{
      background: 'linear-gradient(180deg, rgba(0,10,20,0.97) 0%, rgba(0,5,15,0.99) 100%)',
      border: '1px solid rgba(0,242,255,0.12)',
      borderRadius: '8px',
      overflow: 'hidden',
      height: '100%',
      minHeight: '340px',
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
        background: 'rgba(0,242,255,0.03)',
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
          <div style={{
            width: '6px', height: '6px', borderRadius: '50%',
            background: '#00f2ff',
            boxShadow: '0 0 8px #00f2ff',
            animation: logs.length > 0 ? 'pulse 1.5s infinite' : 'none',
          }} />
          <span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#00f2ff', letterSpacing: '0.15em', fontWeight: 'bold' }}>
            THREAT ANALYTICS
          </span>
        </div>
        <div style={{ display: 'flex', alignItems: 'center', gap: '6px' }}>
          <span style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(0,242,255,0.4)', letterSpacing: '0.1em' }}>
            {totalLogs} EVENTS LOGGED
          </span>
          <span className="material-symbols-outlined" style={{ fontSize: '14px', color: 'rgba(0,242,255,0.5)' }}>analytics</span>
        </div>
      </div>

      {/* Chart */}
      <div style={{ height: '170px', position: 'relative', padding: '16px 8px 0 8px' }}>
        {isEmpty ? (
          <div style={{
            display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center',
            height: '100%', gap: '8px',
          }}>
            <span className="material-symbols-outlined" style={{ fontSize: '36px', color: 'rgba(0,242,255,0.2)' }}>bar_chart</span>
            <p style={{ fontFamily: 'monospace', fontSize: '10px', color: 'rgba(0,242,255,0.3)', letterSpacing: '0.2em' }}>
              NO ATTACK DATA — START SIMULATION
            </p>
          </div>
        ) : (
          <ResponsiveContainer width="100%" height={150} minWidth={0}>
            <BarChart data={data} margin={{ top: 4, right: 8, left: -20, bottom: 0 }}>
              <CartesianGrid vertical={false} stroke="rgba(0,242,255,0.05)" />
              <XAxis
                dataKey="name"
                tick={{ fill: 'rgba(0,242,255,0.5)', fontSize: 9, fontFamily: 'monospace' }}
                axisLine={false}
                tickLine={false}
              />
              <YAxis
                tick={{ fill: 'rgba(255,255,255,0.2)', fontSize: 8, fontFamily: 'monospace' }}
                axisLine={false}
                tickLine={false}
              />
              <Tooltip content={<CustomTooltip />} cursor={{ fill: 'rgba(0,242,255,0.03)' }} />
              <Bar dataKey="value" radius={[3, 3, 0, 0]} maxBarSize={40}>
                {data.map((entry) => {
                  const c = ATTACK_COLORS[entry.name] || ATTACK_COLORS.BENIGN;
                  return (
                    <Cell
                      key={entry.name}
                      fill={c.glow}
                      stroke={c.bar}
                      strokeWidth={1.5}
                    />
                  );
                })}
              </Bar>
            </BarChart>
          </ResponsiveContainer>
        )}
      </div>

      {/* Divider */}
      <div style={{ margin: '4px 16px', height: '1px', background: 'linear-gradient(90deg, transparent, rgba(0,242,255,0.15), transparent)' }} />

      {/* Stats Row */}
      <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr 1fr', padding: '10px 12px 14px', gap: '8px' }}>
        <div style={{ textAlign: 'center' }}>
          <p style={{ fontFamily: 'monospace', fontSize: '20px', fontWeight: 'bold', color: '#ff7777', lineHeight: 1.1 }}>
            {attackLogs.length}
          </p>
          <p style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,119,119,0.6)', letterSpacing: '0.1em', marginTop: '2px' }}>
            ATTACKS
          </p>
        </div>
        <div style={{ textAlign: 'center', borderLeft: '1px solid rgba(0,242,255,0.08)', borderRight: '1px solid rgba(0,242,255,0.08)' }}>
          <p style={{ fontFamily: 'monospace', fontSize: '20px', fontWeight: 'bold', color: '#00f2ff', lineHeight: 1.1 }}>
            {blockRate}%
          </p>
          <p style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(0,242,255,0.5)', letterSpacing: '0.1em', marginTop: '2px' }}>
            ATTACK RATE
          </p>
        </div>
        <div style={{ textAlign: 'center' }}>
          <p style={{ fontFamily: 'monospace', fontSize: '20px', fontWeight: 'bold', lineHeight: 1.1, color: topThreatColor }}>
            {avgRisk}
          </p>
          <p style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.3)', letterSpacing: '0.1em', marginTop: '2px' }}>
            AVG RISK
          </p>
        </div>
      </div>

      {/* Top Threat Banner */}
      {!isEmpty && (
        <div style={{
          margin: '0 12px 12px',
          padding: '6px 10px',
          background: `linear-gradient(90deg, ${ATTACK_COLORS[topThreat]?.glow || 'rgba(0,242,255,0.05)'}, transparent)`,
          border: `1px solid ${ATTACK_COLORS[topThreat]?.bar || '#00f2ff'}33`,
          borderRadius: '3px',
          display: 'flex',
          justifyContent: 'space-between',
          alignItems: 'center',
        }}>
          <span style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(255,255,255,0.4)', letterSpacing: '0.15em' }}>
            TOP THREAT VECTOR
          </span>
          <span style={{ fontFamily: 'monospace', fontSize: '10px', fontWeight: 'bold', color: topThreatColor }}>
            {topThreat} ▲ {data[0]?.value || 0}x
          </span>
        </div>
      )}
    </div>
  );
}