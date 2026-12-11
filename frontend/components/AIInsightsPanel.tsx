'use client';
import React, { useEffect, useRef } from 'react';

// ─── Types ────────────────────────────────────────────────────────────────────
export interface InsightLog {
  id: string;
  label: string;
  risk_score: number;
  severity: string;
  confidence: number;
  is_attack: boolean;
  ip: string;
  timestamp: string;
  explanation?: string[];
  suggested_action?: string[];
}

// ─── Confidence Meter ─────────────────────────────────────────────────────────
function ConfidenceMeter({ confidence, color }: { confidence: number; color: string }) {
  const pct = Math.round(confidence * 100);
  return (
    <div>
      <div style={{ display: 'flex', justifyContent: 'space-between', marginBottom: '4px' }}>
        <span style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.35)', letterSpacing: '0.12em' }}>AI CONFIDENCE</span>
        <span style={{ fontFamily: 'monospace', fontSize: '11px', fontWeight: 'bold', color }}>{pct}%</span>
      </div>
      <div style={{ height: '4px', background: 'rgba(255,255,255,0.06)', borderRadius: '2px', overflow: 'hidden' }}>
        <div style={{
          height: '100%', width: `${pct}%`,
          background: `linear-gradient(90deg, ${color}88, ${color})`,
          boxShadow: `0 0 8px ${color}`,
          borderRadius: '2px',
          transition: 'width 0.8s ease',
        }} />
      </div>
    </div>
  );
}

// ─── Suggested Actions ────────────────────────────────────────────────────────
function SuggestedActions({ actions, color }: { actions: string[]; color: string }) {
  const icons: Record<string, string> = {
    'Block': 'block', 'Enable': 'toggle_on', 'Monitor': 'visibility',
    'Alert': 'notifications', 'Isolate': 'lan', 'Review': 'manage_search',
    'Rotate': 'sync', 'Escalate': 'report', 'Activate': 'bolt',
    'Log': 'article', 'Update': 'update', 'Sanitise': 'cleaning_services',
    'Enforce': 'policy', 'Initiate': 'play_circle', 'No': 'check_circle',
  };
  const getIcon = (action: string) => {
    for (const [k, v] of Object.entries(icons)) if (action.startsWith(k)) return v;
    return 'arrow_forward';
  };
  return (
    <div>
      <div style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.35)', letterSpacing: '0.12em', marginBottom: '6px' }}>RECOMMENDED ACTIONS</div>
      <div style={{ display: 'flex', flexDirection: 'column', gap: '4px' }}>
        {actions.map((a, i) => (
          <div key={i} style={{ display: 'flex', alignItems: 'flex-start', gap: '6px', padding: '5px 8px', background: `${color}0d`, border: `1px solid ${color}22`, borderRadius: '3px' }}>
            <span className="material-symbols-outlined" style={{ fontSize: '12px', color, flexShrink: 0, marginTop: '1px' }}>{getIcon(a)}</span>
            <span style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(255,255,255,0.7)', lineHeight: '1.4' }}>{a}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

// ─── Threat Reason Card ───────────────────────────────────────────────────────
function ThreatReasonCard({ log, index }: { log: InsightLog; index: number }) {
  const sevColor = log.severity === 'HIGH' ? '#ff4444' : log.severity === 'MEDIUM' ? '#ff9900' : '#22c55e';
  const defaultExplanations = log.is_attack ? [
    `${log.label} traffic pattern detected by AI model`,
    'Statistical deviation from baseline observed',
    'Flow features exceeded anomaly thresholds',
  ] : ['Traffic matches normal baseline behaviour'];
  const defaultActions = log.is_attack ? ['Monitor source IP for further activity', 'Review system logs', 'Update threat signatures'] : ['No action required'];

  const reasons = Array.isArray(log.explanation) 
    ? log.explanation 
    : (typeof log.explanation === 'string' && log.explanation ? [log.explanation] : defaultExplanations);

  const actions = Array.isArray(log.suggested_action)
    ? log.suggested_action
    : (typeof log.suggested_action === 'string' && log.suggested_action ? [log.suggested_action] : defaultActions);

  return (
    <div
      style={{
        background: 'rgba(0,8,18,0.8)',
        border: `1px solid ${sevColor}22`,
        borderLeft: `3px solid ${sevColor}`,
        borderRadius: '4px',
        padding: '12px',
        marginBottom: '10px',
        animation: 'slideIn 0.4s ease',
        animationDelay: `${index * 0.05}s`,
        animationFillMode: 'both',
      }}
    >
      {/* Header Row */}
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'flex-start', marginBottom: '8px' }}>
        <div>
          <div style={{ display: 'flex', alignItems: 'center', gap: '6px', marginBottom: '2px' }}>
            <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: sevColor, boxShadow: `0 0 6px ${sevColor}`, flexShrink: 0 }} />
            <span style={{ fontFamily: 'monospace', fontSize: '11px', fontWeight: 'bold', color: sevColor }}>{log.label}</span>
          </div>
          <div style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(255,255,255,0.35)', paddingLeft: '12px' }}>
            {log.ip} · {new Date(log.timestamp).toLocaleTimeString()}
          </div>
        </div>
        <div style={{ textAlign: 'right' }}>
          <div style={{ fontFamily: 'monospace', fontSize: '16px', fontWeight: 'bold', color: sevColor, lineHeight: 1 }}>{log.risk_score}</div>
          <div style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.3)' }}>RISK</div>
        </div>
      </div>

      {/* Confidence Meter */}
      <div style={{ marginBottom: '10px' }}>
        <ConfidenceMeter confidence={log.confidence} color={sevColor} />
      </div>

      {/* AI Reasoning */}
      <div style={{ marginBottom: '10px' }}>
        <div style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.35)', letterSpacing: '0.12em', marginBottom: '5px' }}>AI REASONING</div>
        <div style={{ display: 'flex', flexDirection: 'column', gap: '3px' }}>
          {reasons.slice(0, 3).map((r, i) => (
            <div key={i} style={{ display: 'flex', gap: '6px', alignItems: 'flex-start' }}>
              <span style={{ color: sevColor, fontSize: '9px', marginTop: '1px', flexShrink: 0 }}>▸</span>
              <span style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(255,255,255,0.65)', lineHeight: '1.4' }}>{r}</span>
            </div>
          ))}
        </div>
      </div>

      {/* Suggested Actions */}
      <SuggestedActions actions={actions.slice(0, 2)} color={sevColor} />
    </div>
  );
}

// ─── Main Panel ───────────────────────────────────────────────────────────────
interface Props { logs: InsightLog[] }

export default function AIInsightsPanel({ logs }: Props) {
  const scrollRef = useRef<HTMLDivElement>(null);

  // Only show attack logs, most recent first
  const attackLogs = [...logs].filter(l => l.is_attack).reverse().slice(0, 20);

  // Auto-scroll to top when new log arrives
  useEffect(() => {
    if (scrollRef.current) scrollRef.current.scrollTop = 0;
  }, [logs.length]);

  const highCount   = attackLogs.filter(l => l.severity === 'HIGH').length;
  const medCount    = attackLogs.filter(l => l.severity === 'MEDIUM').length;
  const avgConf     = attackLogs.length > 0 ? Math.round(attackLogs.reduce((s, l) => s + l.confidence * 100, 0) / attackLogs.length) : 0;

  return (
    <div style={{
      background: 'linear-gradient(180deg, rgba(0,10,20,0.97) 0%, rgba(0,5,15,0.99) 100%)',
      border: '1px solid rgba(168,85,247,0.18)',
      borderRadius: '8px',
      overflow: 'hidden',
      height: '100%',
      display: 'flex',
      flexDirection: 'column',
      boxShadow: '0 0 30px rgba(168,85,247,0.05)',
    }}>
      <style>{`
        @keyframes slideIn {
          from { opacity: 0; transform: translateY(-8px); }
          to   { opacity: 1; transform: translateY(0); }
        }
      `}</style>

      {/* Header */}
      <div style={{
        padding: '12px 14px',
        borderBottom: '1px solid rgba(168,85,247,0.12)',
        background: 'rgba(168,85,247,0.04)',
        flexShrink: 0,
      }}>
        <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', marginBottom: '8px' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: '7px' }}>
            <div style={{ width: '6px', height: '6px', borderRadius: '50%', background: '#a855f7', boxShadow: '0 0 8px #a855f7', animation: 'pulse 1.5s infinite' }} />
            <span style={{ fontFamily: 'monospace', fontSize: '11px', color: '#a855f7', letterSpacing: '0.15em', fontWeight: 'bold' }}>AI THREAT INTELLIGENCE</span>
          </div>
          <span style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(168,85,247,0.5)' }}>XAI v1.0</span>
        </div>

        {/* Summary pills */}
        <div style={{ display: 'flex', gap: '6px' }}>
          {[
            { label: `${highCount} HIGH`, color: '#ff4444' },
            { label: `${medCount} MEDIUM`, color: '#ff9900' },
            { label: `${avgConf}% AVG CONF`, color: '#a855f7' },
          ].map(p => (
            <div key={p.label} style={{
              padding: '2px 7px',
              background: `${p.color}11`,
              border: `1px solid ${p.color}33`,
              borderRadius: '3px',
              fontFamily: 'monospace', fontSize: '8px', color: p.color,
            }}>{p.label}</div>
          ))}
        </div>
      </div>

      {/* Feed */}
      <div ref={scrollRef} style={{ flex: 1, overflowY: 'auto', padding: '10px 12px' }}>
        {attackLogs.length === 0 ? (
          <div style={{ display: 'flex', flexDirection: 'column', alignItems: 'center', justifyContent: 'center', height: '100%', gap: '10px' }}>
            <span className="material-symbols-outlined" style={{ fontSize: '36px', color: 'rgba(168,85,247,0.2)' }}>psychology</span>
            <span style={{ fontFamily: 'monospace', fontSize: '10px', color: 'rgba(168,85,247,0.35)', letterSpacing: '0.15em' }}>
              AWAITING THREAT EVENTS...
            </span>
            <span style={{ fontFamily: 'monospace', fontSize: '8px', color: 'rgba(255,255,255,0.2)' }}>
              Start the simulation to see AI explanations
            </span>
          </div>
        ) : (
          attackLogs.map((log, i) => (
            <ThreatReasonCard key={log.id || log.timestamp} log={log} index={i} />
          ))
        )}
      </div>

      {/* Footer */}
      <div style={{
        padding: '7px 14px',
        borderTop: '1px solid rgba(168,85,247,0.08)',
        background: 'rgba(168,85,247,0.02)',
        flexShrink: 0,
      }}>
        <p style={{ fontFamily: 'monospace', fontSize: '9px', color: 'rgba(168,85,247,0.4)' }}>
          <span style={{ color: '#a855f7' }}>ai:~$</span>{' '}
          {attackLogs.length > 0
            ? `${attackLogs.length} threats analysed · Random Forest XAI active`
            : 'XAI engine standby · waiting for traffic'}
        </p>
      </div>
    </div>
  );
}
