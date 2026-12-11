// components/LiveLogFeed.tsx
'use client';

interface Log {
  ip: string;
  label: string;
  risk_score: number;
  is_attack: boolean;
  timestamp: string;
  agent_action?: { action: string };
  tx_hash?: string;
}

interface LiveLogFeedProps {
  logs: Log[];
}

export default function LiveLogFeed({ logs }: LiveLogFeedProps) {
  const downloadCSV = () => {
    if (logs.length === 0) {
      alert("No logs to export!");
      return;
    }
    const headers = ['Timestamp', 'IP Address', 'Attack Type', 'Risk Score', 'Severity', 'Action Taken', 'Blockchain Tx Hash'];
    const rows = logs.map(log => {
      let severity = 'LOW';
      if (log.risk_score > 70) severity = 'HIGH';
      else if (log.risk_score > 40) severity = 'MEDIUM';
      
      return [
        log.timestamp || new Date().toISOString(),
        log.ip,
        log.label,
        log.risk_score,
        severity,
        log.agent_action?.action || 'None',
        log.tx_hash || 'None'
      ];
    });
    
    const csvContent = [
      headers.join(','),
      ...rows.map(row => row.map(cell => `"${cell}"`).join(','))
    ].join('\n');
    
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.setAttribute('download', `cybershield_threat_logs_${new Date().toISOString().slice(0,10)}.csv`);
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
  };

  return (
    <div style={{
      background: '#0b1121',
      borderRadius: '12px',
      padding: '20px',
      border: '1px solid #1e293b',
      boxShadow: '0 4px 20px rgba(0, 0, 0, 0.5)'
    }}>
      <div style={{
        display: 'flex',
        justifyContent: 'space-between',
        alignItems: 'center',
        marginBottom: '16px'
      }}>
        <div style={{ display: 'flex', alignItems: 'center', gap: '15px' }}>
          <p style={{
            color: '#64748b',
            fontSize: '11px',
            margin: 0,
            textTransform: 'uppercase',
            letterSpacing: '1px'
          }}>
            Live Network Log Feed
          </p>
          <button 
            onClick={downloadCSV}
            style={{
              background: '#3b82f620',
              color: '#60a5fa',
              border: '1px solid #3b82f650',
              padding: '4px 8px',
              borderRadius: '4px',
              fontSize: '10px',
              cursor: 'pointer',
              fontWeight: 'bold',
              transition: 'all 0.2s'
            }}
            onMouseOver={(e) => e.currentTarget.style.background = '#3b82f640'}
            onMouseOut={(e) => e.currentTarget.style.background = '#3b82f620'}
          >
            ↓ EXPORT CSV
          </button>
        </div>
        <div style={{
          display: 'flex',
          alignItems: 'center',
          gap: '6px'
        }}>
          <div style={{
            width: '7px', height: '7px',
            borderRadius: '50%',
            background: '#22c55e',
            boxShadow: '0 0 6px #22c55e'
          }} />
          <span style={{ color: '#22c55e', fontSize: '11px' }}>LIVE</span>
        </div>
      </div>

      {/* Table Header */}
      <div style={{
        display: 'grid',
        gridTemplateColumns: 'minmax(110px, 1fr) minmax(100px, 1fr) 50px 70px 80px 80px 1fr',
        padding: '8px 12px',
        marginBottom: '4px',
        fontSize: '11px',
        color: '#475569',
        textTransform: 'uppercase',
        letterSpacing: '0.5px'
      }}>
        <span>IP Address</span>
        <span>Attack Type</span>
        <span>Risk</span>
        <span>Severity</span>
        <span>Action</span>
        <span>Chain</span>
        <span>Time</span>
      </div>

      {/* Log Rows */}
      <div style={{ maxHeight: '300px', overflowY: 'auto' }}>
        {logs.length === 0 && (
          <div style={{
            textAlign: 'center',
            color: '#475569',
            padding: '40px',
            fontSize: '13px'
          }}>
            Waiting for network traffic...
          </div>
        )}
        {logs.map((log, i) => {
          const color = log.is_attack ? '#ef4444' : '#22c55e';
          const action = log.agent_action?.action || '—';

          let severityBadgeColor = '#22c55e'; // LOW
          let severityBadgeBg = '#22c55e20';
          let severityLabel = 'LOW';
          if (log.risk_score > 70) {
            severityBadgeColor = '#ef4444'; // HIGH
            severityBadgeBg = '#ef444420';
            severityLabel = 'HIGH';
          } else if (log.risk_score > 40) {
            severityBadgeColor = '#eab308'; // MEDIUM
            severityBadgeBg = '#eab30820';
            severityLabel = 'MED';
          }

          return (
            <div key={i} style={{
              display: 'grid',
              gridTemplateColumns: 'minmax(110px, 1fr) minmax(100px, 1fr) 50px 70px 80px 80px 1fr',
              padding: '10px 12px',
              marginBottom: '5px',
              borderRadius: '8px',
              background: log.is_attack ? '#ef44440a' : '#22c55e05',
              borderLeft: `3px solid ${color}`,
              fontSize: '12px',
              fontFamily: 'monospace',
              alignItems: 'center',
              boxShadow: 'inset 0 0 10px rgba(0,0,0,0.2)'
            }}>
              <span style={{ color: '#94a3b8' }}>{log.ip}</span>
              <span style={{ color: color, fontWeight: 600 }}>{log.label}</span>
              <span style={{ color }}>
                {log.risk_score}
              </span>
              <span>
                <span style={{
                  color: severityBadgeColor,
                  backgroundColor: severityBadgeBg,
                  padding: '2px 6px',
                  borderRadius: '4px',
                  fontSize: '10px',
                  fontWeight: 'bold',
                  border: `1px solid ${severityBadgeColor}50`
                }}>
                  {severityLabel}
                </span>
              </span>
              <span style={{
                color: action === 'BLOCK_IP' ? '#ef4444'
                  : action === 'SEND_ALERT' ? '#eab308'
                    : '#64748b',
                fontSize: '11px',
                fontWeight: action !== '—' ? 600 : 400
              }}>
                {action}
              </span>
              <span style={{ fontSize: '11px' }}>
                {log.tx_hash ? (
                  <span style={{
                    background: '#8b5cf620',
                    color: '#a78bfa',
                    padding: '2px 6px',
                    borderRadius: '4px',
                    border: '1px solid #8b5cf640'
                  }} title={log.tx_hash}>
                    Verified
                  </span>
                ) : '—'}
              </span>
              <span style={{ color: '#475569' }}>
                {log.timestamp?.slice(11, 19) || '—'}
              </span>
            </div>
          );
        })}
      </div>
    </div>
  );
}