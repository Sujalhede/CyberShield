// components/ActionPanel.tsx
'use client';
import { useState } from 'react';
import { api } from '@/lib/api';

export default function ActionPanel() {
  const [ip, setIp]           = useState('');
  const [message, setMessage] = useState('');
  const [loading, setLoading] = useState(false);

  const handleAction = async (action: 'block' | 'unblock') => {
    if (!ip.trim()) {
      setMessage('⚠️ Please enter an IP address');
      return;
    }
    setLoading(true);
    try {
      const res = await (action === 'block'
        ? api.blockIP(ip)
        : api.unblockIP(ip));
      setMessage(`✅ ${res.status}`);
      setIp('');
    } catch (err) {
      setMessage('❌ Action failed. Is the API running?');
    }
    setLoading(false);
    setTimeout(() => setMessage(''), 3000);
  };

  return (
    <div style={{
      background: '#111827',
      borderRadius: '10px',
      padding: '20px',
      border: '1px solid #1e293b'
    }}>
      <p style={{
        color: '#64748b',
        fontSize: '11px',
        marginBottom: '16px',
        textTransform: 'uppercase',
        letterSpacing: '1px'
      }}>
        Manual Action Panel
      </p>

      {/* IP Input */}
      <input
        type="text"
        value={ip}
        onChange={e => setIp(e.target.value)}
        placeholder="Enter IP address..."
        style={{
          width: '100%',
          padding: '10px 12px',
          background: '#0f172a',
          border: '1px solid #1e293b',
          borderRadius: '8px',
          color: '#e2e8f0',
          fontSize: '13px',
          fontFamily: 'monospace',
          marginBottom: '12px',
          boxSizing: 'border-box',
          outline: 'none'
        }}
      />

      {/* Buttons */}
      <div style={{ display: 'flex', gap: '8px', marginBottom: '12px' }}>
        <button
          onClick={() => handleAction('block')}
          disabled={loading}
          style={{
            flex: 1,
            padding: '10px',
            background: '#ef444422',
            border: '1px solid #ef444444',
            borderRadius: '8px',
            color: '#ef4444',
            fontSize: '13px',
            fontWeight: 600,
            cursor: 'pointer',
            transition: 'all 0.2s'
          }}
        >
          🚫 Block IP
        </button>
        <button
          onClick={() => handleAction('unblock')}
          disabled={loading}
          style={{
            flex: 1,
            padding: '10px',
            background: '#22c55e22',
            border: '1px solid #22c55e44',
            borderRadius: '8px',
            color: '#22c55e',
            fontSize: '13px',
            fontWeight: 600,
            cursor: 'pointer',
            transition: 'all 0.2s'
          }}
        >
          ✅ Unblock IP
        </button>
      </div>

      {/* Message */}
      {message && (
        <div style={{
          padding: '10px 12px',
          background: '#0f172a',
          border: '1px solid #1e293b',
          borderRadius: '8px',
          color: '#94a3b8',
          fontSize: '12px',
          fontFamily: 'monospace'
        }}>
          {message}
        </div>
      )}

      {/* Quick Actions */}
      <div style={{ marginTop: '16px' }}>
        <p style={{
          color: '#475569',
          fontSize: '11px',
          marginBottom: '8px',
          textTransform: 'uppercase'
        }}>
          Quick Block
        </p>
        {['192.168.1.10', '10.0.0.23', '203.0.113.42'].map(quickIp => (
          <div
            key={quickIp}
            onClick={() => setIp(quickIp)}
            style={{
              padding: '6px 10px',
              marginBottom: '4px',
              background: '#0f172a',
              borderRadius: '6px',
              color: '#64748b',
              fontSize: '12px',
              fontFamily: 'monospace',
              cursor: 'pointer',
              border: '1px solid #1e293b'
            }}
          >
            {quickIp}
          </div>
        ))}
      </div>
    </div>
  );
}