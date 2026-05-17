// components/ControlPanel.tsx
'use client';
import { useState, useEffect } from 'react';
import { api } from '@/lib/api';

export default function ControlPanel() {
  const [isRunning, setIsRunning] = useState(false);
  const [speed, setSpeed] = useState(1.0);
  const [sendingEmail, setSendingEmail] = useState(false);

  useEffect(() => {
    const fetchStatus = async () => {
      try {
        const status = await api.getSimStatus();
        setIsRunning(status.is_running);
        setSpeed(status.speed_multiplier);
      } catch (e) {
        console.error("Failed fetching sim status", e);
      }
    };
    fetchStatus();
    const interval = setInterval(fetchStatus, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleStart = async () => {
    await api.startSim();
    setIsRunning(true);
  };

  const handleStop = async () => {
    await api.stopSim();
    setIsRunning(false);
  };

  const handleSpeedChange = async (newSpeed: number) => {
    setSpeed(newSpeed);
    await api.setSimSpeed(newSpeed);
  };

  const handleDispatch = async () => {
    setSendingEmail(true);
    try {
      await api.sendSummaryReport();
      alert("✅ Report compiled & securely dispatched to your email!");
    } catch (e) {
      alert("❌ Failed to send report. Check .env credentials.");
    }
    setSendingEmail(false);
  };

  return (
    <div style={{
      background: 'rgba(30, 41, 59, 0.4)',
      backdropFilter: 'blur(10px)',
      border: '1px solid rgba(255, 255, 255, 0.05)',
      borderRadius: '12px',
      padding: '20px',
      color: 'white',
      display: 'flex',
      flexDirection: 'column',
      gap: '16px'
    }}>
      <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
        <h3 style={{ margin: 0, fontSize: '15px', fontWeight: 600, color: '#e2e8f0' }}>🕹️ Simulator Controls</h3>
        <span style={{
          fontSize: '11px',
          padding: '4px 8px',
          borderRadius: '12px',
          fontWeight: 'bold',
          background: isRunning ? 'rgba(34, 197, 94, 0.2)' : 'rgba(239, 68, 68, 0.2)',
          color: isRunning ? '#22c55e' : '#ef4444'
        }}>
          {isRunning ? 'LIVE' : 'OFFLINE'}
        </span>
      </div>

      <div style={{ display: 'flex', gap: '8px' }}>
        <button
          onClick={handleStart}
          disabled={isRunning}
          style={{
            flex: 1,
            padding: '10px',
            borderRadius: '6px',
            background: isRunning ? '#334155' : 'linear-gradient(135deg, #10b981 0%, #059669 100%)',
            color: isRunning ? '#94a3b8' : 'white',
            border: 'none',
            fontWeight: 600,
            cursor: isRunning ? 'not-allowed' : 'pointer',
            transition: 'background 0.2s'
          }}
        >
          ▶ Start
        </button>
        <button
          onClick={handleStop}
          disabled={!isRunning}
          style={{
            flex: 1,
            padding: '10px',
            borderRadius: '6px',
            background: !isRunning ? '#334155' : 'linear-gradient(135deg, #ef4444 0%, #dc2626 100%)',
            color: !isRunning ? '#94a3b8' : 'white',
            border: 'none',
            fontWeight: 600,
            cursor: !isRunning ? 'not-allowed' : 'pointer',
            transition: 'background 0.2s'
          }}
        >
          ⏸ Stop
        </button>
      </div>

      <div>
        <div style={{ display: 'flex', justifyContent: 'space-between', fontSize: '12px', color: '#94a3b8', marginBottom: '8px' }}>
          <span>Traffic Speed</span>
          <span>{speed.toFixed(1)}x</span>
        </div>
        <input
          type="range"
          min="0.5"
          max="5.0"
          step="0.5"
          value={speed}
          onChange={(e) => handleSpeedChange(parseFloat(e.target.value))}
          style={{ width: '100%', cursor: 'pointer' }}
        />
      </div>

      <button
        onClick={handleDispatch}
        disabled={sendingEmail}
        style={{
          width: '100%',
          padding: '10px',
          borderRadius: '6px',
          background: 'rgba(96, 165, 250, 0.15)',
          border: '1px solid rgba(96, 165, 250, 0.4)',
          color: '#60a5fa',
          fontWeight: 600,
          cursor: sendingEmail ? 'wait' : 'pointer',
          marginTop: '8px'
        }}
      >
        {sendingEmail ? '📧 Sending...' : '📧 Dispatch Summary Report'}
      </button>

    </div>
  );
}
