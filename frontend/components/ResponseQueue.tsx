'use client';

import { useMemo, useState } from 'react';
import { api } from '@/lib/api';

type Recommendation = {
  ip: string;
  label: string;
  risk_score: number;
  confidence?: number;
  timestamp: string;
  agent_action?: { action: string; status?: string };
};

export default function ResponseQueue({ logs, onApproved }: { logs: Recommendation[]; onApproved: () => void }) {
  const [message, setMessage] = useState('');
  const [approvingIp, setApprovingIp] = useState<string | null>(null);
  const recommendations = useMemo(() => {
    const seen = new Set<string>();
    return logs.filter(log => {
      const isRecommendation = log.agent_action?.action === 'RECOMMEND_BLOCK';
      if (!isRecommendation || seen.has(log.ip)) return false;
      seen.add(log.ip);
      return true;
    }).slice(0, 5);
  }, [logs]);

  const approve = async (ip: string) => {
    setApprovingIp(ip);
    setMessage('');
    try {
      const result = await api.blockIP(ip, 30);
      setMessage(result.status);
      onApproved();
    } catch {
      setMessage('Could not approve this quarantine. Protected addresses cannot be blocked.');
    } finally {
      setApprovingIp(null);
    }
  };

  return (
    <div className="glass-panel rounded-lg flex flex-col overflow-hidden h-full">
      <div className="p-4 border-b border-outline-variant/20 bg-surface-container-lowest">
        <p className="font-label-caps text-xs text-amber-400">Analyst Review Queue</p>
        <p className="font-data-terminal text-[9px] text-on-surface-variant mt-1">Recommendations require approval · 30 min quarantine</p>
      </div>
      <div className="flex-1 overflow-y-auto p-3 space-y-2">
        {recommendations.length === 0 ? (
          <p className="font-data-terminal text-[11px] text-on-surface-variant/60 text-center pt-8">No pending block recommendations</p>
        ) : recommendations.map(log => (
          <div key={log.ip} className="border border-amber-400/20 bg-amber-400/[0.03] rounded p-3">
            <p className="font-data-terminal text-[11px] text-primary-container font-bold truncate">{log.ip}</p>
            <p className="font-data-terminal text-[9px] text-on-surface-variant mt-1 truncate">{log.label}</p>
            <div className="flex items-center justify-between mt-3">
              <span className="font-data-terminal text-[10px] text-amber-400">RISK {log.risk_score}/100</span>
              <button
                onClick={() => approve(log.ip)}
                disabled={approvingIp === log.ip}
                className="px-2 py-1 text-[9px] font-label-caps border border-amber-400/50 text-amber-300 hover:bg-amber-400 hover:text-black disabled:opacity-50"
              >
                {approvingIp === log.ip ? 'APPROVING…' : 'APPROVE'}
              </button>
            </div>
          </div>
        ))}
      </div>
      {message && <p className="p-3 border-t border-outline-variant/20 font-data-terminal text-[9px] text-primary-container">{message}</p>}
    </div>
  );
}
