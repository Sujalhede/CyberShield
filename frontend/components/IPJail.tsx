// components/IPJail.tsx
'use client';
import { useState, useEffect, useCallback } from 'react';
import { api } from '@/lib/api';

interface JailIP {
  ip: string;
  reason: string;
  expires_at?: string | null;
  is_simulated?: boolean;
  enforcement_label?: string;
}

export default function IPJail() {
  const [jail, setJail] = useState<JailIP[]>([]);
  const [enforcementEnabled, setEnforcementEnabled] = useState(false);

  const fetchJail = useCallback(async () => {
    try {
      const data = await api.getJail();
      setJail(data.jail || []);
      setEnforcementEnabled(Boolean(data.enforcement_enabled));
    } catch (e) {
      console.error(e);
    }
  }, []);

  useEffect(() => {
    const t = setTimeout(() => {
      void fetchJail();
    }, 0);
    const interval = setInterval(() => {
      void fetchJail();
    }, 4000);
    return () => {
      clearTimeout(t);
      clearInterval(interval);
    };
  }, [fetchJail]);

  const handleUnban = async (ip: string) => {
    try {
      await api.unblockIP(ip);
      await fetchJail();
    } catch {
      console.error('Failed to release IP');
    }
  };

  return (
    <div className="glass-panel rounded-lg flex flex-col overflow-hidden h-full">
      <div className="p-4 border-b border-outline-variant/20 flex justify-between items-center bg-surface-container-lowest">
        <div>
          <h3 className="font-label-caps text-xs text-primary-container">Simulated IP Jail</h3>
          <p className="font-data-terminal text-[9px] text-amber-300/80 mt-0.5">
            {enforcementEnabled ? 'Host Enforcement Enabled' : 'SIMULATED_ONLY — Host firewall unchanged'}
          </p>
        </div>
        <button onClick={fetchJail} className="text-[10px] text-primary-container hover:underline font-mono">
          Refresh
        </button>
      </div>
      <div className="flex-1 overflow-y-auto scrollbar-thin scrollbar-thumb-primary-container/20">
        <table className="w-full font-data-terminal text-[11px]">
          <thead className="bg-surface-container-low text-on-surface-variant sticky top-0">
            <tr>
              <th className="text-left p-3">Address</th>
              <th className="text-left p-3">Mode / Reason</th>
              <th className="text-right p-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-outline-variant/10">
            {jail.length === 0 ? (
              <tr>
                <td colSpan={3} className="p-10 text-center opacity-50 italic">
                  No active simulated quarantines
                </td>
              </tr>
            ) : (
              jail.map((item, i) => (
                <tr key={i} className="hover:bg-white/5 transition-colors">
                  <td className="p-3 text-primary-container font-bold">{item.ip}</td>
                  <td className="p-3 text-secondary text-[10px]">
                    <span className="inline-block px-1.5 py-0.5 mr-1.5 rounded bg-amber-500/15 text-amber-300 text-[9px]">
                      {item.is_simulated !== false ? 'SIMULATED' : 'ENFORCED'}
                    </span>
                    {item.reason}
                    {item.expires_at ? ` · expires ${new Date(item.expires_at).toLocaleTimeString()}` : ''}
                  </td>
                  <td className="p-3 text-right">
                    <button
                      onClick={() => handleUnban(item.ip)}
                      className="px-2 py-1 bg-primary-container/10 text-primary-container hover:bg-primary-container hover:text-black transition-colors"
                    >
                      Release
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
