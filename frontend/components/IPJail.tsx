// components/IPJail.tsx
'use client';
import { useState, useEffect } from 'react';
import { api } from '@/lib/api';

interface JailIP {
  ip: string;
  reason: string;
  expires_at?: string | null;
}

export default function IPJail() {
  const [jail, setJail] = useState<JailIP[]>([]);

  const fetchJail = async () => {
    try {
      const data = await api.getJail();
      setJail(data.jail || []);
    } catch (e) {
      console.error(e);
    }
  };

  useEffect(() => {
    fetchJail();
    const interval = setInterval(fetchJail, 3000);
    return () => clearInterval(interval);
  }, []);

  const handleUnban = async (ip: string) => {
    try {
      await api.unblockIP(ip);
      await fetchJail(); 
    } catch (e) {
      console.error("Failed to unban IP");
    }
  };

  return (
    <div className="glass-panel rounded-lg flex flex-col overflow-hidden h-full">
      <div className="p-4 border-b border-outline-variant/20 flex justify-between items-center bg-surface-container-lowest">
        <h3 className="font-label-caps text-xs text-primary-container">IP Jail</h3>
        <button 
          onClick={() => setJail([])} 
          className="text-[10px] text-primary-container hover:underline"
        >
          Clear All
        </button>
      </div>
      <div className="flex-1 overflow-y-auto scrollbar-thin scrollbar-thumb-primary-container/20">
        <table className="w-full font-data-terminal text-[11px]">
          <thead className="bg-surface-container-low text-on-surface-variant sticky top-0">
            <tr>
              <th className="text-left p-3">Address</th>
              <th className="text-left p-3">Reason</th>
              <th className="text-right p-3">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-outline-variant/10">
            {jail.length === 0 ? (
              <tr>
                <td colSpan={3} className="p-10 text-center opacity-50 italic">
                  No active quarantines
                </td>
              </tr>
            ) : (
              jail.map((item, i) => (
                <tr key={i} className="hover:bg-white/5 transition-colors">
                  <td className="p-3 text-primary-container font-bold">{item.ip}</td>
                  <td className="p-3 text-secondary uppercase text-[10px]">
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
