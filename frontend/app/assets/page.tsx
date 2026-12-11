'use client';

import React, { useEffect, useState } from 'react';
import AppShell from '@/components/AppShell';
import { api } from '@/lib/api';
import { AssetItem, extractErrorMessage } from '@/lib/types';

const CRIT_BADGES: Record<string, string> = {
  critical: 'bg-red-500/20 text-red-300 border-red-500/40',
  high: 'bg-amber-500/20 text-amber-300 border-amber-500/40',
  medium: 'bg-cyan-500/15 text-cyan-300 border-cyan-500/35',
  low: 'bg-slate-500/20 text-slate-300 border-slate-500/35',
};

export default function AssetsPage() {
  const [assets, setAssets] = useState<AssetItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [form, setForm] = useState({
    hostname: '',
    ip_address: '',
    owner: '',
    location: '',
    criticality: 'medium',
  });
  const [saving, setSaving] = useState(false);

  const loadAssets = async () => {
    setError(null);
    try {
      const res = await api.getAssets();
      setAssets(res.assets || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load assets'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAssets();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      await api.createAsset(form);
      setForm({ hostname: '', ip_address: '', owner: '', location: '', criticality: 'medium' });
      await loadAssets();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to register asset'));
    } finally {
      setSaving(false);
    }
  };

  const handleChangeCriticality = async (id: number, criticality: string) => {
    try {
      await api.updateAsset(id, { criticality });
      await loadAssets();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to update asset criticality'));
    }
  };

  return (
    <AppShell
      title="Asset Inventory"
      subtitle="Device criticality directly weighs into incident priority scoring alongside detector evidence"
      onDemoSeeded={loadAssets}
    >
      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
          {error}
        </div>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <div className="lg:col-span-2 glass-panel rounded-lg overflow-hidden border border-cyan-500/15">
          <div className="p-4 border-b border-white/10 flex justify-between items-center">
            <h2 className="font-mono text-xs uppercase tracking-wider text-[#00f2ff]">
              Managed Devices ({assets.length})
            </h2>
          </div>

          {loading ? (
            <div className="p-10 text-center font-mono text-xs text-cyan-300">Loading asset inventory...</div>
          ) : assets.length === 0 ? (
            <div className="p-10 text-center font-mono text-xs text-slate-400">
              No assets registered yet. Add a device on the right or click &quot;Seed College Lab Demo&quot; above.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead className="bg-white/5 text-slate-400 text-[10px] uppercase">
                  <tr>
                    <th className="p-3">Device</th>
                    <th className="p-3">IP Address</th>
                    <th className="p-3">Owner</th>
                    <th className="p-3">Location</th>
                    <th className="p-3">Criticality</th>
                    <th className="p-3">Open Incidents</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-white/10">
                  {assets.map((a) => (
                    <tr key={a.id} className="hover:bg-white/[0.03]">
                      <td className="p-3 font-bold text-white">
                        {a.hostname}
                        {a.is_demo && (
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-300 text-[9px]">
                            DEMO
                          </span>
                        )}
                      </td>
                      <td className="p-3 text-cyan-300">{a.ip_address}</td>
                      <td className="p-3 text-slate-300">{a.owner}</td>
                      <td className="p-3 text-slate-400">{a.location}</td>
                      <td className="p-3">
                        <select
                          value={a.criticality}
                          onChange={(e) => handleChangeCriticality(a.id, e.target.value)}
                          className={`px-2 py-1 rounded border text-[11px] uppercase bg-black/50 ${
                            CRIT_BADGES[a.criticality] || CRIT_BADGES.medium
                          }`}
                        >
                          <option value="low">low</option>
                          <option value="medium">medium</option>
                          <option value="high">high</option>
                          <option value="critical">critical</option>
                        </select>
                      </td>
                      <td className="p-3 text-amber-300">{a.open_incident_count ?? 0}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <div className="glass-panel rounded-lg p-5 border border-cyan-500/15">
          <h2 className="font-mono text-xs uppercase tracking-wider text-[#00f2ff] mb-4">Register Asset</h2>
          <form onSubmit={handleCreate} className="space-y-3 font-mono text-xs">
            <input
              required
              placeholder="Hostname (e.g. Lab-PC-14)"
              value={form.hostname}
              onChange={(e) => setForm({ ...form, hostname: e.target.value })}
              className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
            />
            <input
              required
              placeholder="IP Address (e.g. 10.20.4.14)"
              value={form.ip_address}
              onChange={(e) => setForm({ ...form, ip_address: e.target.value })}
              className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
            />
            <input
              required
              placeholder="Owner (e.g. CS Teaching Lab)"
              value={form.owner}
              onChange={(e) => setForm({ ...form, owner: e.target.value })}
              className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
            />
            <input
              required
              placeholder="Location (e.g. Engineering Hall 204)"
              value={form.location}
              onChange={(e) => setForm({ ...form, location: e.target.value })}
              className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
            />
            <select
              value={form.criticality}
              onChange={(e) => setForm({ ...form, criticality: e.target.value })}
              className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
            >
              <option value="low">Low Criticality (+5 priority pts)</option>
              <option value="medium">Medium Criticality (+15 priority pts)</option>
              <option value="high">High Criticality (+25 priority pts)</option>
              <option value="critical">Critical Asset (+35 priority pts)</option>
            </select>
            <button
              type="submit"
              disabled={saving}
              className="w-full py-2 rounded bg-[#00f2ff] text-black font-bold hover:opacity-90 disabled:opacity-50"
            >
              {saving ? 'Saving...' : 'Add Asset'}
            </button>
          </form>
        </div>
      </div>
    </AppShell>
  );
}
