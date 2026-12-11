'use client';

import React, { useEffect, useState } from 'react';
import AppShell from '@/components/AppShell';
import StatCard from '@/components/StatCard';
import { api } from '@/lib/api';
import { DetectorHealthResponse, extractErrorMessage } from '@/lib/types';

export default function DetectorHealthPage() {
  const [health, setHealth] = useState<DetectorHealthResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [switching, setSwitching] = useState(false);

  const loadHealth = async () => {
    setError(null);
    try {
      const res = await api.getDetectorHealth();
      setHealth(res);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load detector health'));
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadHealth();
  }, []);

  const handleSwitch = async (detectorName: string) => {
    setSwitching(true);
    setError(null);
    try {
      await api.switchActiveDetector(detectorName);
      await loadHealth();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Could not switch detector'));
    } finally {
      setSwitching(false);
    }
  };

  return (
    <AppShell
      title="Detector Health & Diagnostics"
      subtitle="Model version, inference latency, missing-feature rates, failed predictions, and reference-window distribution drift"
    >
      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-12 text-center font-mono text-xs text-cyan-300">Checking detector telemetry...</div>
      ) : !health ? (
        <div className="p-12 text-center font-mono text-xs text-red-300">Detector telemetry unavailable.</div>
      ) : (
        <div className="space-y-6">
          {/* Incomplete Evidence / Unavailable Warnings */}
          {health.incomplete_evidence && (
            <div className="p-4 rounded-lg bg-amber-500/10 border border-amber-500/35 font-mono text-xs text-amber-200 space-y-1">
              <div className="font-bold uppercase">⚠ Incomplete Evidence / Environment Warnings</div>
              {(health.warnings || []).map((w: string, i: number) => (
                <div key={i}>• {w}</div>
              ))}
            </div>
          )}

          {/* Top Stats */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard
              title="Active Detector"
              value={health.active_detector}
              color={health.status === 'ready' ? '#22c55e' : '#f59e0b'}
              subtitle={`Version: ${health.model_version}`}
            />
            <StatCard
              title="Avg Inference Latency"
              value={`${health.inference_latency_ms} ms`}
              color="#00f2ff"
              subtitle={`p95: ${health.p95_latency_ms} ms`}
            />
            <StatCard
              title="Missing Feature Rate"
              value={`${(health.missing_feature_rate * 100).toFixed(1)}%`}
              color={health.missing_feature_rate > 0 ? '#f59e0b' : '#22c55e'}
              subtitle={`Failed predictions: ${health.failed_predictions} / ${health.total_predictions}`}
            />
            <StatCard
              title="Last Event Time"
              value={health.last_event_time ? health.last_event_time.slice(11, 19) + 'Z' : 'None yet'}
              color="#a855f7"
              subtitle={health.last_event_time || 'Awaiting inference'}
            />
          </div>

          {/* Registered Detectors */}
          <div className="glass-panel rounded-lg p-5 border border-cyan-500/15">
            <h2 className="font-mono text-xs uppercase text-[#00f2ff] mb-4">Registered ML Detectors</h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 font-mono text-xs">
              {(health.detectors || []).map((det) => (
                <div key={det.detector_name} className="p-4 rounded bg-black/40 border border-white/10 space-y-2">
                  <div className="flex items-center justify-between">
                    <span className="font-bold text-white">{det.detector_name}</span>
                    <span
                      className={`px-2 py-0.5 rounded text-[10px] uppercase ${
                        det.status === 'ready'
                          ? 'bg-emerald-500/20 text-emerald-300'
                          : 'bg-red-500/20 text-red-300'
                      }`}
                    >
                      {det.status}
                    </span>
                  </div>
                  <div className="text-slate-400">Version: {det.model_version}</div>
                  {det.error && <div className="text-red-300 text-[11px]">Error: {det.error}</div>}
                  <button
                    disabled={switching || det.status !== 'ready' || health.active_detector === det.detector_name}
                    onClick={() => handleSwitch(det.detector_name)}
                    className="px-3 py-1.5 rounded border border-cyan-400/40 text-cyan-300 disabled:opacity-40 text-[11px]"
                  >
                    {health.active_detector === det.detector_name ? 'Active Detector' : 'Switch to This Detector'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          {/* Feature Distribution Drift */}
          <div className="glass-panel rounded-lg p-5 border border-cyan-500/15">
            <div className="flex items-center justify-between mb-3">
              <h2 className="font-mono text-xs uppercase text-[#00f2ff]">
                Feature Distribution Shift vs Training Reference Window
              </h2>
              <span className="font-mono text-xs text-slate-400">
                Status: {health.feature_drift?.status} (samples={health.feature_drift?.sample_count ?? 0})
              </span>
            </div>

            {!health.feature_drift?.features || Object.keys(health.feature_drift.features).length === 0 ? (
              <p className="font-mono text-xs text-slate-400">
                No recent ML flow feature samples recorded in this session yet. Run Replay or Predict to populate drift metrics.
              </p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="bg-white/5 text-slate-400 text-[10px] uppercase">
                    <tr>
                      <th className="p-2.5">Feature</th>
                      <th className="p-2.5">Ref Mean</th>
                      <th className="p-2.5">Recent Mean</th>
                      <th className="p-2.5">Z-Shift</th>
                      <th className="p-2.5">Status</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {Object.entries(health.feature_drift.features).map(([feat, vals]) => (
                      <tr key={feat}>
                        <td className="p-2.5 text-white">{feat}</td>
                        <td className="p-2.5 text-slate-400">{vals.reference_mean}</td>
                        <td className="p-2.5 text-cyan-300">{vals.recent_mean}</td>
                        <td className="p-2.5 text-white">{vals.z_shift}</td>
                        <td className="p-2.5">
                          <span
                            className={`px-2 py-0.5 rounded text-[10px] ${
                              vals.drifted ? 'bg-amber-500/20 text-amber-300' : 'bg-emerald-500/20 text-emerald-300'
                            }`}
                          >
                            {vals.drifted ? 'SHIFTED (>2σ)' : 'STABLE'}
                          </span>
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}
    </AppShell>
  );
}
