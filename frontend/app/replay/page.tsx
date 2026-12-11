'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import AppShell from '@/components/AppShell';
import { api } from '@/lib/api';
import {
  BenchmarkRunItem,
  ModeBenchmarkMetrics,
  NetworkEventItem,
  ReplayStatus,
  ScenarioSummary,
  ThresholdPreviewResponse,
  extractErrorMessage,
} from '@/lib/types';

export default function ReplayAndBenchmarkPage() {
  const [scenarios, setScenarios] = useState<ScenarioSummary[]>([]);
  const [selectedScenario, setSelectedScenario] = useState('hybrid_eval_campus');
  const [replayScenario, setReplayScenario] = useState('college_lab');
  const [replayStatus, setReplayStatus] = useState<ReplayStatus | null>(null);
  const [replayEvents, setReplayEvents] = useState<NetworkEventItem[]>([]);
  const [speed, setSpeed] = useState(2.0);

  // Benchmark controls
  const [detectorMode, setDetectorMode] = useState('stacked_ensemble');
  const [mlThreshold, setMlThreshold] = useState(0.65);
  const [fusionPolicy, setFusionPolicy] = useState('union');
  const [currentRun, setCurrentRun] = useState<BenchmarkRunItem | null>(null);
  const [history, setHistory] = useState<BenchmarkRunItem[]>([]);
  const [runningBm, setRunningBm] = useState(false);

  // Threshold preview sandbox (local until explicit save)
  const [previewData, setPreviewData] = useState<ThresholdPreviewResponse | null>(null);
  const [saveNotice, setSaveNotice] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);

  const refreshAll = useCallback(async () => {
    try {
      const [scRes, rStat, rEv, bmRes, thRes] = await Promise.all([
        api.getReplayScenarios(),
        api.getReplayStatus(),
        api.getEvents({ stream_mode: 'replay', limit: 30 }),
        api.getBenchmarks(),
        api.getThresholds(),
      ]);
      setScenarios(scRes.scenarios || []);
      setReplayStatus(rStat);
      setReplayEvents(rEv.events || []);
      const runs = bmRes.runs || [];
      setHistory(runs);
      if (runs.length > 0 && !currentRun) {
        setCurrentRun(runs[0]);
      }
      if (thRes.thresholds?.global_attack_threshold) {
        setMlThreshold(thRes.thresholds.global_attack_threshold);
      }
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load replay & benchmark data'));
    } finally {
      setLoading(false);
    }
  }, [currentRun]);

  useEffect(() => {
    refreshAll();
  }, []); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (replayStatus?.status !== 'running') return;
    const id = setInterval(async () => {
      const [st, ev] = await Promise.all([
        api.getReplayStatus(),
        api.getEvents({ stream_mode: 'replay', limit: 30 }),
      ]);
      setReplayStatus(st);
      setReplayEvents(ev.events || []);
    }, 1000);
    return () => clearInterval(id);
  }, [replayStatus?.status]);

  const handleStartReplay = async (syncMode = false) => {
    setError(null);
    try {
      const st = await api.startReplay(replayScenario, speed, detectorMode, syncMode);
      setReplayStatus(st);
      const ev = await api.getEvents({ stream_mode: 'replay', limit: 30 });
      setReplayEvents(ev.events || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to start replay'));
    }
  };

  const handleReplayAction = async (action: 'pause' | 'resume' | 'reset') => {
    setError(null);
    try {
      const st =
        action === 'pause'
          ? await api.pauseReplay()
          : action === 'resume'
          ? await api.resumeReplay()
          : await api.resetReplay(replayScenario);
      setReplayStatus(st);
      const ev = await api.getEvents({ stream_mode: 'replay', limit: 30 });
      setReplayEvents(ev.events || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, `Failed to ${action} replay`));
    }
  };

  const handleSpeedChange = async (newSpeed: number) => {
    setSpeed(newSpeed);
    try {
      const st = await api.setReplaySpeed(newSpeed);
      setReplayStatus(st);
    } catch {
      // ignore if idle
    }
  };

  const handlePreviewThreshold = async () => {
    setSaveNotice(null);
    setError(null);
    try {
      const res = await api.previewThreshold(mlThreshold, detectorMode);
      setPreviewData(res);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Threshold preview failed'));
    }
  };

  const handleSaveThreshold = async () => {
    setSaveNotice(null);
    setError(null);
    try {
      const res = await api.saveThresholds(mlThreshold);
      setSaveNotice(`Saved active global threshold=${res.thresholds.global_attack_threshold} (updated by ${res.updated_by})`);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to save threshold configuration'));
    }
  };

  const handleRunBenchmark = async () => {
    setRunningBm(true);
    setError(null);
    try {
      const run = await api.runBenchmark({
        scenario_id: selectedScenario,
        detector_mode: detectorMode,
        ml_threshold: mlThreshold,
        fusion_policy: fusionPolicy,
        correlation_window_sec: 300,
      });
      setCurrentRun(run);
      const bmRes = await api.getBenchmarks();
      setHistory(bmRes.runs || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Benchmark run failed'));
    } finally {
      setRunningBm(false);
    }
  };

  const m = currentRun?.metrics;

  return (
    <AppShell
      title="Replay & Hybrid Detection Benchmarks"
      subtitle="Deterministic historical replay (isolated from live traffic) and 3-mode comparison: Suricata Only vs ML Only vs Hybrid"
    >
      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-12 text-center font-mono text-xs text-cyan-300">Loading scenarios & benchmark runs...</div>
      ) : (
        <div className="space-y-6">
          {/* Section 1: Historical Replay Controller */}
          <div className="glass-panel rounded-lg p-5 border border-cyan-500/20">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-4">
              <div>
                <h2 className="font-mono text-xs uppercase text-[#00f2ff]">
                  Historical Replay (Preserves Original Event Timestamps)
                </h2>
                <p className="font-mono text-[11px] text-slate-400">
                  Replay events stay isolated in &quot;replay&quot; stream mode and produce repeatable incident groupings at any speed.
                </p>
              </div>
              <div className="font-mono text-xs px-3 py-1 rounded bg-white/5 border border-white/10 text-cyan-300">
                Status: {replayStatus?.status || 'idle'} ({replayStatus?.cursor ?? 0}/{replayStatus?.total_events ?? 0})
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 mb-4 font-mono text-xs">
              <select
                value={replayScenario}
                onChange={(e) => setReplayScenario(e.target.value)}
                className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
              >
                {scenarios.map((s) => (
                  <option key={s.scenario_id} value={s.scenario_id}>
                    {s.name} ({s.event_count} events)
                  </option>
                ))}
              </select>

              <div className="flex items-center gap-2 px-3 py-1.5 rounded bg-black/40 border border-white/10">
                <span className="text-slate-400">Speed: {speed.toFixed(1)}x</span>
                <input
                  type="range"
                  min="0.5"
                  max="20"
                  step="0.5"
                  value={speed}
                  onChange={(e) => handleSpeedChange(parseFloat(e.target.value))}
                />
              </div>

              <button
                onClick={() => handleStartReplay(false)}
                className="px-3 py-2 rounded bg-[#00f2ff] text-black font-bold"
              >
                ▶ Start Timed
              </button>
              <button
                onClick={() => handleStartReplay(true)}
                className="px-3 py-2 rounded border border-cyan-400/40 text-cyan-300"
              >
                ⚡ Replay Complete Batch
              </button>
              <button
                onClick={() => handleReplayAction('pause')}
                className="px-3 py-2 rounded border border-amber-400/40 text-amber-300"
              >
                ⏸ Pause
              </button>
              <button
                onClick={() => handleReplayAction('resume')}
                className="px-3 py-2 rounded border border-emerald-400/40 text-emerald-300"
              >
                ▶ Resume
              </button>
              <button
                onClick={() => handleReplayAction('reset')}
                className="px-3 py-2 rounded border border-red-400/40 text-red-300"
              >
                ↺ Reset
              </button>
              <Link href="/incidents" className="ml-auto text-cyan-300 underline">
                Inspect Replay Incidents →
              </Link>
            </div>

            {replayEvents.length === 0 ? (
              <p className="font-mono text-xs text-slate-500">No replay events emitted yet. Press Start or Replay Complete Batch.</p>
            ) : (
              <div className="max-h-44 overflow-y-auto space-y-1 font-mono text-[11px]">
                {replayEvents.map((ev) => (
                  <div key={ev.id} className="flex flex-wrap justify-between gap-2 px-3 py-1.5 rounded bg-black/40 border border-white/5">
                    <span>
                      <span className="text-slate-400 mr-2">{ev.timestamp}</span>
                      <span className="text-purple-300 mr-2">[{ev.source}]</span>
                      <span className={ev.is_attack ? 'text-red-300 font-bold' : 'text-emerald-300'}>
                        {ev.normalized_label}
                      </span>
                    </span>
                    <span className="text-slate-400">
                      {ev.src_ip} → {ev.dst_ip}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Section 2: Threshold Preview Sandbox + Hybrid Benchmark Runner */}
          <div className="glass-panel rounded-lg p-5 border border-purple-500/20 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <h2 className="font-mono text-xs uppercase text-purple-300">
                Hybrid Benchmark & Threshold Tuning
              </h2>
              <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 border border-amber-500/35 font-mono text-[10px]">
                SYNTHETIC DEMO SCENARIOS
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-3 font-mono text-xs">
              <div>
                <label className="block text-[10px] text-slate-400 mb-1">LABELED SCENARIO</label>
                <select
                  value={selectedScenario}
                  onChange={(e) => setSelectedScenario(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
                >
                  {scenarios.map((s) => (
                    <option key={s.scenario_id} value={s.scenario_id}>
                      {s.name}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label className="block text-[10px] text-slate-400 mb-1">ML DETECTOR</label>
                <select
                  value={detectorMode}
                  onChange={(e) => setDetectorMode(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
                >
                  <option value="stacked_ensemble">Stacked Ensemble v2</option>
                  <option value="rf_baseline">Random Forest Baseline</option>
                </select>
              </div>

              <div>
                <label className="block text-[10px] text-slate-400 mb-1">FUSION POLICY</label>
                <select
                  value={fusionPolicy}
                  onChange={(e) => setFusionPolicy(e.target.value)}
                  className="w-full px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
                >
                  <option value="union">Union (Rule OR ML)</option>
                  <option value="corroborated_or_high_conf">Corroborated or High-Conf</option>
                  <option value="weighted_score">Weighted Score (&gt;= 0.60)</option>
                </select>
              </div>

              <div>
                <label className="block text-[10px] text-slate-400 mb-1">
                  ML THRESHOLD: {mlThreshold.toFixed(2)}
                </label>
                <input
                  type="range"
                  min="0.25"
                  max="0.95"
                  step="0.05"
                  value={mlThreshold}
                  onChange={(e) => setMlThreshold(parseFloat(e.target.value))}
                  className="w-full mt-2"
                />
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-3 font-mono text-xs">
              <button
                onClick={handleRunBenchmark}
                disabled={runningBm}
                className="px-4 py-2 rounded bg-[#00f2ff] text-black font-bold hover:opacity-90 disabled:opacity-50"
              >
                {runningBm ? 'Running 3-Mode Benchmark...' : 'Run 3-Mode Benchmark'}
              </button>

              <button
                onClick={handlePreviewThreshold}
                className="px-3 py-2 rounded border border-purple-400/40 text-purple-200 hover:bg-purple-500/15"
              >
                Preview Threshold on Saved Eval Set (Local)
              </button>

              <button
                onClick={handleSaveThreshold}
                className="px-3 py-2 rounded border border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/15"
              >
                Save Active Threshold Config
              </button>
            </div>

            {saveNotice && (
              <div className="p-2.5 rounded bg-emerald-500/10 border border-emerald-500/30 font-mono text-xs text-emerald-300">
                {saveNotice}
              </div>
            )}

            {previewData && (
              <div className="p-4 rounded bg-black/40 border border-purple-500/30 font-mono text-xs space-y-2">
                <div className="text-purple-300 font-bold">
                  Local Threshold Preview ({previewData.preview.dataset_id} · n={previewData.preview.sample_count}) —{' '}
                  {previewData.note}
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
                  <div>
                    Active ({previewData.current_active.threshold}): Precision{' '}
                    {(previewData.current_active.precision * 100).toFixed(1)}% · Recall{' '}
                    {(previewData.current_active.recall * 100).toFixed(1)}% · FP={previewData.current_active.fp}
                  </div>
                  <div>
                    Preview ({previewData.preview.threshold}): Precision{' '}
                    {(previewData.preview.precision * 100).toFixed(1)}% · Recall{' '}
                    {(previewData.preview.recall * 100).toFixed(1)}% · FP={previewData.preview.fp}
                  </div>
                  <div className="text-cyan-300">
                    Delta Precision: {(previewData.delta.precision * 100).toFixed(1)}%
                  </div>
                  <div className="text-amber-300">
                    Delta FP: {previewData.delta.fp >= 0 ? `+${previewData.delta.fp}` : previewData.delta.fp}
                  </div>
                </div>
              </div>
            )}
          </div>

          {/* Section 3: Benchmark Comparison Results */}
          {currentRun && m && (
            <div className="glass-panel rounded-lg p-5 border border-cyan-500/15 space-y-5">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <h2 className="font-mono text-xs uppercase text-[#00f2ff]">
                    Benchmark Run {currentRun.run_uid} — {currentRun.scenario_id}
                  </h2>
                  <p className="font-mono text-[11px] text-slate-400">
                    Fusion: {currentRun.fusion_policy?.policy} · ML Threshold: {currentRun.thresholds?.ml_threshold} ·
                    RF Baseline: {currentRun.detector_versions?.rf_baseline}
                  </p>
                </div>
                {currentRun.is_synthetic_demo && (
                  <span className="px-2 py-0.5 rounded bg-amber-500/15 text-amber-300 font-mono text-[10px]">
                    SYNTHETIC FIXTURE BENCHMARK
                  </span>
                )}
              </div>

              <div className="overflow-x-auto">
                <table className="w-full text-left font-mono text-xs">
                  <thead className="bg-white/5 text-slate-400 text-[10px] uppercase">
                    <tr>
                      <th className="p-3">Detection Mode</th>
                      <th className="p-3">Incident Precision</th>
                      <th className="p-3">Incident Recall</th>
                      <th className="p-3">Incident F1</th>
                      <th className="p-3">False Alerts / Hr</th>
                      <th className="p-3">Mean TTD (Detected Only)</th>
                      <th className="p-3">Missed Incidents</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-white/10">
                    {[m.suricata_only, m.ml_only, m.hybrid, m.rf_baseline_only]
                      .filter((r): r is ModeBenchmarkMetrics => Boolean(r))
                      .map((row) => (
                        <tr key={row.mode} className="hover:bg-white/[0.03]">
                          <td className="p-3 font-bold text-white uppercase">{row.mode}</td>
                          <td className="p-3 text-cyan-300">{(row.incident_precision * 100).toFixed(1)}%</td>
                          <td className="p-3 text-emerald-300">{(row.incident_recall * 100).toFixed(1)}%</td>
                          <td className="p-3 text-white">{(row.incident_f1 * 100).toFixed(1)}%</td>
                          <td className="p-3 text-amber-300">{row.false_alerts_per_monitored_hour}</td>
                          <td className="p-3 text-slate-300">
                            {row.time_to_detect.mean_seconds !== null ? `${row.time_to_detect.mean_seconds}s` : 'N/A'}
                          </td>
                          <td className="p-3 text-red-300">
                            {row.time_to_detect.missed_incident_count} (
                            {(row.time_to_detect.missed_incident_ids || []).join(', ') || 'none'})
                          </td>
                        </tr>
                      ))}
                  </tbody>
                </table>
              </div>

              {/* Outcome Examples: Both / Suricata Only / ML Only / Neither */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-[11px]">
                {[
                  { key: 'detected_by_both', title: 'Detected by Both', color: 'border-emerald-500/35 text-emerald-300' },
                  { key: 'suricata_only', title: 'Suricata Only', color: 'border-amber-500/35 text-amber-300' },
                  { key: 'ml_only', title: 'ML Only (Value Added)', color: 'border-cyan-500/35 text-cyan-300' },
                  { key: 'detected_by_neither', title: 'Missed by Neither / Neither', color: 'border-red-500/35 text-red-300' },
                ].map((bucket) => {
                  const items = m.outcome_examples?.[bucket.key] || [];
                  return (
                    <div key={bucket.key} className={`p-3 rounded bg-black/40 border ${bucket.color}`}>
                      <div className="font-bold uppercase mb-2">{bucket.key === 'detected_by_neither' ? 'Missed by Both' : bucket.title} ({items.length})</div>
                      {items.length === 0 ? (
                        <div className="text-slate-500">None in this scenario</div>
                      ) : (
                        items.map((it) => (
                          <div key={it.gt_id} className="mb-1.5 text-slate-300">
                            <span className="text-white font-bold">{it.gt_id}</span> ({it.attack_class}): {it.description}
                          </div>
                        ))
                      )}
                    </div>
                  );
                })}
              </div>

              {/* Per-Class & Limitations */}
              <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 font-mono text-[11px]">
                <div className="p-4 rounded bg-black/40 border border-white/10">
                  <div className="text-slate-300 font-bold mb-2">Per-Class Incident Recall (Hybrid)</div>
                  {Object.entries(m.hybrid?.per_class || {}).map(([cls, info]) => (
                    <div key={cls} className="flex flex-wrap justify-between py-1 border-b border-white/5">
                      <span className="text-white">{cls} (n={info.support})</span>
                      <span className="text-cyan-300">
                        {(info.recall * 100).toFixed(0)}% {info.sample_size_warning ? `· ⚠ ${info.sample_size_warning}` : ''}
                      </span>
                    </div>
                  ))}
                </div>

                <div className="p-4 rounded bg-amber-500/5 border border-amber-500/20 text-amber-200/90">
                  <div className="font-bold mb-2">Benchmark Methodology & Limitations</div>
                  <ul className="space-y-1 list-disc pl-4">
                    {(currentRun.limitations || []).map((lim: string, i: number) => (
                      <li key={i}>{lim}</li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}

          {/* Saved Runs History */}
          {history.length > 0 && (
            <div className="glass-panel rounded-lg p-4 border border-white/10 font-mono text-xs">
              <div className="text-slate-400 uppercase text-[10px] mb-2">Saved Benchmark Runs ({history.length})</div>
              <div className="flex flex-wrap gap-2">
                {history.slice(0, 8).map((r) => (
                  <button
                    key={r.id}
                    onClick={() => setCurrentRun(r)}
                    className={`px-3 py-1.5 rounded border text-[11px] ${
                      currentRun?.id === r.id
                        ? 'bg-cyan-500/20 border-[#00f2ff] text-white'
                        : 'bg-black/40 border-white/10 text-slate-400'
                    }`}
                  >
                    {r.run_uid} · {r.fusion_policy?.policy} (t={r.thresholds?.ml_threshold})
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}
    </AppShell>
  );
}
