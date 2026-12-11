'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import AppShell from '@/components/AppShell';
import StatCard from '@/components/StatCard';
import ThreatMeter from '@/components/ThreatMeter';
import AttackChart from '@/components/AttackChart';
import LiveLogFeed from '@/components/LiveLogFeed';
import AIInsightsPanel from '@/components/AIInsightsPanel';
import IPJail from '@/components/IPJail';
import ControlPanel from '@/components/ControlPanel';
import { api, createWebSocket } from '@/lib/api';
import {
  ImportSummary,
  IncidentItem,
  NetworkEventItem,
  StatsSummary,
  extractErrorMessage,
} from '@/lib/types';

const SAMPLE_SURICATA = JSON.stringify({
  timestamp: '2026-06-15T11:15:00Z',
  event_type: 'alert',
  src_ip: '185.220.101.14',
  src_port: 51422,
  dest_ip: '10.20.4.14',
  dest_port: 22,
  proto: 'TCP',
  flow_id: 'eve-demo-9001',
  alert: {
    signature_id: 2001219,
    signature: 'ET SCAN Potential SSH Scan',
    category: 'Attempted Information Leak',
    severity: 2,
  },
});

export default function DashboardOverviewPage() {
  const [streamMode, setStreamMode] = useState<'live' | 'demo' | 'replay'>('demo');
  const [stats, setStats] = useState<StatsSummary | null>(null);
  const [logs, setLogs] = useState<NetworkEventItem[]>([]);
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  // Importer state
  const [importKind, setImportKind] = useState<'suricata' | 'zeek'>('suricata');
  const [importText, setImportText] = useState(SAMPLE_SURICATA);
  const [importResult, setImportResult] = useState<ImportSummary | null>(null);
  const [importing, setImporting] = useState(false);

  const loadOverview = useCallback(async () => {
    setError(null);
    try {
      const [sRes, lRes, iRes] = await Promise.all([
        api.getStats(streamMode),
        api.getLogs(80, false, streamMode),
        api.getIncidents({ stream_mode: streamMode }),
      ]);
      setStats(sRes);
      setLogs(lRes.logs || []);
      setIncidents(iRes.incidents || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load dashboard overview'));
    } finally {
      setLoading(false);
    }
  }, [streamMode]);

  useEffect(() => {
    setLoading(true);
    loadOverview();
  }, [loadOverview]);

  useEffect(() => {
    const ws = createWebSocket((incoming) => {
      if (incoming.stream_mode && incoming.stream_mode !== streamMode) return;
      setLogs((prev) => [incoming as unknown as NetworkEventItem, ...prev].slice(0, 80));
      loadOverview();
    }, streamMode);
    return () => {
      try {
        ws.close();
      } catch {
        // ignore close errors
      }
    };
  }, [streamMode, loadOverview]);

  const handleImport = async () => {
    setImporting(true);
    setImportResult(null);
    try {
      const res =
        importKind === 'suricata'
          ? await api.importSuricata({ content: importText, stream_mode: streamMode })
          : await api.importZeek({ content: importText, log_kind: 'auto', stream_mode: streamMode });
      setImportResult(res);
      await loadOverview();
    } catch (err: unknown) {
      setImportResult({ status: 'failed', errors: [{ line: 0, error: extractErrorMessage(err, 'Import failed') }] });
    } finally {
      setImporting(false);
    }
  };

  const latestRisk = logs.find((l) => l.is_attack)?.risk_score ?? (stats?.threat_level === 'HIGH' ? 82 : stats?.threat_level === 'MEDIUM' ? 52 : 12);

  return (
    <AppShell
      title="Overview — Network Threat Investigation"
      subtitle="Isolated Live, Demo, and Replay streams · Click any incident to inspect rule vs ML evidence and simulated responses"
      onDemoSeeded={() => {
        setStreamMode('demo');
        loadOverview();
      }}
    >
      {/* Stream Mode Isolation Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-4 mb-6">
        <div className="flex items-center gap-2 bg-white/5 p-1 rounded-lg border border-white/10">
          {(['demo', 'live', 'replay'] as const).map((m) => (
            <button
              key={m}
              onClick={() => setStreamMode(m)}
              className={`px-3 py-1.5 rounded font-mono text-xs uppercase transition-colors ${
                streamMode === m
                  ? 'bg-[#00f2ff] text-black font-bold'
                  : 'text-slate-400 hover:text-white'
              }`}
            >
              {m === 'demo' ? 'Seeded Demo (College Lab)' : m === 'live' ? 'Live Monitoring' : 'Historical Replay'}
            </button>
          ))}
        </div>

        <div className="font-mono text-xs text-amber-300 bg-amber-500/10 border border-amber-500/30 px-3 py-1.5 rounded">
          Response Mode: {stats?.response_mode || 'SIMULATED_ONLY (DETECT-ONLY)'}
        </div>
      </div>

      {error && (
        <div className="mb-6 p-4 rounded-lg bg-red-500/10 border border-red-500/30 text-red-200 font-mono text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-12 text-center font-mono text-xs text-cyan-300">Loading telemetry & incidents...</div>
      ) : (
        <div className="space-y-6">
          {/* Top KPI Row */}
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
            <StatCard title={`Events (${streamMode})`} value={stats?.total_flows ?? 0} color="#00f2ff" subtitle="Persisted in SQLite" />
            <StatCard title="Flagged Alerts" value={stats?.attacks_detected ?? 0} color="#ff4444" subtitle="Rule + ML detections" />
            <StatCard title="Open Incidents" value={incidents.filter((i) => i.status === 'Open' || i.status === 'Investigating').length} color="#f59e0b" subtitle="Correlated by asset & flow" />
            <StatCard title="Simulated IP Jail" value={stats?.ips_blocked ?? 0} color="#a855f7" subtitle="Simulated only (no firewall edit)" />
          </div>

          {/* Incidents Preview + Threat Meter + Controls */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <div className="lg:col-span-2 glass-panel rounded-lg p-4 border border-cyan-500/15">
              <div className="flex items-center justify-between mb-3">
                <h2 className="font-mono text-xs uppercase tracking-wider text-[#00f2ff]">
                  Active Incidents ({streamMode})
                </h2>
                <Link href="/incidents" className="font-mono text-xs text-cyan-300 hover:underline">
                  Open Full Incidents Queue →
                </Link>
              </div>
              {incidents.length === 0 ? (
                <div className="p-8 text-center border border-dashed border-white/10 rounded font-mono text-xs text-slate-400 space-y-2">
                  <p>No incidents in &quot;{streamMode}&quot; stream yet.</p>
                  <p className="text-[11px] text-slate-500">
                    Click &quot;Seed College Lab Demo&quot; in the header, import Suricata alerts below, or start Historical Replay.
                  </p>
                </div>
              ) : (
                <div className="space-y-2 max-h-[280px] overflow-y-auto">
                  {incidents.slice(0, 6).map((inc) => (
                    <Link
                      key={inc.id}
                      href={`/incidents/${inc.id}`}
                      className="block p-3 rounded bg-white/[0.03] hover:bg-white/[0.07] border border-white/10 transition-colors"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex items-center gap-2">
                          <span className="font-mono text-[10px] px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-bold">
                            {inc.severity}
                          </span>
                          <span className="font-mono text-xs font-bold text-white">{inc.title}</span>
                        </div>
                        <span className="font-mono text-[11px] text-cyan-300">
                          Priority {inc.priority_score}/100 · {inc.status}
                        </span>
                      </div>
                      <div className="mt-1 flex flex-wrap gap-3 font-mono text-[10px] text-slate-400">
                        <span>Sources: {(inc.detector_sources || []).join(', ')}</span>
                        <span>Events: {inc.event_count}</span>
                        <span>Asset: {inc.asset?.hostname || inc.primary_ip}</span>
                      </div>
                    </Link>
                  ))}
                </div>
              )}
            </div>

            <div className="space-y-4">
              <ThreatMeter score={latestRisk} level={stats?.threat_level || 'LOW'} />
              <ControlPanel />
            </div>
          </div>

          {/* Analytics + XAI + Simulated Jail */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            <AttackChart logs={logs} totalLogs={stats?.total_flows || logs.length} />
            <AIInsightsPanel
              logs={logs.map((l) => ({
                id: String(l.id || l.event_uid),
                label: l.normalized_label || l.label,
                risk_score: l.risk_score || 0,
                severity: l.severity || 'LOW',
                confidence: l.confidence ?? 0,
                is_attack: Boolean(l.is_attack),
                ip: l.ip || l.src_ip || 'Unknown',
                timestamp: l.timestamp,
                explanation: l.explanation?.summary || l.explanation?.explanation || [],
                suggested_action: [],
              }))}
            />
            <IPJail />
          </div>

          {/* Suricata & Read-Only Zeek Importer */}
          <div className="glass-panel rounded-lg p-5 border border-cyan-500/15">
            <div className="flex flex-wrap items-center justify-between gap-3 mb-3">
              <div>
                <h2 className="font-mono text-xs uppercase tracking-wider text-[#00f2ff]">
                  Log Importer — Suricata EVE JSON & Read-Only Zeek (conn.log / dns.log)
                </h2>
                <p className="font-mono text-[11px] text-slate-400 mt-0.5">
                  Deduplicates repeated imports, preserves missing fields, and isolates into &quot;{streamMode}&quot; stream.
                </p>
              </div>
              <div className="flex gap-2">
                <button
                  onClick={() => setImportKind('suricata')}
                  className={`px-3 py-1 rounded font-mono text-xs ${
                    importKind === 'suricata' ? 'bg-cyan-500/20 text-[#00f2ff] border border-cyan-400/40' : 'bg-white/5 text-slate-400'
                  }`}
                >
                  Suricata EVE JSON
                </button>
                <button
                  onClick={() => setImportKind('zeek')}
                  className={`px-3 py-1 rounded font-mono text-xs ${
                    importKind === 'zeek' ? 'bg-cyan-500/20 text-[#00f2ff] border border-cyan-400/40' : 'bg-white/5 text-slate-400'
                  }`}
                >
                  Zeek (Read-Only Context)
                </button>
              </div>
            </div>

            <textarea
              rows={4}
              value={importText}
              onChange={(e) => setImportText(e.target.value)}
              className="w-full p-3 rounded bg-black/60 border border-white/15 font-mono text-xs text-slate-200 focus:border-[#00f2ff] outline-none"
              placeholder="Paste Suricata EVE JSON lines or Zeek conn.log / dns.log (JSON or TSV)..."
            />

            <div className="mt-3 flex flex-wrap items-center justify-between gap-3">
              <button
                onClick={handleImport}
                disabled={importing}
                className="px-4 py-2 rounded bg-[#00f2ff] text-black font-mono font-bold text-xs hover:opacity-90 disabled:opacity-50"
              >
                {importing ? 'Importing...' : `Import into '${streamMode}' Stream`}
              </button>

              {importResult && (
                <div className="font-mono text-xs text-slate-300">
                  Status: <span className="text-[#00f2ff]">{importResult.status}</span> · Imported:{' '}
                  {importResult.imported_count ?? 0} · Deduplicated: {importResult.deduplicated_count ?? 0} · Errors:{' '}
                  {(importResult.errors || []).length}
                </div>
              )}
            </div>

            {importResult?.errors && importResult.errors.length > 0 && (
              <div className="mt-3 p-3 rounded bg-red-500/10 border border-red-500/30 font-mono text-xs text-red-300">
                {importResult.errors.map((er, idx: number) => (
                  <div key={idx}>Line {er.line}: {er.error}</div>
                ))}
              </div>
            )}
          </div>

          <LiveLogFeed logs={logs} />
        </div>
      )}
    </AppShell>
  );
}
