'use client';

import React, { useCallback, useEffect, useState } from 'react';
import Link from 'next/link';
import AppShell from '@/components/AppShell';
import { api } from '@/lib/api';
import { IncidentItem, extractErrorMessage } from '@/lib/types';

const SEV_STYLE: Record<string, string> = {
  CRITICAL: 'bg-red-600/25 text-red-300 border-red-500/50',
  HIGH: 'bg-red-500/15 text-red-300 border-red-500/40',
  MEDIUM: 'bg-amber-500/15 text-amber-300 border-amber-500/40',
  LOW: 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40',
};

export default function IncidentsPage() {
  const [incidents, setIncidents] = useState<IncidentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [severity, setSeverity] = useState('ALL');
  const [status, setStatus] = useState('ALL');
  const [asset, setAsset] = useState('');
  const [detectorSource, setDetectorSource] = useState('ALL');
  const [streamMode, setStreamMode] = useState('all');

  const [dismissTarget, setDismissTarget] = useState<IncidentItem | null>(null);
  const [dismissReason, setDismissReason] = useState('');
  const [actionBusy, setActionBusy] = useState(false);

  const loadIncidents = useCallback(async () => {
    setError(null);
    try {
      const res = await api.getIncidents({
        severity,
        status,
        asset: asset.trim() || undefined,
        detector_source: detectorSource === 'ALL' ? undefined : detectorSource,
        stream_mode: streamMode,
      });
      setIncidents(res.incidents || []);
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load incidents'));
    } finally {
      setLoading(false);
    }
  }, [severity, status, asset, detectorSource, streamMode]);

  useEffect(() => {
    setLoading(true);
    loadIncidents();
  }, [loadIncidents]);

  const handleStatusUpdate = async (incId: number, newStatus: string, reason?: string) => {
    setActionBusy(true);
    setError(null);
    try {
      await api.updateIncidentWorkflow(incId, { status: newStatus, reason });
      setDismissTarget(null);
      setDismissReason('');
      await loadIncidents();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to update incident workflow'));
    } finally {
      setActionBusy(false);
    }
  };

  return (
    <AppShell
      title="Incidents"
      subtitle="Correlated security incidents grouped by affected asset, flow identifiers, and time window"
      onDemoSeeded={loadIncidents}
    >
      {/* Filters */}
      <div className="glass-panel rounded-lg p-4 mb-6 border border-cyan-500/15 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 font-mono text-xs">
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
        >
          <option value="ALL">All Severities</option>
          <option value="CRITICAL">CRITICAL</option>
          <option value="HIGH">HIGH</option>
          <option value="MEDIUM">MEDIUM</option>
          <option value="LOW">LOW</option>
        </select>

        <select
          value={status}
          onChange={(e) => setStatus(e.target.value)}
          className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
        >
          <option value="ALL">All Statuses</option>
          <option value="Open">Open</option>
          <option value="Investigating">Investigating</option>
          <option value="Resolved">Resolved</option>
          <option value="Dismissed">Dismissed</option>
        </select>

        <input
          value={asset}
          onChange={(e) => setAsset(e.target.value)}
          placeholder="Filter by IP or Hostname..."
          className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white outline-none"
        />

        <select
          value={detectorSource}
          onChange={(e) => setDetectorSource(e.target.value)}
          className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
        >
          <option value="ALL">All Detectors</option>
          <option value="suricata_eve">Suricata EVE</option>
          <option value="ml_detector">ML Detector</option>
          <option value="dpi_rule">DPI Rules</option>
          <option value="simulator">Simulator</option>
        </select>

        <select
          value={streamMode}
          onChange={(e) => setStreamMode(e.target.value)}
          className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
        >
          <option value="all">All Streams (Isolated)</option>
          <option value="demo">Demo (College Lab)</option>
          <option value="live">Live Monitoring</option>
          <option value="replay">Historical Replay</option>
        </select>
      </div>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-12 text-center font-mono text-xs text-cyan-300">Loading incidents...</div>
      ) : incidents.length === 0 ? (
        <div className="glass-panel rounded-lg p-12 text-center border border-white/10 font-mono text-xs text-slate-400 space-y-2">
          <p>No incidents match the current filters.</p>
          <p className="text-[11px] text-slate-500">
            Try seeding the &quot;College Lab&quot; demo from the header or switching the stream filter.
          </p>
        </div>
      ) : (
        <div className="space-y-3">
          {incidents.map((inc) => (
            <div
              key={inc.id}
              className="glass-panel rounded-lg p-4 border border-white/10 hover:border-cyan-500/30 transition-colors"
            >
              <div className="flex flex-wrap items-start justify-between gap-4">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className={`px-2 py-0.5 rounded border font-mono text-[10px] font-bold ${SEV_STYLE[inc.severity] || SEV_STYLE.MEDIUM}`}>
                      {inc.severity}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-white/10 text-slate-200 font-mono text-[10px]">
                      {inc.status}
                    </span>
                    <span className="px-2 py-0.5 rounded bg-purple-500/15 text-purple-300 font-mono text-[10px] uppercase">
                      {inc.stream_mode}
                    </span>
                    <Link href={`/incidents/${inc.id}`} className="text-sm font-bold text-white hover:text-[#00f2ff]">
                      {inc.title}
                    </Link>
                  </div>

                  <div className="flex flex-wrap gap-4 font-mono text-[11px] text-slate-400">
                    <span>ID: {inc.incident_uid}</span>
                    <span>
                      Asset: {inc.asset ? `${inc.asset.hostname} (${inc.asset.criticality})` : inc.primary_ip}
                    </span>
                    <span>Priority: {inc.priority_score}/100</span>
                    <span>Owner: {inc.owner || 'Unassigned'}</span>
                    <span>Detectors: {(inc.detector_sources || []).join(' + ')}</span>
                    <span>Events: {inc.event_count}</span>
                  </div>

                  {inc.correlation_summary && (
                    <p className="font-mono text-[11px] text-cyan-300/80">{inc.correlation_summary}</p>
                  )}
                  {inc.dismiss_reason && (
                    <p className="font-mono text-[11px] text-slate-400 italic">Dismiss reason: {inc.dismiss_reason}</p>
                  )}
                </div>

                <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
                  <Link
                    href={`/incidents/${inc.id}`}
                    className="px-3 py-1.5 rounded bg-[#00f2ff] text-black font-bold hover:opacity-90"
                  >
                    Investigate
                  </Link>
                  {inc.status === 'Open' && (
                    <button
                      disabled={actionBusy}
                      onClick={() => handleStatusUpdate(inc.id, 'Investigating')}
                      className="px-2.5 py-1.5 rounded border border-cyan-400/40 text-cyan-300 hover:bg-cyan-500/15"
                    >
                      Acknowledge
                    </button>
                  )}
                  {(inc.status === 'Open' || inc.status === 'Investigating') && (
                    <>
                      <button
                        disabled={actionBusy}
                        onClick={() => handleStatusUpdate(inc.id, 'Resolved')}
                        className="px-2.5 py-1.5 rounded border border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/15"
                      >
                        Resolve
                      </button>
                      <button
                        disabled={actionBusy}
                        onClick={() => {
                          setDismissTarget(inc);
                          setDismissReason('');
                        }}
                        className="px-2.5 py-1.5 rounded border border-slate-500/50 text-slate-300 hover:bg-white/10"
                      >
                        Dismiss
                      </button>
                    </>
                  )}
                </div>
              </div>
            </div>
          ))}
        </div>
      )}

      {/* Mandatory Dismiss Reason Modal */}
      {dismissTarget && (
        <div className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="w-full max-w-md glass-panel rounded-lg p-6 border border-cyan-500/30">
            <h3 className="text-base font-bold text-white mb-1">Dismiss Incident</h3>
            <p className="font-mono text-xs text-slate-400 mb-4">
              {dismissTarget.title} — Please record why this alert/incident is benign or dismissed.
            </p>
            <textarea
              rows={3}
              value={dismissReason}
              onChange={(e) => setDismissReason(e.target.value)}
              placeholder="e.g., Authorized apt package update on Lab-PC-02"
              className="w-full p-3 rounded bg-black/60 border border-white/20 font-mono text-xs text-white outline-none mb-4"
            />
            <div className="flex justify-end gap-2 font-mono text-xs">
              <button
                onClick={() => setDismissTarget(null)}
                className="px-3 py-1.5 rounded border border-white/15 text-slate-300"
              >
                Cancel
              </button>
              <button
                disabled={!dismissReason.trim() || actionBusy}
                onClick={() => handleStatusUpdate(dismissTarget.id, 'Dismissed', dismissReason)}
                className="px-4 py-1.5 rounded bg-amber-400 text-black font-bold disabled:opacity-40"
              >
                Confirm Dismiss
              </button>
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
