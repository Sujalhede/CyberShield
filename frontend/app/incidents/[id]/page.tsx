'use client';

import React, { useCallback, useEffect, useState } from 'react';
import { useParams } from 'next/navigation';
import Link from 'next/link';
import AppShell from '@/components/AppShell';
import { api } from '@/lib/api';
import { IncidentDetailResponse, NetworkEventItem, extractErrorMessage } from '@/lib/types';

export default function IncidentDetailPage() {
  const params = useParams();
  const incidentId = String(params?.id || '');

  const [data, setData] = useState<IncidentDetailResponse | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [highlightedEventId, setHighlightedEventId] = useState<number | null>(null);

  // Workflow & Dismiss controls
  const [ownerInput, setOwnerInput] = useState('');
  const [dismissReason, setDismissReason] = useState('');
  const [showDismissBox, setShowDismissBox] = useState(false);

  // Simulated response controls
  const [actionType, setActionType] = useState('quarantine_ip');
  const [targetIp, setTargetIp] = useState('');
  const [responseReason, setResponseReason] = useState('');
  const [decisionReason, setDecisionReason] = useState('');
  const [feedbackNotes, setFeedbackNotes] = useState<Record<number, string>>({});
  const [busyMsg, setBusyMsg] = useState<string | null>(null);

  const loadDetail = useCallback(async () => {
    setError(null);
    try {
      const res: IncidentDetailResponse = await api.getIncidentDetail(incidentId);
      setData(res);
      setOwnerInput(res.incident?.owner || '');
      if (!targetIp) {
        const externalEv = (res.timeline || []).find((e: NetworkEventItem) => e.is_attack && e.src_ip);
        setTargetIp(externalEv?.src_ip || res.incident?.primary_ip || '');
      }
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to load incident details'));
    } finally {
      setLoading(false);
    }
  }, [incidentId, targetIp]);

  useEffect(() => {
    setLoading(true);
    loadDetail();
  }, [incidentId]); // eslint-disable-line react-hooks/exhaustive-deps

  const handleWorkflow = async (status?: string, reason?: string) => {
    setBusyMsg('Updating workflow...');
    setError(null);
    try {
      await api.updateIncidentWorkflow(incidentId, {
        status,
        owner: ownerInput || undefined,
        reason,
      });
      setShowDismissBox(false);
      await loadDetail();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Workflow update failed'));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleProposeResponse = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusyMsg('Proposing simulated containment...');
    setError(null);
    try {
      await api.proposeResponse({
        incident_id: Number(incidentId),
        action_type: actionType,
        target_ip: targetIp,
        target_hostname: data?.incident?.asset?.hostname,
        reason: responseReason,
        duration_minutes: 30,
      });
      setResponseReason('');
      await loadDetail();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to propose response'));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleResponseDecision = async (respId: number, decision: 'approve' | 'reject' | 'simulate' | 'release') => {
    setBusyMsg(`Submitting ${decision}...`);
    setError(null);
    try {
      await api.decideResponse(respId, decision, decisionReason || `Analyst ${decision} from incident #${incidentId}`);
      setDecisionReason('');
      await loadDetail();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, `Failed to ${decision} response`));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleFeedback = async (eventId: number, verdict: 'confirmed' | 'false_positive' | 'uncertain') => {
    setBusyMsg('Recording analyst feedback...');
    setError(null);
    try {
      await api.submitEventFeedback(eventId, verdict, feedbackNotes[eventId]);
      await loadDetail();
    } catch (err: unknown) {
      setError(extractErrorMessage(err, 'Failed to save feedback'));
    } finally {
      setBusyMsg(null);
    }
  };

  const handleRegenerateBrief = async () => {
    setBusyMsg('Refreshing read-only brief...');
    try {
      await api.regenerateIncidentBrief(incidentId);
      await loadDetail();
    } finally {
      setBusyMsg(null);
    }
  };

  const jumpToEvent = (evId: number) => {
    setHighlightedEventId(evId);
    const el = document.getElementById(`timeline-event-${evId}`);
    if (el) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
  };

  const inc = data?.incident;
  const brief = data?.ai_brief;
  const breakdown = inc?.priority_breakdown || {};

  return (
    <AppShell
      title={inc ? `${inc.incident_uid}: ${inc.title}` : `Incident #${incidentId}`}
      subtitle={inc ? `Stream: ${inc.stream_mode} · First seen ${inc.first_seen} · Last seen ${inc.last_seen}` : undefined}
    >
      <div className="mb-4 flex items-center justify-between">
        <Link href="/incidents" className="font-mono text-xs text-cyan-300 hover:underline">
          ← Back to Incidents Queue
        </Link>
        {busyMsg && <span className="font-mono text-xs text-amber-300">{busyMsg}</span>}
      </div>

      {error && (
        <div className="mb-4 p-3 rounded bg-red-500/10 border border-red-500/30 text-red-300 font-mono text-xs">
          {error}
        </div>
      )}

      {loading ? (
        <div className="p-12 text-center font-mono text-xs text-cyan-300">Loading incident evidence...</div>
      ) : !inc ? (
        <div className="p-12 text-center font-mono text-xs text-red-300">Incident not found.</div>
      ) : (
        <div className="space-y-6">
          {/* Top Overview: Workflow + Asset + Priority Explanation */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Affected Asset & Priority */}
            <div className="glass-panel rounded-lg p-5 border border-cyan-500/15 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-mono text-xs uppercase text-[#00f2ff]">Affected Asset & Priority</h2>
                <span className="px-2 py-0.5 rounded bg-red-500/20 text-red-300 font-mono text-xs font-bold">
                  {inc.severity} · {inc.priority_score}/100
                </span>
              </div>

              {inc.asset ? (
                <div className="font-mono text-xs space-y-1 text-slate-300">
                  <div>
                    Device: <span className="text-white font-bold">{inc.asset.hostname}</span> ({inc.asset.ip_address})
                  </div>
                  <div>Owner: {inc.asset.owner}</div>
                  <div>Location: {inc.asset.location}</div>
                  <div>
                    Criticality:{' '}
                    <span className="text-amber-300 uppercase font-bold">{inc.asset.criticality}</span>
                  </div>
                </div>
              ) : (
                <div className="font-mono text-xs text-slate-400">
                  Unregistered IP: <span className="text-white">{inc.primary_ip}</span>
                </div>
              )}

              <div className="pt-3 border-t border-white/10 font-mono text-[11px] text-slate-400 space-y-1">
                <div className="text-slate-300 font-bold">Priority Score Breakdown:</div>
                <div>• Asset criticality ({breakdown.asset_criticality}): +{breakdown.asset_criticality_points ?? 0}</div>
                <div>• Event risk evidence (max {breakdown.max_event_risk ?? 0}): +{breakdown.evidence_risk_points ?? 0}</div>
                <div>
                  • Multi-detector corroboration ({breakdown.multi_detector_corroboration ? 'Yes' : 'No'}): +
                  {breakdown.corroboration_points ?? 0}
                </div>
                <div>• Attack volume ({breakdown.attack_event_count ?? 0} alerts): +{breakdown.volume_points ?? 0}</div>
                <div className="text-[10px] text-cyan-300/80 pt-1">
                  Note: Incident severity is distinct from raw ML model confidence (
                  {inc.max_confidence !== null && inc.max_confidence !== undefined
                    ? `${(inc.max_confidence * 100).toFixed(1)}%`
                    : 'N/A'}
                  ).
                </div>
              </div>
            </div>

            {/* Analyst Workflow */}
            <div className="glass-panel rounded-lg p-5 border border-cyan-500/15 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-mono text-xs uppercase text-[#00f2ff]">Workflow & Ownership</h2>
                <span className="px-2 py-0.5 rounded bg-white/10 text-white font-mono text-xs">{inc.status}</span>
              </div>

              <div className="font-mono text-xs space-y-2">
                <label className="block text-[10px] text-slate-400">ASSIGNED ANALYST</label>
                <div className="flex gap-2">
                  <input
                    value={ownerInput}
                    onChange={(e) => setOwnerInput(e.target.value)}
                    placeholder="analyst@college.edu"
                    className="flex-1 px-2.5 py-1.5 rounded bg-black/50 border border-white/15 text-white"
                  />
                  <button
                    onClick={() => handleWorkflow(undefined)}
                    className="px-3 py-1.5 rounded border border-cyan-400/40 text-cyan-300 hover:bg-cyan-500/15"
                  >
                    Assign
                  </button>
                </div>
              </div>

              <div className="flex flex-wrap gap-2 pt-2 font-mono text-xs">
                <button
                  onClick={() => handleWorkflow('Investigating')}
                  className="px-3 py-1.5 rounded border border-cyan-400/40 text-cyan-300 hover:bg-cyan-500/15"
                >
                  Mark Investigating
                </button>
                <button
                  onClick={() => handleWorkflow('Resolved')}
                  className="px-3 py-1.5 rounded border border-emerald-400/40 text-emerald-300 hover:bg-emerald-500/15"
                >
                  Resolve
                </button>
                <button
                  onClick={() => setShowDismissBox((v) => !v)}
                  className="px-3 py-1.5 rounded border border-slate-500/50 text-slate-300 hover:bg-white/10"
                >
                  Dismiss...
                </button>
              </div>

              {showDismissBox && (
                <div className="pt-2 space-y-2">
                  <input
                    value={dismissReason}
                    onChange={(e) => setDismissReason(e.target.value)}
                    placeholder="Required dismissal reason..."
                    className="w-full px-2.5 py-1.5 rounded bg-black/50 border border-white/20 font-mono text-xs text-white"
                  />
                  <button
                    disabled={!dismissReason.trim()}
                    onClick={() => handleWorkflow('Dismissed', dismissReason)}
                    className="px-3 py-1.5 rounded bg-amber-400 text-black font-mono text-xs font-bold disabled:opacity-40"
                  >
                    Confirm Dismissal
                  </button>
                </div>
              )}

              {inc.dismiss_reason && (
                <p className="font-mono text-xs text-amber-300">Dismiss Reason: {inc.dismiss_reason}</p>
              )}
              <p className="font-mono text-[11px] text-slate-400 pt-1">
                Correlation why: {inc.correlation_summary}
              </p>
            </div>

            {/* Optional Read-Only AI Brief */}
            <div className="glass-panel rounded-lg p-5 border border-purple-500/25 space-y-3">
              <div className="flex items-center justify-between">
                <h2 className="font-mono text-xs uppercase text-purple-300">
                  AI Incident Brief (Read-Only · {brief?.provider || 'deterministic'})
                </h2>
                <button
                  onClick={handleRegenerateBrief}
                  className="font-mono text-[10px] text-purple-300 hover:underline"
                >
                  Refresh Brief
                </button>
              </div>
              {brief ? (
                <div className="space-y-2 font-mono text-[11px] text-slate-300">
                  <p className="leading-relaxed text-white">{brief.summary}</p>
                  <div>
                    <div className="text-purple-300 font-bold mb-1">Uncertainties:</div>
                    {(brief.uncertainties || []).map((u: string, i: number) => (
                      <div key={i} className="text-amber-200/90">• {u}</div>
                    ))}
                  </div>
                  <div>
                    <div className="text-purple-300 font-bold mb-1">Suggested Steps:</div>
                    {(brief.suggested_steps || []).slice(0, 3).map((s: string, i: number) => (
                      <div key={i}>• {s}</div>
                    ))}
                  </div>
                  <div className="flex flex-wrap gap-1.5 pt-1">
                    {(brief.cited_event_ids || []).map((evId: number) => (
                      <button
                        key={evId}
                        onClick={() => jumpToEvent(evId)}
                        className="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-200 hover:bg-purple-500/35 text-[10px]"
                      >
                        [event:{evId}]
                      </button>
                    ))}
                  </div>
                </div>
              ) : (
                <p className="font-mono text-xs text-slate-400">No brief available.</p>
              )}
            </div>
          </div>

          {/* Separated Rule Evidence vs Model Evidence vs Zeek Context */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Rule Evidence */}
            <div className="glass-panel rounded-lg p-5 border border-amber-500/20 space-y-3">
              <h2 className="font-mono text-xs uppercase text-amber-300">
                Rule & Signature Evidence ({(data.rule_evidence || []).length})
              </h2>
              {(data.rule_evidence || []).length === 0 ? (
                <p className="font-mono text-xs text-slate-500">No Suricata/DPI rule alerts attached.</p>
              ) : (
                data.rule_evidence.map((r) => (
                  <div key={r.event_id} className="p-3 rounded bg-black/40 border border-white/10 font-mono text-[11px] space-y-1">
                    <div className="flex justify-between text-amber-300 font-bold">
                      <span>{r.detector} (SID {r.rule_id || 'N/A'})</span>
                      <button onClick={() => jumpToEvent(r.event_id)} className="underline text-[10px]">
                        Event #{r.event_id}
                      </button>
                    </div>
                    <div className="text-white">{r.rule_signature}</div>
                    <div className="text-slate-400 text-[10px]">Evidence: {r.evidence_ref}</div>
                  </div>
                ))
              )}
            </div>

            {/* Model Evidence (Feature Attribution vs Heuristics) */}
            <div className="glass-panel rounded-lg p-5 border border-cyan-500/20 space-y-3">
              <h2 className="font-mono text-xs uppercase text-[#00f2ff]">
                ML Model Evidence ({(data.model_evidence || []).length})
              </h2>
              {(data.model_evidence || []).length === 0 ? (
                <p className="font-mono text-xs text-slate-500">No ML flow classifications attached.</p>
              ) : (
                data.model_evidence.map((m) => (
                  <div key={m.event_id} className="p-3 rounded bg-black/40 border border-white/10 font-mono text-[11px] space-y-2">
                    <div className="flex justify-between items-center">
                      <span className="text-[#00f2ff] font-bold">
                        {m.predicted_label} ({m.detector})
                      </span>
                      <button onClick={() => jumpToEvent(m.event_id)} className="underline text-[10px] text-cyan-300">
                        Event #{m.event_id}
                      </button>
                    </div>
                    <div className="flex gap-4 text-[10px]">
                      <span className="text-emerald-300">
                        Model Confidence: {m.confidence !== null && m.confidence !== undefined ? `${(m.confidence * 100).toFixed(1)}%` : 'N/A'}
                      </span>
                      <span className="text-red-300">Incident Severity: {m.incident_severity}</span>
                    </div>

                    {m.feature_attribution && m.feature_attribution.length > 0 && (
                      <div className="space-y-1">
                        <div className="text-[10px] text-slate-400">
                          Tree Feature Attribution ({m.attribution_method}):
                        </div>
                        {m.feature_attribution.slice(0, 4).map((fa, i: number) => (
                          <div key={i} className="flex justify-between text-[10px] text-slate-300">
                            <span>{fa.feature}</span>
                            <span className={fa.contribution >= 0 ? 'text-red-300' : 'text-emerald-300'}>
                              {fa.contribution >= 0 ? '+' : ''}
                              {fa.contribution.toFixed(4)}
                            </span>
                          </div>
                        ))}
                      </div>
                    )}

                    {m.heuristic_checks && m.heuristic_checks.length > 0 && (
                      <div className="pt-1 border-t border-white/10 space-y-0.5">
                        <div className="text-[10px] text-amber-300">Threshold Checks (Heuristics Only):</div>
                        {m.heuristic_checks.map((hc, i: number) => (
                          <div key={i} className="text-[10px] text-slate-400">• {hc.detail}</div>
                        ))}
                      </div>
                    )}
                  </div>
                ))
              )}
            </div>

            {/* Read-Only Zeek Investigation Context */}
            <div className="glass-panel rounded-lg p-5 border border-emerald-500/20 space-y-3">
              <h2 className="font-mono text-xs uppercase text-emerald-300">
                Zeek Context — Read-Only ({(data.context_evidence || []).length})
              </h2>
              {(data.context_evidence || []).length === 0 ? (
                <p className="font-mono text-xs text-slate-500">No Zeek conn/dns context records linked.</p>
              ) : (
                data.context_evidence.map((c) => (
                  <div key={c.event_id} className="p-3 rounded bg-black/40 border border-white/10 font-mono text-[11px] space-y-1">
                    <div className="flex justify-between text-emerald-300 font-bold">
                      <span>{c.source}</span>
                      <button onClick={() => jumpToEvent(c.event_id)} className="underline text-[10px]">
                        Event #{c.event_id}
                      </button>
                    </div>
                    {(c.summary || []).map((line: string, i: number) => (
                      <div key={i} className="text-slate-300">{line}</div>
                    ))}
                    <div className="text-[10px] text-slate-500">{c.evidence_ref}</div>
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Simulated Containment Response Workflow */}
          <div className="glass-panel rounded-lg p-5 border border-purple-500/25">
            <div className="flex flex-wrap items-center justify-between gap-2 mb-4">
              <div>
                <h2 className="font-mono text-xs uppercase text-purple-300">
                  Simulated Containment Workflow (Audit Log · No Production Firewall Changes)
                </h2>
                <p className="font-mono text-[11px] text-slate-400">
                  Lifecycle: proposed → approved / rejected → simulated outcome. Repeated clicks are idempotent.
                </p>
              </div>
              <span className="px-2.5 py-1 rounded bg-amber-500/15 border border-amber-500/35 text-amber-300 font-mono text-[10px]">
                SIMULATED_ONLY
              </span>
            </div>

            <form onSubmit={handleProposeResponse} className="grid grid-cols-1 md:grid-cols-4 gap-3 mb-5 font-mono text-xs">
              <select
                value={actionType}
                onChange={(e) => setActionType(e.target.value)}
                className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
              >
                <option value="quarantine_ip">Simulate IP Quarantine</option>
                <option value="isolate_host">Simulate Host Isolation</option>
                <option value="rate_limit">Simulate Rate Limit</option>
              </select>
              <input
                required
                value={targetIp}
                onChange={(e) => setTargetIp(e.target.value)}
                placeholder="Target IP"
                className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
              />
              <input
                required
                value={responseReason}
                onChange={(e) => setResponseReason(e.target.value)}
                placeholder="Reason for proposal..."
                className="px-3 py-2 rounded bg-black/50 border border-white/15 text-white"
              />
              <button
                type="submit"
                className="px-4 py-2 rounded bg-purple-500 text-white font-bold hover:bg-purple-400"
              >
                Propose Simulated Action
              </button>
            </form>

            <div className="space-y-2">
              {(data.responses || []).length === 0 ? (
                <p className="font-mono text-xs text-slate-500">No response actions proposed for this incident yet.</p>
              ) : (
                data.responses.map((r) => (
                  <div key={r.id} className="p-3 rounded bg-black/40 border border-white/10 font-mono text-xs flex flex-wrap items-center justify-between gap-3">
                    <div className="space-y-1">
                      <div className="flex items-center gap-2">
                        <span className="px-2 py-0.5 rounded bg-purple-500/20 text-purple-200 uppercase text-[10px]">
                          {r.status}
                        </span>
                        <span className="text-white font-bold">
                          {r.action_type} → {r.target_ip}
                        </span>
                        <span className="text-amber-300 text-[10px]">{r.outcome_label}</span>
                      </div>
                      <div className="text-[11px] text-slate-400">
                        Actor: {r.actor} · Time: {r.created_at} · Reason: {r.reason}
                      </div>
                    </div>

                    {r.status === 'proposed' && (
                      <div className="flex flex-wrap items-center gap-2">
                        <input
                          value={decisionReason}
                          onChange={(e) => setDecisionReason(e.target.value)}
                          placeholder="Approval/rejection reason..."
                          className="px-2.5 py-1 rounded bg-black/60 border border-white/20 text-[11px] text-white"
                        />
                        <button
                          onClick={() => handleResponseDecision(r.id, 'approve')}
                          className="px-2.5 py-1 rounded bg-emerald-500/20 border border-emerald-500/40 text-emerald-300 text-[11px]"
                        >
                          Approve & Simulate
                        </button>
                        <button
                          onClick={() => handleResponseDecision(r.id, 'reject')}
                          className="px-2.5 py-1 rounded bg-red-500/20 border border-red-500/40 text-red-300 text-[11px]"
                        >
                          Reject
                        </button>
                      </div>
                    )}
                    {r.status === 'simulated' && (
                      <button
                        onClick={() => handleResponseDecision(r.id, 'release')}
                        className="px-2.5 py-1 rounded border border-cyan-400/40 text-cyan-300 text-[11px]"
                      >
                        Release Simulated Hold
                      </button>
                    )}
                  </div>
                ))
              )}
            </div>
          </div>

          {/* Chronological Event Timeline + Analyst Feedback */}
          <div className="glass-panel rounded-lg p-5 border border-cyan-500/15">
            <h2 className="font-mono text-xs uppercase text-[#00f2ff] mb-4">
              Chronological Event Timeline & Analyst Feedback ({(data.timeline || []).length})
            </h2>
            <div className="space-y-3">
              {(data.timeline || []).map((ev) => (
                <div
                  key={ev.id}
                  id={`timeline-event-${ev.id}`}
                  className={`p-4 rounded border font-mono text-xs transition-colors ${
                    highlightedEventId === ev.id
                      ? 'bg-cyan-500/10 border-[#00f2ff]'
                      : 'bg-black/40 border-white/10'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="px-1.5 py-0.5 rounded bg-white/10 text-cyan-300">Event #{ev.id}</span>
                      <span className="text-slate-400">{ev.timestamp}</span>
                      <span className="px-1.5 py-0.5 rounded bg-purple-500/20 text-purple-200">{ev.source}</span>
                      <span className={ev.is_attack ? 'text-red-300 font-bold' : 'text-emerald-300'}>
                        {ev.normalized_label}
                      </span>
                    </div>
                    <span className="text-[10px] text-slate-400">{ev.evidence_ref}</span>
                  </div>

                  <div className="text-[11px] text-slate-300 mb-2">
                    {ev.src_ip || '?'}:{ev.src_port ?? '?'} → {ev.dst_ip || '?'}:{ev.dst_port ?? '?'} ({ev.protocol || '?'})
                    {ev.flow_id ? ` · flow_id=${ev.flow_id}` : ''}
                    {ev.correlation_reason ? ` · ${ev.correlation_reason}` : ''}
                  </div>

                  {ev.missing_fields && ev.missing_fields.length > 0 && (
                    <div className="text-[10px] text-amber-300 mb-2">
                      Missing fields preserved: {ev.missing_fields.join(', ')}
                    </div>
                  )}

                  {/* Feedback Controls */}
                  <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-white/10">
                    <span className="text-[10px] text-slate-400">Analyst Verdict (stored separate from eval labels):</span>
                    <input
                      value={feedbackNotes[ev.id] || ''}
                      onChange={(e) => setFeedbackNotes({ ...feedbackNotes, [ev.id]: e.target.value })}
                      placeholder="Optional note..."
                      className="px-2 py-1 rounded bg-black/50 border border-white/15 text-[11px] text-white"
                    />
                    {(['confirmed', 'false_positive', 'uncertain'] as const).map((v) => (
                      <button
                        key={v}
                        onClick={() => handleFeedback(ev.id, v)}
                        className="px-2 py-1 rounded border border-white/15 hover:border-[#00f2ff] text-[10px] text-slate-200"
                      >
                        {v}
                      </button>
                    ))}
                    {ev.feedback && ev.feedback.length > 0 && (
                      <span className="text-[10px] text-emerald-300 ml-2">
                        Latest: {ev.feedback[0].verdict} by {ev.feedback[0].analyst_email}
                      </span>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </AppShell>
  );
}
