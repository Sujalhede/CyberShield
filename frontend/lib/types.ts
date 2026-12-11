export interface AssetItem {
  id: number;
  hostname: string;
  ip_address: string;
  owner: string;
  location: string;
  criticality: string;
  os_info?: string | null;
  notes?: string | null;
  is_demo?: boolean;
  open_incident_count?: number;
}

export interface PriorityBreakdown {
  asset_criticality?: string;
  asset_criticality_points?: number;
  max_event_risk?: number;
  evidence_risk_points?: number;
  multi_detector_corroboration?: boolean;
  corroboration_points?: number;
  attack_event_count?: number;
  volume_points?: number;
  total_priority_score?: number;
  note?: string;
}

export interface IncidentItem {
  id: number;
  incident_uid: string;
  title: string;
  status: string;
  severity: string;
  priority_score: number;
  priority_breakdown?: PriorityBreakdown;
  asset_id?: number | null;
  asset?: AssetItem | null;
  primary_ip: string;
  owner?: string | null;
  detector_sources?: string[];
  stream_mode: string;
  scenario_id?: string | null;
  correlation_window_sec?: number;
  correlation_summary?: string;
  first_seen: string;
  last_seen: string;
  event_count: number;
  max_confidence?: number | null;
  dismiss_reason?: string | null;
  resolution_notes?: string | null;
}

export interface FeatureAttribution {
  feature: string;
  contribution: number;
  direction: string;
}

export interface HeuristicCheck {
  method: string;
  feature: string;
  detail: string;
}

export interface EventExplanation {
  method?: string;
  summary?: string[];
  explanation?: string[];
  attribution_method?: string;
  feature_attribution?: FeatureAttribution[];
  heuristic_checks?: HeuristicCheck[];
  heuristic_label?: string;
}

export interface EventFeedback {
  id: number;
  event_id: number;
  analyst_email: string;
  verdict: string;
  note?: string | null;
  created_at: string;
}

export interface NetworkEventItem {
  id: number;
  event_uid: string;
  timestamp: string;
  source: string;
  stream_mode: string;
  scenario_id?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  src_port?: number | null;
  dst_port?: number | null;
  protocol?: string | null;
  flow_id?: string | null;
  ip: string;
  label: string;
  normalized_label: string;
  raw_label?: string | null;
  is_attack: boolean;
  confidence?: number | null;
  severity: string;
  risk_score: number;
  rule_id?: string | null;
  rule_signature?: string | null;
  evidence_ref?: string | null;
  missing_fields?: string[];
  correlation_reason?: string | null;
  explanation?: EventExplanation;
  feedback?: EventFeedback[];
  agent_action?: { action: string };
}

export interface RuleEvidenceItem {
  event_id: number;
  timestamp: string;
  detector: string;
  rule_id?: string | null;
  rule_signature?: string | null;
  severity: string;
  evidence_ref?: string | null;
}

export interface ModelEvidenceItem {
  event_id: number;
  timestamp: string;
  detector: string;
  detector_version?: string | null;
  predicted_label: string;
  confidence?: number | null;
  incident_severity: string;
  attribution_method: string;
  feature_attribution?: FeatureAttribution[];
  heuristic_checks?: HeuristicCheck[];
}

export interface ContextEvidenceItem {
  event_id: number;
  timestamp: string;
  source: string;
  evidence_ref?: string | null;
  summary?: string[];
}

export interface ResponseRecordItem {
  id: number;
  incident_id?: number | null;
  action_type: string;
  target_ip: string;
  target_hostname?: string | null;
  status: string;
  outcome_label: string;
  is_simulated: boolean;
  actor: string;
  reason: string;
  duration_minutes: number;
  created_at: string;
}

export interface IncidentBrief {
  provider: string;
  readonly: boolean;
  summary: string;
  uncertainties?: string[];
  suggested_steps?: string[];
  cited_event_ids?: number[];
}

export interface IncidentDetailResponse {
  incident: IncidentItem;
  timeline: NetworkEventItem[];
  rule_evidence: RuleEvidenceItem[];
  model_evidence: ModelEvidenceItem[];
  context_evidence: ContextEvidenceItem[];
  responses: ResponseRecordItem[];
  ai_brief?: IncidentBrief;
}

export interface ScenarioSummary {
  scenario_id: string;
  name: string;
  description: string;
  event_count: number;
  is_synthetic_demo: boolean;
}

export interface ReplayStatus {
  status: string;
  scenario_id?: string | null;
  speed: number;
  cursor: number;
  total_events: number;
}

export interface ModeBenchmarkMetrics {
  mode: string;
  incident_precision: number;
  incident_recall: number;
  incident_f1: number;
  false_alerts_per_monitored_hour: number;
  time_to_detect: {
    detected_incident_count: number;
    missed_incident_count: number;
    missed_incident_ids: string[];
    mean_seconds: number | null;
  };
  per_class?: Record<
    string,
    {
      support: number;
      recall: number;
      sample_size_warning?: string | null;
    }
  >;
}

export interface OutcomeExample {
  gt_id: string;
  attack_class: string;
  target_ip: string;
  description?: string;
}

export interface BenchmarkRunItem {
  id: number;
  run_uid: string;
  scenario_id: string;
  is_synthetic_demo: boolean;
  fusion_policy?: { policy?: string };
  thresholds?: { ml_threshold?: number };
  detector_versions?: { rf_baseline?: string };
  limitations?: string[];
  metrics: {
    suricata_only: ModeBenchmarkMetrics;
    ml_only: ModeBenchmarkMetrics;
    hybrid: ModeBenchmarkMetrics;
    rf_baseline_only?: ModeBenchmarkMetrics | null;
    outcome_examples?: Record<string, OutcomeExample[]>;
  };
}

export interface ThresholdEvalSummary {
  dataset_id: string;
  sample_count: number;
  threshold: number;
  precision: number;
  recall: number;
  fp: number;
}

export interface ThresholdPreviewResponse {
  note: string;
  current_active: ThresholdEvalSummary;
  preview: ThresholdEvalSummary;
  delta: { precision: number; recall: number; fp: number; fn: number };
}

export interface DetectorHealthResponse {
  status: string;
  active_detector: string;
  model_version: string;
  last_event_time?: string | null;
  inference_latency_ms: number;
  p95_latency_ms: number;
  missing_feature_rate: number;
  failed_predictions: number;
  total_predictions: number;
  incomplete_evidence: boolean;
  warnings?: string[];
  detectors?: Array<{
    detector_name: string;
    model_version: string;
    status: string;
    error?: string | null;
  }>;
  feature_drift?: {
    status: string;
    sample_count: number;
    features?: Record<
      string,
      {
        reference_mean: number;
        recent_mean: number;
        z_shift: number;
        drifted: boolean;
      }
    >;
  };
}

export interface StatsSummary {
  total_flows: number;
  attacks_detected: number;
  ips_blocked: number;
  threat_level: string;
  response_mode: string;
}

export interface ImportSummary {
  status: string;
  imported_count?: number;
  deduplicated_count?: number;
  errors?: Array<{ line: number; error: string }>;
}

export function extractErrorMessage(err: unknown, fallback: string): string {
  const maybeErr = err as { response?: { data?: { detail?: unknown } } };
  const detail = maybeErr?.response?.data?.detail;
  if (typeof detail === 'string') return detail;
  if (Array.isArray(detail)) {
    return detail.map((d: { msg?: string }) => d.msg || JSON.stringify(d)).join('; ');
  }
  return fallback;
}
