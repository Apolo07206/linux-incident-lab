export type Difficulty = 'facil' | 'medio' | 'dificil' | 'experto';

export type StorylineOption = 'auto' | 'A' | 'B' | 'C' | 'D' | 'E';

export type EventProvenance =
  | 'real_execution'
  | 'real_telemetry'
  | 'synthetic_event'
  | 'planted_evidence';

export type EventSeverity = 'info' | 'low' | 'medium' | 'high' | 'critical';

export interface CatalogItem {
  number: string;
  id: string;
  category: string;
  hint: string;
  filename: string;
  description: string;
}

export interface KnowledgeModule {
  id: string;
  dirName: string;
  title: string;
  summary: string;
}

export interface ReportContext {
  scenario_id: string;
  difficulty: Difficulty;
  storyline?: StorylineOption;
  theme_es: string;
  theme_en: string;
  categories: string[];
  subtle_hints: string[];
}

export interface LabManifest {
  scenario_id: string;
  difficulty: Difficulty;
  storyline?: StorylineOption;
  chain: string;
  anomalies: string[];
  false_positives: string;
}

export interface TelemetryEvent {
  id: string;
  timestamp: string;
  source: string;
  category: string;
  event_type: string;
  severity: EventSeverity;
  provenance: EventProvenance;
  host: string;
  user: string | null;
  uid: number | null;
  pid: number | null;
  ppid: number | null;
  src_ip: string | null;
  dst_ip: string | null;
  port: number | null;
  file_path: string | null;
  outcome: string;
  details: string;
  extra?: Record<string, unknown>;
  raw_event: string;
}

export interface CorrelationPivot {
  pivot_type: 'user' | 'ip' | 'pid' | 'file';
  pivot_value: string;
  categories: string[];
  users?: string[];
  event_count: number;
  max_severity: EventSeverity;
  event_ids: string[];
  summary: string;
}

export interface FimAlertItem {
  event_type: string;
  severity: EventSeverity;
  file_path: string;
  details: string;
  before?: Record<string, unknown>;
  after?: Record<string, unknown>;
}

export interface TamperFindingItem {
  event_type: string;
  severity: EventSeverity;
  file_path: string;
  details: string;
  missing_lines_sample?: string[];
}

export interface IdentityAnomalyItem {
  type: string;
  severity: EventSeverity;
  user?: string;
  uid?: number;
  file_path?: string;
  details: string;
}

export interface ProcessTelemetryItem {
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  user: string;
  stat: string;
  exe: string;
  cwd: string;
  cmdline: string;
  started_at: string;
  ended_at?: string;
}

export interface NetworkConnectionItem {
  proto: string;
  local_ip: string;
  local_port: number;
  remote_ip: string;
  remote_port: number;
  state: string;
  uid: number;
  user: string;
  pid: number | null;
  process: string | null;
}

export interface CapabilitySummary {
  telemetry_mode: 'auditd_plus_fim' | 'container_restricted_fim_proc';
  auditd_available: boolean;
  inotify_available: boolean;
  tcpdump_usable: boolean;
  nft_usable: boolean;
  documented_limitations: string[];
}

export interface TelemetrySnapshot {
  capabilities: CapabilitySummary;
  events: TelemetryEvent[];
  correlations: CorrelationPivot[];
  countsByCategory: Record<string, number>;
  countsBySeverity: Record<string, number>;
  countsByProvenance: Record<string, number>;
  identityAnomalies: IdentityAnomalyItem[];
  fimAlerts: FimAlertItem[];
  tamperFindings: TamperFindingItem[];
  processes: ProcessTelemetryItem[];
  finishedProcesses: ProcessTelemetryItem[];
  connections: NetworkConnectionItem[];
}

export interface LabStatusResponse {
  active: boolean;
  hostname: string;
  difficulty: Difficulty | null;
  storyline: StorylineOption;
  modules: string[];
  scenarioId: string | null;
  assignmentText: string;
  reportContext: ReportContext | null;
  manifest: LabManifest | null;
  engineLogs: string[];
  containerBootLogs: string[];
  analystLogs: {
    syslog: string[];
    authLog: string[];
    cronLog: string[];
    journalUnits: Record<string, string[]>;
  };
  telemetry: TelemetrySnapshot;
  notesText: string;
}

export interface TerminalHistoryEntry {
  id: string;
  command: string;
  output: string;
  exitCode: number;
  timestamp: string;
}
