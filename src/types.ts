export type Difficulty = 'facil' | 'medio' | 'dificil';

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
  theme_es: string;
  theme_en: string;
  categories: string[];
  subtle_hints: string[];
}

export interface LabManifest {
  scenario_id: string;
  difficulty: Difficulty;
  chain: string;
  anomalies: string[];
  false_positives: string;
}

export interface LabStatusResponse {
  active: boolean;
  hostname: string;
  difficulty: Difficulty | null;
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
  notesText: string;
}

export interface TerminalHistoryEntry {
  id: string;
  command: string;
  output: string;
  exitCode: number;
  timestamp: string;
}
