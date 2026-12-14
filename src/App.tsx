import React, { useEffect, useRef, useState } from 'react';
import {
  Terminal as TerminalIcon,
  FileText,
  Layers,
  Activity,
  GitBranch,
  Play,
  Square,
  Save,
} from 'lucide-react';
import { CatalogModulesView } from './components/CatalogModulesView';
import { LogsTraceabilityView } from './components/LogsTraceabilityView';
import { DiagnosticsGuideView } from './components/DiagnosticsGuideView';
import { TelemetryCorrelationView } from './components/TelemetryCorrelationView';
import type {
  CatalogItem,
  Difficulty,
  KnowledgeModule,
  LabStatusResponse,
  StorylineOption,
  TerminalHistoryEntry,
} from './types';

type NavTab = 'investigate' | 'telemetry' | 'logs' | 'catalog' | 'diagnostics';

const ALL_DEFAULT_MODULES = ['g1', 'g2', 'g3', 'g6', 'g7', 'g8', 'g9', 'g10', 'g11', 'g12'];

const QUICK_COMMANDS = [
  'cat ~/stock/asignacion_revision.txt',
  'lab-telemetry capabilities',
  'lab-telemetry correlate',
  'lab-telemetry fim',
  'lab-telemetry tampering',
  'ps -ef',
  'ss -tulnap',
  'systemctl list-units --all',
  'journalctl -p warning',
  'lastb',
  'dpkg -V lab-integridad-demo',
];

const NOTES_TEMPLATE = `Módulo:            G5 / G9-G12
Escenario:         
Hipótesis inicial: 
Evidencias correlacionadas:
  - (fuente, marca de tiempo, identidad, PID/IP, conclusión)
Actividad legítima descartada:
Persistencia/mecanismo:
Contención propuesta:
`;

const EMPTY_STATUS: LabStatusResponse = {
  active: false,
  hostname: 'srv-ops-01',
  difficulty: null,
  storyline: 'auto',
  modules: ALL_DEFAULT_MODULES,
  scenarioId: null,
  assignmentText: '',
  reportContext: null,
  manifest: null,
  engineLogs: [],
  containerBootLogs: [],
  analystLogs: {
    syslog: [],
    authLog: [],
    cronLog: [],
    journalUnits: {},
  },
  telemetry: {
    capabilities: {
      telemetry_mode: 'container_restricted_fim_proc',
      auditd_available: false,
      inotify_available: true,
      tcpdump_usable: false,
      nft_usable: false,
      documented_limitations: [],
    },
    events: [],
    correlations: [],
    countsByCategory: {},
    countsBySeverity: {},
    countsByProvenance: {},
    identityAnomalies: [],
    fimAlerts: [],
    tamperFindings: [],
    processes: [],
    finishedProcesses: [],
    connections: [],
  },
  notesText: '',
};

export default function App() {
  const [activeTab, setActiveTab] = useState<NavTab>('investigate');
  const [difficulty, setDifficulty] = useState<Difficulty>('facil');
  const [storyline, setStoryline] = useState<StorylineOption>('auto');
  const [selectedModules, setSelectedModules] = useState<string[]>(ALL_DEFAULT_MODULES);
  const [status, setStatus] = useState<LabStatusResponse>(EMPTY_STATUS);
  const [catalog, setCatalog] = useState<CatalogItem[]>([]);
  const [modules, setModules] = useState<KnowledgeModule[]>([]);
  const [revealManifest, setRevealManifest] = useState(false);

  const [asciiBanner, setAsciiBanner] = useState<string>('');
  const [cmdInput, setCmdInput] = useState('');
  const [terminalHistory, setTerminalHistory] = useState<TerminalHistoryEntry[]>([]);
  const [notesDraft, setNotesDraft] = useState('');
  const [notesSavedAt, setNotesSavedAt] = useState<string | null>(null);

  const [busyGenerate, setBusyGenerate] = useState(false);
  const [busyStop, setBusyStop] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [rightPanelMode, setRightPanelMode] = useState<'order' | 'notes'>('order');

  const terminalEndRef = useRef<HTMLDivElement>(null);

  const fetchStatus = async (showManifest = revealManifest) => {
    try {
      const res = await fetch(`/api/lab/status?revealManifest=${showManifest ? '1' : '0'}`);
      if (!res.ok) throw new Error('Error consultando estado');
      const data = (await res.json()) as LabStatusResponse;
      setStatus(data);
      setNotesDraft((prev) => prev || data.notesText || NOTES_TEMPLATE);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Error consultando el servidor.');
    }
  };

  useEffect(() => {
    fetch('/api/lab/overview')
      .then((r) => r.json())
      .then((data: { catalog: CatalogItem[]; modules: KnowledgeModule[] }) => {
        setCatalog(data.catalog || []);
        setModules(data.modules || []);
      })
      .catch(() => {});
    fetch('/assets/aistudio/ascii-art-1797202837998_c8159d68.txt')
      .then((r) => (r.ok ? r.text() : ''))
      .then((txt) => {
        if (txt) setAsciiBanner(txt.trimEnd());
      })
      .catch(() => {});
    void fetchStatus(false);
  }, []);

  useEffect(() => {
    terminalEndRef.current?.scrollIntoView({ behavior: 'smooth' });
  }, [terminalHistory]);

  const handleGenerate = async () => {
    setBusyGenerate(true);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/lab/generate?revealManifest=${revealManifest ? '1' : '0'}`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ difficulty, storyline, modules: selectedModules }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || 'No se pudo generar el escenario');
      }
      const nextStatus = data as LabStatusResponse;
      setStatus(nextStatus);
      setTerminalHistory([
        {
          id: `${Date.now()}`,
          command: 'cat /etc/motd',
          output: asciiBanner ? asciiBanner : '(sin banner)',
          exitCode: 0,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
      setNotesDraft(
        NOTES_TEMPLATE.replace('Escenario:         ', `Escenario:         ${nextStatus.scenarioId ?? ''}`)
      );
      setActiveTab('investigate');
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Fallo generando el escenario.');
    } finally {
      setBusyGenerate(false);
    }
  };

  const handleStop = async () => {
    setBusyStop(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/lab/stop', { method: 'POST' });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || 'Error deteniendo el laboratorio');
      setStatus(data as LabStatusResponse);
      setTerminalHistory([]);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Error deteniendo el laboratorio.');
    } finally {
      setBusyStop(false);
    }
  };

  const executeTerminalCommand = async (rawCmd: string) => {
    const trimmed = rawCmd.trim();
    if (!trimmed) return;
    if (trimmed === 'clear') {
      setTerminalHistory([]);
      setCmdInput('');
      return;
    }

    try {
      const res = await fetch('/api/lab/terminal', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ command: trimmed }),
      });
      const data = (await res.json()) as { output: string; exitCode: number };
      setTerminalHistory((prev) => [
        ...prev,
        {
          id: `${Date.now()}-${Math.random()}`,
          command: trimmed,
          output: data.output,
          exitCode: data.exitCode,
          timestamp: new Date().toLocaleTimeString(),
        },
      ]);
      setCmdInput('');
    } catch {
      setErrorMsg('Error comunicando con la terminal simulada.');
    }
  };

  const handleSaveNotes = async () => {
    try {
      const res = await fetch('/api/lab/notes', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ notes: notesDraft }),
      });
      if (res.ok) {
        setNotesSavedAt(new Date().toLocaleTimeString());
      }
    } catch {
      setErrorMsg('No se pudieron guardar las notas.');
    }
  };

  const handleToggleModule = (modId: string) => {
    setSelectedModules((prev) =>
      prev.includes(modId) ? prev.filter((m) => m !== modId) : [...prev, modId]
    );
  };

  const handleToggleManifest = async () => {
    const next = !revealManifest;
    setRevealManifest(next);
    await fetchStatus(next);
  };

  const navItems: { id: NavTab; label: string; icon: React.ReactNode }[] = [
    { id: 'investigate', label: 'Consola de investigación', icon: <TerminalIcon className="w-4 h-4" /> },
    { id: 'telemetry', label: 'Telemetría y correlación', icon: <GitBranch className="w-4 h-4" /> },
    { id: 'logs', label: 'Logs y trazabilidad', icon: <Activity className="w-4 h-4" /> },
    { id: 'catalog', label: 'Catálogo G5 y módulos', icon: <Layers className="w-4 h-4" /> },
    { id: 'diagnostics', label: 'Diagnóstico y guía SOC', icon: <FileText className="w-4 h-4" /> },
  ];

  return (
    <div className="min-h-screen flex bg-slate-50 text-slate-900">
      <aside className="w-64 shrink-0 bg-white border-r border-slate-200 flex flex-col justify-between">
        <div>
          <div className="h-14 px-5 flex items-center border-b border-slate-200">
            <span className="text-sm font-bold tracking-tight text-slate-900 whitespace-nowrap">
              linux-incident-lab
            </span>
          </div>

          <nav className="p-3 space-y-1">
            {navItems.map((item) => {
              const active = activeTab === item.id;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setActiveTab(item.id)}
                  className={`w-full flex items-center gap-2.5 px-3 py-2 text-sm rounded-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-slate-900 text-white font-medium'
                      : 'text-slate-700 hover:bg-slate-100'
                  }`}
                >
                  {item.icon}
                  <span className="truncate">{item.label}</span>
                </button>
              );
            })}
          </nav>

          <div className="px-4 py-4 mt-2 border-t border-slate-200 space-y-3">
            <div>
              <div className="text-xs font-medium text-slate-500 mb-1.5">
                Dificultad del escenario
              </div>
              <div className="grid grid-cols-2 gap-1 bg-slate-100 p-1 rounded-md">
                {(
                  [
                    ['facil', 'Fácil'],
                    ['medio', 'Medio'],
                    ['dificil', 'Difícil'],
                    ['experto', 'Experto'],
                  ] as const
                ).map(([val, label]) => (
                  <button
                    key={val}
                    type="button"
                    onClick={() => setDifficulty(val)}
                    className={`py-1.5 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                      difficulty === val
                        ? 'bg-white text-slate-900 shadow-sm'
                        : 'text-slate-600 hover:text-slate-900'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>
            </div>

            <div>
              <label htmlFor="storyline-select" className="block text-xs font-medium text-slate-500 mb-1.5">
                Escenario narrativo (A–E)
              </label>
              <select
                id="storyline-select"
                value={storyline}
                onChange={(e) => setStoryline(e.target.value as StorylineOption)}
                className="w-full border border-slate-300 rounded-md px-2.5 py-1.5 text-xs bg-white text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="auto">Automático (por dificultad)</option>
                <option value="A">A · Compromiso de cuenta</option>
                <option value="B">B · Persistencia de servicio</option>
                <option value="C">C · Abuso de privilegios</option>
                <option value="D">D · Manipulación de logs</option>
                <option value="E">E · Falso positivo legítimo</option>
              </select>
            </div>

            {status.active && (
              <button
                type="button"
                onClick={handleStop}
                disabled={busyStop}
                className="w-full flex items-center justify-center gap-2 px-3 py-2 text-xs font-medium rounded-md border border-slate-300 text-slate-700 bg-white hover:bg-slate-50 disabled:opacity-50 whitespace-nowrap"
              >
                <Square className="w-3.5 h-3.5" />
                <span>{busyStop ? 'Deteniendo...' : 'Detener laboratorio'}</span>
              </button>
            )}
          </div>
        </div>

        <div className="p-4 border-t border-slate-200 text-xs text-slate-500 space-y-1">
          <div className="font-mono text-slate-700">auditor@{status.hostname}</div>
          <div>
            {status.active ? 'Escenario activo' : 'Sin escenario activo'} ·{' '}
            <span className="font-mono">{selectedModules.length}</span> módulos
          </div>
        </div>
      </aside>

      <div className="flex-1 flex flex-col min-w-0">
        <header className="h-14 px-6 bg-white border-b border-slate-200 flex items-center justify-between gap-8">
          <div className="flex items-center gap-2 text-sm text-slate-600 truncate">
            <span className="font-medium text-slate-900">Nodos</span>
            <span aria-hidden="true">/</span>
            <span className="font-mono text-xs text-slate-700">srv-ops-01</span>
            {status.scenarioId && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-xs text-slate-500">{status.scenarioId}</span>
              </>
            )}
          </div>

          <button
            type="button"
            onClick={handleGenerate}
            disabled={busyGenerate}
            className="flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-md bg-blue-700 text-white hover:bg-blue-800 disabled:opacity-50 transition-colors whitespace-nowrap shrink-0"
          >
            <Play className="w-3.5 h-3.5" />
            <span>{busyGenerate ? 'Preparando...' : 'Generar escenario'}</span>
          </button>
        </header>

        <main className="flex-1 p-6 max-w-[1400px] w-full mx-auto space-y-6">
          {errorMsg && (
            <div className="bg-red-50 border border-red-200 text-red-800 px-4 py-3 rounded-md text-sm flex items-center justify-between gap-4">
              <span>{errorMsg}</span>
              <button
                type="button"
                onClick={() => setErrorMsg(null)}
                className="text-xs font-medium underline whitespace-nowrap"
              >
                Cerrar
              </button>
            </div>
          )}

          {activeTab === 'investigate' && (
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
                <div>
                  {status.active ? (
                    <span>
                      Estado: <strong className="text-emerald-700">Activo</strong> · Dificultad{' '}
                      <strong className="text-slate-900">{status.difficulty}</strong> · Referencia{' '}
                      <span className="font-mono text-slate-800">{status.scenarioId}</span> · Módulos{' '}
                      <span className="font-mono">{status.modules.join(', ')}</span>
                    </span>
                  ) : (
                    <span>
                      Estado: <strong className="text-slate-800">Detenido</strong> · Elige una dificultad y pulsa{' '}
                      <strong>Generar escenario</strong> para ejecutar{' '}
                      <code className="font-mono">engine/scenario_generator.sh</code>.
                    </span>
                  )}
                </div>
              </div>

              <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-stretch">
                <section className="xl:col-span-7 bg-slate-950 text-slate-100 rounded-lg border border-slate-800 flex flex-col min-h-[34rem]">
                  <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-4">
                    <span className="font-mono text-xs text-slate-300">
                      auditor@{status.hostname}:~
                    </span>
                    <button
                      type="button"
                      onClick={() => setTerminalHistory([])}
                      className="text-xs text-slate-400 hover:text-white whitespace-nowrap"
                    >
                      Limpiar consola
                    </button>
                  </div>

                  <div className="px-4 py-2.5 border-b border-slate-800/80 flex flex-wrap gap-1.5">
                    {QUICK_COMMANDS.map((qCmd) => (
                      <button
                        key={qCmd}
                        type="button"
                        onClick={() => void executeTerminalCommand(qCmd)}
                        className="px-2 py-1 text-[11px] font-mono rounded bg-slate-900 text-slate-300 hover:bg-slate-800 hover:text-white border border-slate-800 whitespace-nowrap transition-colors"
                      >
                        {qCmd}
                      </button>
                    ))}
                  </div>

                  <div className="flex-1 p-4 font-mono text-xs overflow-y-auto space-y-3 max-h-[26rem]">
                    {terminalHistory.length === 0 ? (
                      <div className="text-slate-400 leading-relaxed space-y-3">
                        {asciiBanner && (
                          <pre className="text-[8px] leading-[1.05] text-slate-300 overflow-x-auto select-none">
                            {asciiBanner}
                          </pre>
                        )}
                        <div>
                          {status.active
                            ? 'Sesión lista. Escribe "help" o selecciona un comando rápido arriba para comenzar la investigación SOC L1.'
                            : 'Laboratorio en espera. Pulsa "Generar escenario" arriba a la derecha para inicializar srv-ops-01.'}
                        </div>
                      </div>
                    ) : (
                      terminalHistory.map((entry) => (
                        <div key={entry.id} className="space-y-1">
                          <div className="text-emerald-400">
                            auditor@{status.hostname}:~$ <span className="text-white">{entry.command}</span>
                          </div>
                          {entry.output && (
                            <pre className="text-slate-200 whitespace-pre-wrap break-words leading-relaxed">
                              {entry.output}
                            </pre>
                          )}
                        </div>
                      ))
                    )}
                    <div ref={terminalEndRef} />
                  </div>

                  <form
                    onSubmit={(e) => {
                      e.preventDefault();
                      void executeTerminalCommand(cmdInput);
                    }}
                    className="px-4 py-3 border-t border-slate-800 flex items-center gap-2"
                  >
                    <span className="font-mono text-xs text-emerald-400 shrink-0">
                      auditor@{status.hostname}:~$
                    </span>
                    <input
                      type="text"
                      value={cmdInput}
                      onChange={(e) => setCmdInput(e.target.value)}
                      placeholder="Escribe un comando Linux (ej. systemctl status, journalctl -p warning, help)..."
                      className="flex-1 bg-transparent text-xs font-mono text-white placeholder-slate-500 focus:outline-none"
                    />
                    <button
                      type="submit"
                      className="px-3 py-1.5 text-xs font-medium rounded bg-slate-800 text-slate-100 hover:bg-slate-700 whitespace-nowrap"
                    >
                      Ejecutar
                    </button>
                  </form>
                </section>

                <section className="xl:col-span-5 bg-white border border-slate-200 rounded-lg flex flex-col min-h-[34rem]">
                  <div className="px-4 py-3 border-b border-slate-200 flex items-center justify-between gap-4">
                    <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-md">
                      <button
                        type="button"
                        onClick={() => setRightPanelMode('order')}
                        className={`px-3 py-1 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                          rightPanelMode === 'order'
                            ? 'bg-white text-slate-900 shadow-sm'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Orden de trabajo
                      </button>
                      <button
                        type="button"
                        onClick={() => setRightPanelMode('notes')}
                        className={`px-3 py-1 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                          rightPanelMode === 'notes'
                            ? 'bg-white text-slate-900 shadow-sm'
                            : 'text-slate-600 hover:text-slate-900'
                        }`}
                      >
                        Notas SOC L1
                      </button>
                    </div>

                    {rightPanelMode === 'notes' && (
                      <button
                        type="button"
                        onClick={handleSaveNotes}
                        className="flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded bg-slate-900 text-white hover:bg-slate-800 whitespace-nowrap"
                      >
                        <Save className="w-3.5 h-3.5" />
                        <span>Guardar notas</span>
                      </button>
                    )}
                  </div>

                  {rightPanelMode === 'order' ? (
                    <div className="p-4 flex-1 overflow-y-auto">
                      {status.assignmentText ? (
                        <pre className="text-xs font-mono text-slate-800 whitespace-pre-wrap leading-relaxed">
                          {status.assignmentText}
                        </pre>
                      ) : (
                        <div className="text-sm text-slate-500 py-10 text-center">
                          Aquí aparecerá <code className="font-mono text-xs">~/stock/asignacion_revision.txt</code>{' '}
                          generada por <code className="font-mono text-xs">ai/narrator.py</code> al iniciar un escenario.
                        </div>
                      )}
                    </div>
                  ) : (
                    <div className="p-4 flex-1 flex flex-col gap-2">
                      <div className="flex items-center justify-between text-xs text-slate-500">
                        <span className="font-mono">~/notas_investigacion/hallazgos.txt</span>
                        {notesSavedAt && <span>Guardado a las {notesSavedAt}</span>}
                      </div>
                      <textarea
                        value={notesDraft}
                        onChange={(e) => setNotesDraft(e.target.value)}
                        className="flex-1 w-full rounded-md border border-slate-300 p-3 font-mono text-xs text-slate-800 focus:outline-none focus:ring-2 focus:ring-blue-600 resize-none min-h-[24rem]"
                      />
                    </div>
                  )}
                </section>
              </div>
            </div>
          )}

          {activeTab === 'telemetry' && <TelemetryCorrelationView status={status} />}

          {activeTab === 'logs' && (
            <LogsTraceabilityView
              status={status}
              revealManifest={revealManifest}
              onToggleManifest={() => void handleToggleManifest()}
            />
          )}

          {activeTab === 'catalog' && (
            <CatalogModulesView
              catalog={catalog}
              modules={modules}
              selectedModules={selectedModules}
              onToggleModule={handleToggleModule}
            />
          )}

          {activeTab === 'diagnostics' && <DiagnosticsGuideView />}
        </main>
      </div>
    </div>
  );
}
