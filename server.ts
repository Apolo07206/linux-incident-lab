import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';
import {
  buildSimulatedHostFromStaging,
  createEmptyHost,
  loadCatalogMetadata,
  loadKnowledgeModules,
  runSimulatedCommand,
  type SimulatedHost,
} from './src/server/labSimulator.js';
import type { Difficulty } from './src/types.js';

const execFileAsync = promisify(execFile);
const __dirname = path.dirname(fileURLToPath(import.meta.url));
const BASE_DIR = __dirname;
const PORT = Number(process.env.PORT || 3000);
const ENGINE_LOG_DIR = path.join(BASE_DIR, 'runtime', 'logs');
const ENGINE_LOG_FILE = path.join(ENGINE_LOG_DIR, 'lab-engine.log');

const ALLOWED_DIFFICULTIES = new Set<Difficulty>(['facil', 'medio', 'dificil']);
const ALLOWED_MODULES = new Set(['g1', 'g2', 'g3', 'g6', 'g7', 'g8']);

let activeHost: SimulatedHost = createEmptyHost();

function appendEngineLog(scope: string, message: string): void {
  try {
    fs.mkdirSync(ENGINE_LOG_DIR, { recursive: true });
    const ts = new Date().toISOString().replace('T', ' ').slice(0, 19);
    fs.appendFileSync(ENGINE_LOG_FILE, `${ts} [${scope}] ${message}\n`, 'utf-8');
  } catch {
    // Non-fatal
  }
}

function readEngineLogs(limit = 80): string[] {
  try {
    if (!fs.existsSync(ENGINE_LOG_FILE)) return [];
    const lines = fs.readFileSync(ENGINE_LOG_FILE, 'utf-8').trim().split('\n').filter(Boolean);
    return lines.slice(-limit);
  } catch {
    return [];
  }
}

function buildStatusPayload(includeManifest = false) {
  return {
    active: activeHost.active,
    hostname: activeHost.hostname,
    difficulty: activeHost.difficulty,
    modules: activeHost.modules,
    scenarioId: activeHost.scenarioId,
    assignmentText: activeHost.assignmentText,
    reportContext: activeHost.reportContext,
    manifest: includeManifest ? activeHost.manifest : null,
    engineLogs: readEngineLogs(),
    containerBootLogs: activeHost.containerBootLogs,
    analystLogs: {
      syslog: activeHost.syslog,
      authLog: activeHost.authLog,
      cronLog: activeHost.cronLog,
      journalUnits: activeHost.journalUnits,
    },
    notesText: activeHost.notesText,
  };
}

function hydrateExistingScenario() {
  const ctxPath = path.join(BASE_DIR, 'runtime', 'staging', 'report_context.json');
  if (fs.existsSync(ctxPath)) {
    try {
      const ctx = JSON.parse(fs.readFileSync(ctxPath, 'utf-8')) as { difficulty?: Difficulty };
      const diff = ctx.difficulty && ALLOWED_DIFFICULTIES.has(ctx.difficulty) ? ctx.difficulty : 'facil';
      activeHost = buildSimulatedHostFromStaging(BASE_DIR, diff, ['g1', 'g2', 'g3', 'g6', 'g7', 'g8']);
    } catch {
      activeHost = createEmptyHost();
    }
  }
}

hydrateExistingScenario();

const app = express();
app.use(express.json({ limit: '256kb' }));

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, hostname: activeHost.hostname, active: activeHost.active });
});

app.get('/api/lab/overview', (_req, res) => {
  const catalog = loadCatalogMetadata(BASE_DIR);
  const modules = loadKnowledgeModules(BASE_DIR);
  res.json({ catalog, modules });
});

app.get('/api/lab/status', (req, res) => {
  const includeManifest = req.query.revealManifest === '1';
  res.json(buildStatusPayload(includeManifest));
});

app.post('/api/lab/generate', async (req, res) => {
  const rawDifficulty = String(req.body?.difficulty || 'facil') as Difficulty;
  if (!ALLOWED_DIFFICULTIES.has(rawDifficulty)) {
    res.status(400).json({ error: 'Dificultad no válida. Usa facil, medio o dificil.' });
    return;
  }

  const rawModules = Array.isArray(req.body?.modules) ? req.body.modules : ['g1', 'g2', 'g3', 'g6', 'g7', 'g8'];
  const cleanModules = rawModules
    .map((m: unknown) => String(m).trim().toLowerCase())
    .filter((m: string) => ALLOWED_MODULES.has(m));
  const modulesArg = cleanModules.length > 0 ? cleanModules.join(',') : 'g1,g2,g3,g6,g7,g8';

  const genScript = path.join(BASE_DIR, 'engine', 'scenario_generator.sh');
  appendEngineLog('generator', `Solicitando escenario dificultad=${rawDifficulty} modulos=${modulesArg}`);

  try {
    const { stdout, stderr } = await execFileAsync('bash', [genScript, rawDifficulty, modulesArg], {
      cwd: BASE_DIR,
      timeout: 15000,
      env: { ...process.env, AI_ENGINE: 'template' },
    });
    if (stdout.trim()) appendEngineLog('generator', stdout.trim());
    if (stderr.trim()) appendEngineLog('generator', `STDERR: ${stderr.trim()}`);

    activeHost = buildSimulatedHostFromStaging(
      BASE_DIR,
      rawDifficulty,
      cleanModules.length > 0 ? cleanModules : ['g1', 'g2', 'g3', 'g6', 'g7', 'g8']
    );
    appendEngineLog('entrypoint', `Simulación srv-ops-01 lista (scenario=${activeHost.scenarioId ?? 'N/A'}).`);
    res.json(buildStatusPayload(req.query.revealManifest === '1'));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    appendEngineLog('generator', `ERROR: ${msg}`);
    res.status(500).json({ error: `Fallo ejecutando scenario_generator.sh: ${msg}` });
  }
});

app.post('/api/lab/stop', async (_req, res) => {
  const cleanupScript = path.join(BASE_DIR, 'engine', 'cleanup.sh');
  try {
    await execFileAsync('bash', [cleanupScript], {
      cwd: BASE_DIR,
      timeout: 20000,
    });
    activeHost = createEmptyHost();
    appendEngineLog('cleanup', 'Sesión web de laboratorio detenida y limpiada.');
    res.json(buildStatusPayload(false));
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    appendEngineLog('cleanup', `ERROR en cleanup.sh: ${msg}`);
    res.status(500).json({ error: `Fallo ejecutando cleanup.sh: ${msg}` });
  }
});

app.post('/api/lab/terminal', (req, res) => {
  const command = String(req.body?.command || '');
  const result = runSimulatedCommand(activeHost, command);
  res.json(result);
});

app.post('/api/lab/notes', (req, res) => {
  const notes = String(req.body?.notes || '');
  activeHost.notesText = notes;
  try {
    const notesDir = path.join(BASE_DIR, 'runtime', 'staging');
    fs.mkdirSync(notesDir, { recursive: true });
    fs.writeFileSync(path.join(notesDir, 'notas_investigacion.txt'), notes, 'utf-8');
  } catch {
    // Non-fatal
  }
  res.json({ ok: true, notesText: activeHost.notesText });
});

app.get('/api/lab/docs/:docId', (req, res) => {
  const map: Record<string, string> = {
    guia: path.join(BASE_DIR, 'docs', 'guia_investigacion_g1_g8.md'),
    arquitectura: path.join(BASE_DIR, 'docs', 'arquitectura_y_modulos.md'),
    entrypoint: path.join(BASE_DIR, 'docker', 'entrypoint.sh'),
    systemctl: path.join(BASE_DIR, 'docker', 'shims', 'systemctl'),
  };
  const target = map[req.params.docId];
  if (!target || !fs.existsSync(target)) {
    res.status(404).json({ error: 'Documento no encontrado.' });
    return;
  }
  res.json({ id: req.params.docId, content: fs.readFileSync(target, 'utf-8') });
});

async function startServer() {
  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true, hmr: false },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.join(BASE_DIR, 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`linux-incident-lab listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Error iniciando el servidor:', err);
  process.exit(1);
});
