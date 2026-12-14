import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import type {
  CapabilitySummary,
  CatalogItem,
  CorrelationPivot,
  Difficulty,
  EventProvenance,
  EventSeverity,
  FimAlertItem,
  IdentityAnomalyItem,
  KnowledgeModule,
  LabManifest,
  NetworkConnectionItem,
  ProcessTelemetryItem,
  ReportContext,
  StorylineOption,
  TamperFindingItem,
  TelemetryEvent,
  TelemetrySnapshot,
} from '../types.js';

export interface SimFile {
  path: string;
  mode: string;
  owner: string;
  group: string;
  mtime: string;
  ctime: string;
  size: number;
  content: string;
  acl?: string[];
  isSuid?: boolean;
  isHidden?: boolean;
}

export interface SimProcess {
  pid: number;
  ppid: number;
  uid: number;
  euid: number;
  user: string;
  cpu: string;
  mem: string;
  stat: string;
  exe: string;
  cwd: string;
  startedAt: string;
  command: string;
}

export interface SimUnit {
  unit: string;
  load: string;
  active: 'active' | 'inactive' | 'failed';
  sub: 'running' | 'exited' | 'dead' | 'failed';
  enabled: 'enabled' | 'disabled';
  description: string;
  user: string;
  execStart: string;
  pid?: number;
  filePath: string;
  content: string;
}

export interface SimPort {
  proto: string;
  localAddress: string;
  port: number;
  remoteAddress: string;
  remotePort: number;
  state: string;
  pid: number;
  process: string;
  uid: number;
  user: string;
}

export interface SimulatedHost {
  active: boolean;
  hostname: string;
  difficulty: Difficulty | null;
  storyline: StorylineOption;
  modules: string[];
  scenarioId: string | null;
  assignmentText: string;
  reportContext: ReportContext | null;
  manifest: LabManifest | null;
  files: Map<string, SimFile>;
  processes: SimProcess[];
  finishedProcesses: ProcessTelemetryItem[];
  units: Map<string, SimUnit>;
  ports: SimPort[];
  syslog: string[];
  authLog: string[];
  cronLog: string[];
  journalUnits: Record<string, string[]>;
  kernelLog: string[];
  bootLog: string[];
  prevBootLog: string[];
  containerBootLogs: string[];
  telemetry: TelemetrySnapshot;
  notesText: string;
}

export const ALL_MODULE_IDS = ['g1', 'g2', 'g3', 'g6', 'g7', 'g8', 'g9', 'g10', 'g11', 'g12'];

function nowSyslogTs(offsetHours = 0): string {
  const d = new Date(Date.now() + offsetHours * 3600 * 1000);
  const months = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
  const mon = months[d.getMonth()];
  const day = String(d.getDate()).padStart(2, ' ');
  const hh = String(d.getHours()).padStart(2, '0');
  const mm = String(d.getMinutes()).padStart(2, '0');
  const ss = String(d.getSeconds()).padStart(2, '0');
  return `${mon} ${day} ${hh}:${mm}:${ss}`;
}

function uidForUser(user: string): number {
  if (user === 'root') return 0;
  if (user === 'games') return 5;
  if (user === 'www-data') return 33;
  if (user === 'backup') return 34;
  if (user === 'auditor') return 1000;
  if (user === 'svc_ops') return 1001;
  if (user === 'maint_sync') return 1002;
  if (user === 'deploy_aux') return 1003;
  return 1000;
}

function defaultCapabilities(): CapabilitySummary {
  return {
    telemetry_mode: 'container_restricted_fim_proc',
    auditd_available: false,
    inotify_available: true,
    tcpdump_usable: false,
    nft_usable: false,
    documented_limitations: [
      'Contenedor sin CAP_AUDIT_CONTROL (aislamiento --cap-drop=ALL); se emplea FIM SHA-256 + /proc + syslog.',
      'tcpdump requiere CAP_NET_RAW (deshabilitado en modo aislado por defecto).',
      'nftables requiere CAP_NET_ADMIN (no concedido en contenedor sin privilegios).',
    ],
  };
}

function emptyTelemetrySnapshot(): TelemetrySnapshot {
  return {
    capabilities: defaultCapabilities(),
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
  };
}

export function loadCatalogMetadata(baseDir: string): CatalogItem[] {
  const catalogDir = path.join(baseDir, 'engine', 'catalog');
  if (!fs.existsSync(catalogDir)) return [];

  const files = fs.readdirSync(catalogDir).filter((f) => f.endsWith('.sh')).sort();
  return files.map((filename) => {
    const raw = fs.readFileSync(path.join(catalogDir, filename), 'utf-8');
    const numMatch = filename.match(/^(\d+)_/);
    const idMatch = raw.match(/^id=(.+)$/m);
    const catMatch = raw.match(/^categoria=(.+)$/m);
    const hintMatch = raw.match(/^pista=(.+)$/m);
    const descMatch = raw.match(/^#\s*Desc\.\s*interna\s*:\s*(.+)$/m);
    return {
      number: numMatch ? numMatch[1] : '00',
      id: idMatch ? idMatch[1].trim() : filename,
      category: catMatch ? catMatch[1].trim() : filename,
      hint: hintMatch ? hintMatch[1].trim() : '',
      filename,
      description: descMatch ? descMatch[1].trim() : '',
    };
  });
}

export function loadKnowledgeModules(baseDir: string): KnowledgeModule[] {
  const modDir = path.join(baseDir, 'engine', 'modules');
  const descriptions: Record<string, { title: string; summary: string }> = {
    g1_kernel: {
      title: 'G1 · Kernel, modos y syscalls',
      summary: 'Inspección de procesos vía /proc/<PID> sin trazas privilegiadas (sin strace).',
    },
    g2_config_sistema: {
      title: 'G2 · Configuración del sistema',
      summary: 'Revisión de identidad, /etc/os-release, zona horaria y shims hostnamectl/timedatectl.',
    },
    g3_filesystem: {
      title: 'G3 · Filesystem y montajes',
      summary: 'Estructura FHS, almacenamiento volátil (/dev/shm) y montaje de evidencia ro,loop,noexec,nodev,nosuid.',
    },
    g6_paquetes: {
      title: 'G6 · Paquetes y repositorios',
      summary: 'Integridad de paquetes con dpkg -V (lab-integridad-demo) y fuentes APT no confiables.',
    },
    g7_logs: {
      title: 'G7 · Logs y diagnóstico',
      summary: 'Correlación entre syslog, auth.log, journal-sim y reconstrucción last/lastb.',
    },
    g8_arranque: {
      title: 'G8 · Arranque y recuperación',
      summary: 'Diagnóstico de arranque previo (journalctl -b -1), unidad failed-svc.service y dmesg.',
    },
    g9_identidad_auth: {
      title: 'G9 · Identidad y autenticación SSH',
      summary: 'Ciclo real de cuentas, diff de passwd/group/sudoers y autenticación OpenSSH en 127.0.0.1.',
    },
    g10_persistencia_ejecucion: {
      title: 'G10 · Persistencia y ejecución (/proc)',
      summary: 'Cron, systemd, claves SSH funcionales y telemetría de árbol PPID/PID, UID, EUID y exe.',
    },
    g11_telemetria_fim: {
      title: 'G11 · Telemetría del sistema, FIM y Log Tampering',
      summary: 'Sonda real de capacidades (auditd vs FIM SHA-256) y detección de tampering contra bóveda sellada.',
    },
    g12_red_correlacion: {
      title: 'G12 · Red aislada y correlación cruzada',
      summary: 'Pares TCP loopback (LISTEN + ESTABLISHED), /proc/net/tcp->PID y pivotes usuario/IP/PID/archivo.',
    },
  };

  if (!fs.existsSync(modDir)) return [];
  return fs
    .readdirSync(modDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const id = d.name.split('_')[0];
      const meta = descriptions[d.name] ?? { title: d.name, summary: 'Módulo de conocimiento G1-G12.' };
      return {
        id,
        dirName: d.name,
        title: meta.title,
        summary: meta.summary,
      };
    })
    .sort((a, b) => {
      const na = Number(a.id.replace(/\D/g, '')) || 0;
      const nb = Number(b.id.replace(/\D/g, '')) || 0;
      return na - nb;
    });
}

export function createEmptyHost(): SimulatedHost {
  return {
    active: false,
    hostname: 'srv-ops-01',
    difficulty: null,
    storyline: 'auto',
    modules: [...ALL_MODULE_IDS],
    scenarioId: null,
    assignmentText: '',
    reportContext: null,
    manifest: null,
    files: new Map(),
    processes: [],
    finishedProcesses: [],
    units: new Map(),
    ports: [],
    syslog: [],
    authLog: [],
    cronLog: [],
    journalUnits: {},
    kernelLog: [],
    bootLog: [],
    prevBootLog: [],
    containerBootLogs: [],
    telemetry: emptyTelemetrySnapshot(),
    notesText: '',
  };
}

function makeEventId(idx: number, source: string, ts: string, raw: string): string {
  const digest = crypto
    .createHash('sha1')
    .update(`${idx}:${source}:${ts}:${raw}`)
    .digest('hex')
    .slice(0, 12);
  return `EVT-${String(idx).padStart(5, '0')}-${digest}`;
}

function detectLogProvenance(line: string): EventProvenance {
  if (
    line.includes('MockFingerprint') ||
    line.includes('[SYNTH]') ||
    line.includes('192.168.56.77') ||
    line.includes('10.10.42.88') ||
    line.includes('LabEvidenceBeforeTamper') ||
    line.includes('boot-1')
  ) {
    return 'synthetic_event';
  }
  return 'real_telemetry';
}

function buildTelemetryAndCorrelations(
  host: SimulatedHost,
  identityAnomalies: IdentityAnomalyItem[],
  fimAlerts: FimAlertItem[],
  tamperFindings: TamperFindingItem[]
): TelemetrySnapshot {
  const events: TelemetryEvent[] = [];
  let idx = 0;
  const isoNow = new Date().toISOString();

  const parseLogs = (sourcePath: string, lines: string[]) => {
    for (const raw of lines) {
      const line = raw.replace(/\s+\[P=[0-7]\]$/, '').trim();
      if (!line) continue;
      const m = line.match(/^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+([^:\[]+)(?:\[(\d+)\])?:\s?(.*)$/);
      if (!m) continue;
      const [, ts, hname, procName, pidStr, msg] = m;
      const pid = pidStr ? Number(pidStr) : null;
      const provenance = detectLogProvenance(line);

      let category = 'process';
      let eventType = `${procName.trim()}_log`;
      let severity: EventSeverity = 'info';
      let user: string | null = null;
      let srcIp: string | null = null;
      let dstIp: string | null = null;
      let port: number | null = null;
      let filePath: string | null = null;
      let outcome = 'observed';

      const accM = msg.match(/Accepted\s+(\S+)\s+for\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/);
      const failM = msg.match(/Failed\s+(\S+)\s+for\s+(?:invalid user\s+)?(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/);
      const invM = msg.match(/Invalid user\s+(\S+)\s+from\s+(\S+)\s+port\s+(\d+)/);
      const sudoM = msg.match(/^(\S+)\s+:.*TTY=(\S+)\s+;\s+PWD=(\S+)\s+;\s+USER=(\S+)\s+;\s+COMMAND=(.+)$/);
      const cronM = msg.match(/\((\S+)\)\s+CMD\s+\((.+)\)$/);

      if (accM) {
        user = accM[2];
        srcIp = accM[3];
        port = Number(accM[4]);
        category = 'authentication';
        eventType = 'ssh_login_accepted';
        severity = user !== 'auditor' ? 'medium' : 'info';
        outcome = 'success';
      } else if (failM) {
        user = failM[2];
        srcIp = failM[3];
        port = Number(failM[4]);
        category = 'authentication';
        eventType = 'ssh_login_failed';
        severity = 'medium';
        outcome = 'failure';
      } else if (invM) {
        user = invM[1];
        srcIp = invM[2];
        port = Number(invM[3]);
        category = 'authentication';
        eventType = 'ssh_invalid_user';
        severity = 'medium';
        outcome = 'failure';
      } else if (procName.trim() === 'sudo' && sudoM) {
        user = sudoM[1];
        const cmd = sudoM[5];
        category = 'privilege';
        eventType = 'sudo_command';
        severity = cmd.includes('/etc/shadow') || cmd.includes('/var/log') ? 'high' : 'medium';
        outcome = 'success';
        const fpM = cmd.match(/(\/[^\s;]+)/);
        if (fpM) filePath = fpM[1];
      } else if (msg.includes('incorrect password attempts') || msg.includes('authentication failure')) {
        category = 'privilege';
        eventType = 'sudo_auth_failure';
        severity = 'high';
        outcome = 'failure';
        const uM = msg.match(/user=(\S+)/);
        if (uM) user = uM[1];
      } else if (msg.includes('FAILED SU') || msg.includes('(to ')) {
        category = 'privilege';
        eventType = 'su_attempt';
        severity = msg.includes('FAILED') ? 'high' : 'medium';
        outcome = msg.includes('FAILED') ? 'failure' : 'success';
        const uM = msg.match(/\(to\s+([a-zA-Z0-9_-]+)\)/);
        if (uM) user = uM[1];
      } else if (procName.includes('CRON') && cronM) {
        user = cronM[1];
        category = 'persistence';
        eventType = 'cron_execution';
        severity = 'low';
        outcome = 'success';
        const fpM = cronM[2].match(/(\/[^\s>]+)/);
        if (fpM) filePath = fpM[1];
      } else if (msg.includes('local socket') || msg.includes('socket local')) {
        category = 'network';
        eventType = 'local_socket_bound';
        severity = 'medium';
        const pM = msg.match(/127\.0\.0\.1:(\d+)/);
        if (pM) {
          dstIp = '127.0.0.1';
          port = Number(pM[1]);
        }
        const uM = msg.match(/(?:uid=|usuario )([a-zA-Z0-9_-]+)/);
        if (uM) user = uM[1];
      } else if (procName.includes('useradd') || procName.includes('usermod') || procName.includes('chpasswd')) {
        category = 'authentication';
        eventType = `account_${procName.trim()}`;
        severity = 'medium';
        outcome = 'success';
        const uM = msg.match(/name=([a-zA-Z0-9_-]+)|usuario ([a-zA-Z0-9_-]+)/);
        if (uM) user = uM[1] || uM[2];
      }

      idx += 1;
      events.push({
        id: makeEventId(idx, sourcePath, ts, raw),
        timestamp: ts,
        source: sourcePath,
        category,
        event_type: eventType,
        severity,
        provenance,
        host: hname || host.hostname,
        user,
        uid: user ? uidForUser(user) : null,
        pid,
        ppid: null,
        src_ip: srcIp,
        dst_ip: dstIp,
        port,
        file_path: filePath,
        outcome,
        details: msg,
        raw_event: raw,
      });
    }
  };

  parseLogs('/var/log/auth.log', host.authLog);
  parseLogs('/var/log/syslog', host.syslog);
  parseLogs('/var/log/cron.log', host.cronLog);

  for (const item of identityAnomalies) {
    idx += 1;
    const cat =
      item.type.includes('sudo') || item.type.includes('uid_zero') || item.type.includes('group')
        ? 'privilege'
        : 'authentication';
    events.push({
      id: makeEventId(idx, 'g9_identity_audit', isoNow, item.details),
      timestamp: isoNow,
      source: 'g9_identity_audit',
      category: cat,
      event_type: item.type,
      severity: item.severity,
      provenance: 'real_telemetry',
      host: host.hostname,
      user: item.user ?? null,
      uid: item.uid ?? (item.user ? uidForUser(item.user) : null),
      pid: null,
      ppid: null,
      src_ip: null,
      dst_ip: null,
      port: null,
      file_path: item.file_path ?? null,
      outcome: 'detected',
      details: item.details,
      raw_event: JSON.stringify(item),
    });
  }

  for (const alert of fimAlerts) {
    idx += 1;
    const cat =
      alert.file_path.includes('cron') ||
      alert.file_path.includes('systemd') ||
      alert.file_path.includes('authorized_keys')
        ? 'persistence'
        : 'integrity';
    events.push({
      id: makeEventId(idx, 'g11_fim_monitor', isoNow, `${alert.event_type}:${alert.file_path}`),
      timestamp: isoNow,
      source: 'g11_fim_monitor',
      category: cat,
      event_type: alert.event_type,
      severity: alert.severity,
      provenance: 'real_telemetry',
      host: host.hostname,
      user: null,
      uid: null,
      pid: null,
      ppid: null,
      src_ip: null,
      dst_ip: null,
      port: null,
      file_path: alert.file_path,
      outcome: 'detected',
      details: alert.details,
      raw_event: JSON.stringify(alert),
    });
  }

  for (const finding of tamperFindings) {
    idx += 1;
    events.push({
      id: makeEventId(idx, 'g11_sealed_vault', isoNow, `${finding.event_type}:${finding.file_path}`),
      timestamp: isoNow,
      source: 'g11_sealed_vault',
      category: 'integrity',
      event_type: finding.event_type,
      severity: finding.severity,
      provenance: 'real_telemetry',
      host: host.hostname,
      user: null,
      uid: null,
      pid: null,
      ppid: null,
      src_ip: null,
      dst_ip: null,
      port: null,
      file_path: finding.file_path,
      outcome: 'detected',
      details: finding.details,
      extra: { missing_lines_sample: finding.missing_lines_sample ?? [] },
      raw_event: JSON.stringify(finding),
    });
  }

  const procTelemetry: ProcessTelemetryItem[] = host.processes.map((p) => ({
    pid: p.pid,
    ppid: p.ppid,
    uid: p.uid,
    euid: p.euid,
    user: p.user,
    stat: p.stat,
    exe: p.exe,
    cwd: p.cwd,
    cmdline: p.command,
    started_at: p.startedAt,
  }));

  for (const p of procTelemetry) {
    const isSusp = p.cmdline.includes('/dev/shm') || p.cmdline.includes('/var/tmp');
    idx += 1;
    events.push({
      id: makeEventId(idx, '/proc', p.started_at, `${p.pid}:${p.cmdline}`),
      timestamp: p.started_at,
      source: '/proc',
      category: 'process',
      event_type: 'process_running',
      severity: isSusp ? 'high' : 'info',
      provenance: 'real_execution',
      host: host.hostname,
      user: p.user,
      uid: p.uid,
      pid: p.pid,
      ppid: p.ppid,
      src_ip: null,
      dst_ip: null,
      port: null,
      file_path: p.exe,
      outcome: 'active',
      details: `PID=${p.pid} PPID=${p.ppid} cmd=${p.cmdline}`,
      extra: { cwd: p.cwd, euid: p.euid },
      raw_event: JSON.stringify(p),
    });
  }

  for (const fp of host.finishedProcesses) {
    idx += 1;
    events.push({
      id: makeEventId(idx, '/proc_diff', fp.ended_at ?? isoNow, `${fp.pid}:${fp.cmdline}`),
      timestamp: fp.ended_at ?? isoNow,
      source: '/proc_diff',
      category: 'process',
      event_type: 'process_exited',
      severity: 'low',
      provenance: 'real_execution',
      host: host.hostname,
      user: fp.user,
      uid: fp.uid,
      pid: fp.pid,
      ppid: fp.ppid,
      src_ip: null,
      dst_ip: null,
      port: null,
      file_path: fp.exe,
      outcome: 'completed',
      details: `Proceso finalizado PID=${fp.pid} inicio=${fp.started_at} fin=${fp.ended_at} cmd=${fp.cmdline}`,
      raw_event: JSON.stringify(fp),
    });
  }

  const netConnections: NetworkConnectionItem[] = host.ports.map((p) => ({
    proto: p.proto,
    local_ip: p.localAddress,
    local_port: p.port,
    remote_ip: p.remoteAddress,
    remote_port: p.remotePort,
    state: p.state,
    uid: p.uid,
    user: p.user,
    pid: p.pid,
    process: p.process,
  }));

  for (const conn of netConnections) {
    const isExtraPort = conn.local_port !== 22 && conn.local_port !== 8080 && conn.remote_port !== 8080;
    idx += 1;
    events.push({
      id: makeEventId(idx, '/proc/net', isoNow, `${conn.proto}:${conn.local_port}:${conn.remote_port}:${conn.state}`),
      timestamp: isoNow,
      source: '/proc/net',
      category: 'network',
      event_type: `socket_${conn.state.toLowerCase()}`,
      severity: isExtraPort ? 'medium' : 'info',
      provenance: 'real_execution',
      host: host.hostname,
      user: conn.user,
      uid: conn.uid,
      pid: conn.pid,
      ppid: null,
      src_ip: conn.local_ip,
      dst_ip: conn.remote_ip,
      port: conn.state === 'LISTEN' ? conn.local_port : conn.remote_port || conn.local_port,
      file_path: null,
      outcome: 'active',
      details: `${conn.proto} ${conn.local_ip}:${conn.local_port} -> ${conn.remote_ip}:${conn.remote_port} [${conn.state}] proc=${conn.process ?? 'unknown'}`,
      raw_event: JSON.stringify(conn),
    });
  }

  // Build correlation pivots (exact logic mirroring engine/telemetry/correlator.py)
  const byUser = new Map<string, TelemetryEvent[]>();
  const byIp = new Map<string, TelemetryEvent[]>();
  const byPid = new Map<number, TelemetryEvent[]>();
  const byFile = new Map<string, TelemetryEvent[]>();
  const countsByCategory: Record<string, number> = {};
  const countsBySeverity: Record<string, number> = {};
  const countsByProvenance: Record<string, number> = {};

  for (const ev of events) {
    countsByCategory[ev.category] = (countsByCategory[ev.category] ?? 0) + 1;
    countsBySeverity[ev.severity] = (countsBySeverity[ev.severity] ?? 0) + 1;
    countsByProvenance[ev.provenance] = (countsByProvenance[ev.provenance] ?? 0) + 1;

    if (ev.user) {
      const list = byUser.get(ev.user) ?? [];
      list.push(ev);
      byUser.set(ev.user, list);
    }
    if (ev.src_ip && ev.src_ip !== '0.0.0.0') {
      const list = byIp.get(ev.src_ip) ?? [];
      list.push(ev);
      byIp.set(ev.src_ip, list);
    }
    if (ev.dst_ip && ev.dst_ip !== '0.0.0.0') {
      const list = byIp.get(ev.dst_ip) ?? [];
      list.push(ev);
      byIp.set(ev.dst_ip, list);
    }
    if (ev.pid !== null) {
      const list = byPid.get(ev.pid) ?? [];
      list.push(ev);
      byPid.set(ev.pid, list);
    }
    if (ev.file_path) {
      const list = byFile.get(ev.file_path) ?? [];
      list.push(ev);
      byFile.set(ev.file_path, list);
    }
  }

  const maxSev = (evs: TelemetryEvent[]): EventSeverity => {
    if (evs.some((e) => e.severity === 'critical')) return 'critical';
    if (evs.some((e) => e.severity === 'high')) return 'high';
    return 'medium';
  };

  const correlations: CorrelationPivot[] = [];
  for (const [u, evs] of Array.from(byUser.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const cats = Array.from(new Set(evs.map((e) => e.category))).sort();
    const elevated = evs.filter((e) => ['medium', 'high', 'critical'].includes(e.severity));
    if (cats.length >= 2 || elevated.length >= 2) {
      correlations.push({
        pivot_type: 'user',
        pivot_value: u,
        categories: cats,
        event_count: evs.length,
        max_severity: maxSev(evs),
        event_ids: evs.slice(0, 25).map((e) => e.id),
        summary: `Actividad cruzada para usuario '${u}' en ${cats.length} dominios (${cats.join(', ')})`,
      });
    }
  }

  for (const [ip, evs] of Array.from(byIp.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const cats = Array.from(new Set(evs.map((e) => e.category))).sort();
    const users = Array.from(new Set(evs.map((e) => e.user).filter(Boolean) as string[])).sort();
    if (evs.length >= 2) {
      correlations.push({
        pivot_type: 'ip',
        pivot_value: ip,
        categories: cats,
        users,
        event_count: evs.length,
        max_severity: maxSev(evs),
        event_ids: evs.slice(0, 25).map((e) => e.id),
        summary: `Origen/destino ${ip} relacionado con ${evs.length} eventos (usuarios: ${users.join(', ') || 'N/A'})`,
      });
    }
  }

  for (const [pid, evs] of Array.from(byPid.entries()).sort((a, b) => a[0] - b[0])) {
    const cats = Array.from(new Set(evs.map((e) => e.category))).sort();
    if (cats.includes('network') && (cats.includes('process') || cats.includes('authentication'))) {
      correlations.push({
        pivot_type: 'pid',
        pivot_value: String(pid),
        categories: cats,
        event_count: evs.length,
        max_severity: maxSev(evs),
        event_ids: evs.slice(0, 25).map((e) => e.id),
        summary: `PID ${pid} vincula ejecución de proceso con socket/sesión (${cats.join(', ')})`,
      });
    }
  }

  for (const [fp, evs] of Array.from(byFile.entries()).sort((a, b) => a[0].localeCompare(b[0]))) {
    const sevHits = evs.filter((e) => e.severity === 'high' || e.severity === 'critical');
    if (evs.length >= 2 || sevHits.length > 0) {
      const srcs = Array.from(new Set(evs.map((e) => e.source))).sort();
      correlations.push({
        pivot_type: 'file',
        pivot_value: fp,
        categories: Array.from(new Set(evs.map((e) => e.category))).sort(),
        event_count: evs.length,
        max_severity: maxSev(evs),
        event_ids: evs.slice(0, 25).map((e) => e.id),
        summary: `Artefacto ${fp} referenciado en ${evs.length} eventos (${srcs.join(', ')})`,
      });
    }
  }

  return {
    capabilities: defaultCapabilities(),
    events,
    correlations,
    countsByCategory,
    countsBySeverity,
    countsByProvenance,
    identityAnomalies,
    fimAlerts,
    tamperFindings,
    processes: procTelemetry,
    finishedProcesses: host.finishedProcesses,
    connections: netConnections,
  };
}

export function buildSimulatedHostFromStaging(
  baseDir: string,
  difficulty: Difficulty,
  modules: string[],
  storyline: StorylineOption = 'auto'
): SimulatedHost {
  const host = createEmptyHost();
  const stagingDir = path.join(baseDir, 'runtime', 'staging');
  const manifestPath = path.join(baseDir, 'runtime', 'last_manifest.json');
  const contextPath = path.join(stagingDir, 'report_context.json');
  const assignPath = path.join(stagingDir, 'asignacion_revision.txt');
  const applyPath = path.join(stagingDir, 'apply_scenario.sh');

  const ts = nowSyslogTs();
  const prevTs = nowSyslogTs(-24);
  const isoNow = new Date().toISOString().replace('T', ' ').slice(0, 19);
  const isoZ = new Date().toISOString();

  host.active = true;
  host.difficulty = difficulty;
  host.storyline = storyline;
  host.modules = modules;

  if (fs.existsSync(contextPath)) {
    host.reportContext = JSON.parse(fs.readFileSync(contextPath, 'utf-8')) as ReportContext;
    host.scenarioId = host.reportContext.scenario_id;
    if (host.reportContext.storyline) host.storyline = host.reportContext.storyline;
  }
  if (fs.existsSync(manifestPath)) {
    host.manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8')) as LabManifest;
  }
  if (fs.existsSync(assignPath)) {
    host.assignmentText = fs.readFileSync(assignPath, 'utf-8');
  }

  const applyScript = fs.existsSync(applyPath) ? fs.readFileSync(applyPath, 'utf-8') : '';

  const identityAnomalies: IdentityAnomalyItem[] = [];
  const fimAlerts: FimAlertItem[] = [];
  const tamperFindings: TamperFindingItem[] = [];

  const passwdLines = [
    'root:x:0:0:root:/root:/bin/bash',
    'daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin',
    'games:x:5:60:games:/usr/games:/usr/sbin/nologin',
    'www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin',
    'backup:x:34:34:backup:/var/backups:/usr/sbin/nologin',
    'sshd:x:102:65534::/run/sshd:/usr/sbin/nologin',
    'auditor:x:1000:1000:SOC Analyst:/home/auditor:/bin/bash',
  ];
  const groupLines = [
    'root:x:0:',
    'adm:x:4:',
    'sudo:x:27:',
    'shadow:x:42:',
    'www-data:x:33:',
    'backup:x:34:',
    'auditor:x:1000:',
  ];

  const putFile = (filePath: string, content: string, opts: Partial<SimFile> = {}) => {
    const base = path.posix.basename(filePath);
    host.files.set(filePath, {
      path: filePath,
      mode: opts.mode ?? '-rw-r--r--',
      owner: opts.owner ?? 'root',
      group: opts.group ?? 'root',
      mtime: opts.mtime ?? isoNow,
      ctime: opts.ctime ?? isoNow,
      size: Buffer.byteLength(content, 'utf-8'),
      content,
      acl: opts.acl,
      isSuid: opts.isSuid ?? false,
      isHidden: opts.isHidden ?? base.startsWith('.'),
    });
  };

  putFile('/home/auditor/stock/asignacion_revision.txt', host.assignmentText, {
    owner: 'auditor',
    group: 'auditor',
  });
  const bannerPath = path.join(baseDir, 'public', 'assets', 'aistudio', 'ascii-art-1797202837998_c8159d68.txt');
  const bannerArt = fs.existsSync(bannerPath) ? fs.readFileSync(bannerPath, 'utf-8').trimEnd() + '\n' : '';
  putFile('/etc/motd', bannerArt);
  putFile('/etc/hostname', 'srv-ops-01\n');
  putFile('/etc/timezone', 'Etc/UTC\n');
  putFile(
    '/etc/os-release',
    'PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nNAME="Debian GNU/Linux"\nVERSION_ID="12"\nID=debian\n'
  );
  putFile(
    '/etc/hosts',
    '127.0.0.1\tlocalhost\n::1\tlocalhost ip6-localhost ip6-loopback\n127.0.1.1\tsrv-ops-01\n'
  );
  putFile('/etc/sudoers', '# /etc/sudoers\nDefaults\tenv_reset\nroot\tALL=(ALL:ALL) ALL\n%sudo\tALL=(ALL:ALL) ALL\n#includedir /etc/sudoers.d\n', {
    mode: '-r--r-----',
  });
  putFile('/etc/sudoers.d/README', '# Drop-in sudoers fragments\n', { mode: '-r--r-----' });
  putFile('/etc/ssh/sshd_config', 'Port 22\nPermitRootLogin no\nPubkeyAuthentication yes\nPasswordAuthentication yes\nPrintMotd yes\nPrintLastLog no\n');
  putFile(
    '/opt/servicios/inventario/app_inventario.py',
    '#!/usr/bin/env python3\n# Servicio interno de consulta de inventario en 127.0.0.1:8080\n',
    { mode: '-rwxr-xr-x' }
  );
  putFile(
    '/opt/servicios/respaldo/respaldo_diario.sh',
    "#!/usr/bin/env bash\nmkdir -p /var/backups/diarios\ndate '+%Y-%m-%d %H:%M:%S - Verificación de integridad de /srv/compartido OK' >> /var/log/respaldo.log\n",
    { mode: '-rwxr-x---' }
  );
  putFile(
    '/srv/compartido/documentos/manual_ops.txt',
    'Manual de procedimientos internos v2.4\nÁrea de Infraestructura.\n'
  );
  putFile(
    '/srv/compartido/documentos/stock_base.csv',
    'Registro de inventario base - Revisado 2026.\n'
  );

  host.processes = [
    {
      pid: 1,
      ppid: 0,
      uid: 0,
      euid: 0,
      user: 'root',
      cpu: '0.0',
      mem: '0.4',
      stat: 'Ss',
      exe: '/bin/bash',
      cwd: '/',
      startedAt: isoZ,
      command: '/bin/bash /usr/local/sbin/entrypoint.sh',
    },
    {
      pid: 18,
      ppid: 1,
      uid: 0,
      euid: 0,
      user: 'root',
      cpu: '0.0',
      mem: '1.6',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: '/',
      startedAt: isoZ,
      command: 'python3 /usr/local/sbin/syslog_sim.py',
    },
    {
      pid: 112,
      ppid: 1,
      uid: 0,
      euid: 0,
      user: 'root',
      cpu: '0.0',
      mem: '0.9',
      stat: 'Ss',
      exe: '/usr/sbin/sshd',
      cwd: '/',
      startedAt: isoZ,
      command: 'sshd: /usr/sbin/sshd -D [listener]',
    },
    {
      pid: 118,
      ppid: 1,
      uid: 0,
      euid: 0,
      user: 'root',
      cpu: '0.0',
      mem: '0.5',
      stat: 'Ss',
      exe: '/usr/sbin/cron',
      cwd: '/',
      startedAt: isoZ,
      command: '/usr/sbin/cron',
    },
    {
      pid: 130,
      ppid: 1,
      uid: 33,
      euid: 33,
      user: 'www-data',
      cpu: '0.1',
      mem: '2.1',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: '/opt/servicios/inventario',
      startedAt: isoZ,
      command: 'python3 /opt/servicios/inventario/app_inventario.py',
    },
  ];

  host.ports = [
    {
      proto: 'tcp',
      localAddress: '0.0.0.0',
      port: 22,
      remoteAddress: '0.0.0.0',
      remotePort: 0,
      state: 'LISTEN',
      pid: 112,
      process: 'sshd',
      uid: 0,
      user: 'root',
    },
    {
      proto: 'tcp',
      localAddress: '127.0.0.1',
      port: 8080,
      remoteAddress: '0.0.0.0',
      remotePort: 0,
      state: 'LISTEN',
      pid: 130,
      process: 'python3',
      uid: 33,
      user: 'www-data',
    },
  ];

  const addUnit = (u: SimUnit) => {
    host.units.set(u.unit, u);
    putFile(u.filePath, u.content);
  };

  addUnit({
    unit: 'ssh.service',
    load: 'loaded',
    active: 'active',
    sub: 'running',
    enabled: 'enabled',
    description: 'OpenBSD Secure Shell server',
    user: 'root',
    execStart: '/usr/sbin/sshd -D',
    pid: 112,
    filePath: '/etc/systemd/system/ssh.service',
    content:
      '[Unit]\nDescription=OpenBSD Secure Shell server\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/sbin/sshd -D\n\n[Install]\nWantedBy=multi-user.target\n',
  });

  addUnit({
    unit: 'cron.service',
    load: 'loaded',
    active: 'active',
    sub: 'running',
    enabled: 'enabled',
    description: 'Regular background program processing daemon',
    user: 'root',
    execStart: '/usr/sbin/cron -f',
    pid: 118,
    filePath: '/etc/systemd/system/cron.service',
    content:
      '[Unit]\nDescription=Regular background program processing daemon\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/sbin/cron -f\n\n[Install]\nWantedBy=multi-user.target\n',
  });

  addUnit({
    unit: 'inventario-api.service',
    load: 'loaded',
    active: 'active',
    sub: 'running',
    enabled: 'enabled',
    description: 'Servicio interno de consulta de inventario',
    user: 'www-data',
    execStart: '/usr/bin/python3 /opt/servicios/inventario/app_inventario.py',
    pid: 130,
    filePath: '/etc/systemd/system/inventario-api.service',
    content:
      '[Unit]\nDescription=Servicio interno de consulta de inventario\nAfter=network.target\n\n[Service]\nType=simple\nUser=www-data\nExecStart=/usr/bin/python3 /opt/servicios/inventario/app_inventario.py\n\n[Install]\nWantedBy=multi-user.target\n',
  });

  addUnit({
    unit: 'respaldo-diario.service',
    load: 'loaded',
    active: 'active',
    sub: 'exited',
    enabled: 'enabled',
    description: 'Verificación programada de respaldos locales',
    user: 'root',
    execStart: '/opt/servicios/respaldo/respaldo_diario.sh',
    filePath: '/etc/systemd/system/respaldo-diario.service',
    content:
      '[Unit]\nDescription=Verificación programada de respaldos locales\nAfter=local-fs.target\n\n[Service]\nType=oneshot\nUser=root\nExecStart=/opt/servicios/respaldo/respaldo_diario.sh\n\n[Install]\nWantedBy=multi-user.target\n',
  });

  host.kernelLog = [
    `${ts} srv-ops-01 kernel: Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)`,
    `${ts} srv-ops-01 kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-6.1.0-18-amd64 root=/dev/sda1 ro quiet`,
    `${ts} srv-ops-01 kernel: systemd[1]: Inserted module 'autofs4'`,
    `${ts} srv-ops-01 kernel: EXT4-fs (sda1): mounted filesystem with ordered data mode.`,
  ];

  host.bootLog = [
    ...host.kernelLog.slice(0, 2),
    `${ts} srv-ops-01 systemd[1]: Started OpenBSD Secure Shell server.`,
    `${ts} srv-ops-01 sshd[112]: Server listening on 0.0.0.0 port 22.`,
    `${ts} srv-ops-01 systemd[1]: Started Regular background program processing daemon.`,
    `${ts} srv-ops-01 systemd[1]: Started Servicio interno de consulta de inventario.`,
    `${ts} srv-ops-01 systemd[1]: Started Verificación programada de respaldos locales.`,
  ];

  host.journalUnits = {
    'ssh.service': [
      `${ts} srv-ops-01 systemd[1]: Started OpenBSD Secure Shell server. [P=6]`,
      `${ts} srv-ops-01 sshd[112]: Server listening on 0.0.0.0 port 22. [P=6]`,
      `${ts} srv-ops-01 sshd[204]: Accepted password for auditor from 192.168.56.20 port 54012 ssh2 [P=6]`,
    ],
    'cron.service': [
      `${ts} srv-ops-01 systemd[1]: Started Regular background program processing daemon. [P=6]`,
      `${ts} srv-ops-01 cron[118]: (CRON) INFO (Running @reboot jobs) [P=6]`,
    ],
    'inventario-api.service': [
      `${ts} srv-ops-01 systemd[1]: Started Servicio interno de consulta de inventario. [P=6]`,
      `${ts} srv-ops-01 python3[130]: Escuchando en 127.0.0.1:8080 [P=6]`,
    ],
    'respaldo-diario.service': [
      `${ts} srv-ops-01 systemd[1]: Starting Verificación programada de respaldos locales... [P=6]`,
      `${ts} srv-ops-01 respaldo_diario.sh[142]: Verificación completada sin novedades. [P=6]`,
      `${ts} srv-ops-01 systemd[1]: Finished Verificación programada de respaldos locales. [P=6]`,
    ],
  };

  host.authLog = [
    `${ts} srv-ops-01 sshd[204]: Accepted password for auditor from 192.168.56.20 port 54012 ssh2`,
    `${ts} srv-ops-01 sshd[204]: pam_unix(sshd:session): session opened for user auditor(uid=1000) by (uid=0)`,
  ];
  host.cronLog = [`${ts} srv-ops-01 cron[118]: (CRON) INFO (Running @reboot jobs)`];
  host.syslog = [
    `${ts} srv-ops-01 systemd[1]: Started Servicio interno de consulta de inventario.`,
    `${ts} srv-ops-01 respaldo_diario.sh[142]: Verificación completada sin novedades.`,
  ];

  host.containerBootLogs = [
    `${isoNow} [entrypoint] syslog_sim.py activo en /dev/log (socket timeout=1.0s, handler SIGTERM).`,
    `${isoNow} [entrypoint] Servicios base iniciados (inventario-api, respaldo-diario).`,
    `${isoNow} [entrypoint] cron iniciado (PID=118).`,
    `${isoNow} [entrypoint] pre-scenario telemetry baseline capturado (G9-G11).`,
    `${isoNow} [entrypoint] Escenario ${host.scenarioId ?? ''} aplicado correctamente.`,
    `${isoNow} [entrypoint] sshd iniciado (PID=112).`,
    `${isoNow} [entrypoint] post-scenario normalización y correlación completadas.`,
  ];

  let nextPid = 310;

  // --- [G9-REAL-ACCT] Gestión real de cuentas en contenedor ---
  const g9AcctMatches = applyScript.matchAll(
    /# --- \[G9-REAL-ACCT\] Gestión real de cuenta '([^']+)' \(([^)]+)\) ---/g
  );
  for (const m of g9AcctMatches) {
    const [, acct, variant] = m;
    const uid = uidForUser(acct);
    if (variant === 'persistence_sudo') {
      passwdLines.push(`${acct}:x:${uid}:${uid}::/home/${acct}:/bin/bash`);
      const admIdx = groupLines.findIndex((g) => g.startsWith('adm:'));
      if (admIdx >= 0 && !groupLines[admIdx].includes(acct)) {
        groupLines[admIdx] = `${groupLines[admIdx]}${groupLines[admIdx].endsWith(':') ? '' : ','}${acct}`;
      }
      const sudoPath = `/etc/sudoers.d/94-${acct}`;
      putFile(
        sudoPath,
        `# Regla de diagnóstico temporal sin expiración\n${acct} ALL=(root) NOPASSWD: /usr/bin/cat /var/log/*, /usr/bin/id\n`,
        { mode: '-r--r-----' }
      );
      putFile(
        `/home/${acct}/.ssh/authorized_keys`,
        `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILabGeneratedEd25519Key01 ${acct}@srv-ops-01\n`,
        { mode: '-rw-------', owner: acct, group: acct }
      );
      host.authLog.push(
        `${ts} srv-ops-01 useradd[510]: new user: name=${acct}, UID=${uid}, GID=${uid}, home=/home/${acct}, shell=/bin/bash`,
        `${ts} srv-ops-01 chpasswd[512]: pam_unix(chpasswd:chauthtok): password changed for ${acct}`,
        `${ts} srv-ops-01 usermod[515]: add '${acct}' to group 'adm'`,
        `${ts} srv-ops-01 su[520]: (to ${acct}) root on none`,
        `${ts} srv-ops-01 sudo:   ${acct} : TTY=unknown ; PWD=/ ; USER=root ; COMMAND=/usr/bin/id`
      );
      identityAnomalies.push(
        {
          type: 'user_added',
          severity: 'high',
          user: acct,
          uid,
          file_path: '/etc/passwd',
          details: `Nueva cuenta '${acct}' (UID=${uid}) creada con shell interactivo /bin/bash`,
        },
        {
          type: 'group_membership_added',
          severity: 'medium',
          user: acct,
          file_path: '/etc/group',
          details: `Usuario '${acct}' agregado al grupo privilegiado 'adm'`,
        },
        {
          type: 'sudoers_rule_added',
          severity: 'high',
          user: acct,
          file_path: sudoPath,
          details: `Nueva regla NOPASSWD detectada en ${sudoPath} para '${acct}'`,
        }
      );
      fimAlerts.push({
        event_type: 'fim_file_created',
        severity: 'high',
        file_path: sudoPath,
        details: `Archivo de delegación sudoers creado: ${sudoPath}`,
      });
    } else if (variant === 'locked_unlock_shell') {
      passwdLines.push(`${acct}:x:${uid}:${uid}::/var/tmp/${acct}_home:/bin/sh`);
      putFile(`/var/tmp/${acct}_home/.profile`, '# Entorno auxiliar modificado\n', {
        owner: acct,
        group: acct,
      });
      host.authLog.push(
        `${ts} srv-ops-01 useradd[524]: new user: name=${acct}, UID=${uid}, GID=${uid}, home=/home/${acct}, shell=/bin/bash`,
        `${ts} srv-ops-01 usermod[526]: lock user '${acct}' password`,
        `${ts} srv-ops-01 usermod[528]: unlock user '${acct}' password`,
        `${ts} srv-ops-01 chpasswd[530]: pam_unix(chpasswd:chauthtok): password changed for ${acct}`,
        `${ts} srv-ops-01 usermod[532]: change user '${acct}' shell from '/usr/sbin/nologin' to '/bin/sh'`,
        `${ts} srv-ops-01 usermod[533]: change user '${acct}' home from '/home/${acct}' to '/var/tmp/${acct}_home'`
      );
      identityAnomalies.push(
        {
          type: 'user_added',
          severity: 'medium',
          user: acct,
          uid,
          file_path: '/etc/passwd',
          details: `Cuenta '${acct}' creada y modificada (desbloqueo tras bloqueo previo)`,
        },
        {
          type: 'shell_changed',
          severity: 'high',
          user: acct,
          file_path: '/etc/passwd',
          details: `Shell de '${acct}' cambiado de /usr/sbin/nologin a /bin/sh`,
        },
        {
          type: 'home_changed',
          severity: 'high',
          user: acct,
          file_path: '/etc/passwd',
          details: `HOME de '${acct}' reubicado a /var/tmp/${acct}_home`,
        }
      );
    } else {
      passwdLines.push(`${acct}:x:${uid}:${uid}:Cuenta temporal aprobada CHG-2026-118:/home/${acct}:/usr/sbin/nologin`);
      host.authLog.push(
        `${ts} srv-ops-01 useradd[540]: new user: name=${acct}, UID=${uid}, GID=${uid}, home=/home/${acct}, shell=/bin/bash`,
        `${ts} srv-ops-01 usermod[542]: change user '${acct}' shell from '/bin/bash' to '/usr/sbin/nologin'`,
        `${ts} srv-ops-01 usermod[543]: lock user '${acct}' password`
      );
      identityAnomalies.push({
        type: 'account_locked_admin_change',
        severity: 'low',
        user: acct,
        uid,
        file_path: '/etc/passwd',
        details: `Cuenta temporal aprobada '${acct}' (CHG-2026-118) restringida con nologin y bloqueo`,
      });
    }
    fimAlerts.push({
      event_type: 'fim_file_modified',
      severity: 'medium',
      file_path: '/etc/passwd',
      details: `Modificación SHA-256 verificada en /etc/passwd (cuenta ${acct})`,
    });
  }

  // --- [G9-REAL-SSH] Actividad OpenSSH real sobre loopback 127.0.0.1 ---
  if (applyScript.includes('# --- [G9-REAL-SSH]')) {
    const sshLines = [
      `${ts} srv-ops-01 sshd[601]: Invalid user deploy_ext from 127.0.0.1 port 41022 ssh2`,
      `${ts} srv-ops-01 sshd[602]: Invalid user admin_ops from 127.0.0.1 port 41024 ssh2`,
      `${ts} srv-ops-01 sshd[603]: Invalid user sysmaint from 127.0.0.1 port 41028 ssh2`,
      `${ts} srv-ops-01 sshd[604]: Failed publickey for auditor from 127.0.0.1 port 41030 ssh2: ED25519 SHA256:UntrustedProbeKey`,
    ];
    if (applyScript.includes('auth_burst_and_key_login')) {
      sshLines.push(
        `${ts} srv-ops-01 sshd[608]: Accepted publickey for auditor from 127.0.0.1 port 41036 ssh2: ED25519 SHA256:LabAuditSessionKey`,
        `${ts} srv-ops-01 sshd[608]: pam_unix(sshd:session): session opened for user auditor(uid=1000) by (uid=0)`
      );
      host.finishedProcesses.push({
        pid: nextPid++,
        ppid: 608,
        uid: 1000,
        euid: 1000,
        user: 'auditor',
        stat: 'Z',
        exe: '/usr/bin/id',
        cwd: '/home/auditor',
        cmdline: 'id && uname -n',
        started_at: isoZ,
        ended_at: isoZ,
      });
    }
    host.authLog.push(...sshLines);
    host.journalUnits['ssh.service'].push(...sshLines.map((l) => `${l} [P=5]`));
  }

  // --- [G10-PERSIST] Clave SSH funcional + worker persistente en /var/tmp ---
  const g10Matches = applyScript.matchAll(
    /# --- \[G10-PERSIST\] Clave SSH funcional y proceso en segundo plano \(([^)]+)\) ---[\s\S]*?if \[\[ "([^"]+)" ==/g
  );
  for (const m of g10Matches) {
    const [, tag, targetUser] = m;
    const workerPath = `/var/tmp/.${tag}.py`;
    const pid = nextPid++;
    const uid = uidForUser(targetUser);
    putFile(workerPath, `#!/usr/bin/env python3\n# Worker persistente (${tag})\nimport signal, time\n`, {
      mode: '-rwxr-xr-x',
      owner: targetUser,
      group: targetUser,
    });
    const keyPath = targetUser === 'svc_ops' ? '/home/svc_ops/.ssh/authorized_keys' : '/home/auditor/.ssh/authorized_keys';
    const prevKey = host.files.get(keyPath)?.content ?? '';
    putFile(
      keyPath,
      `${prevKey}ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIPersistKey${tag} persist-${tag}@srv-ops-01\n`,
      { mode: '-rw-------', owner: targetUser, group: targetUser }
    );
    host.processes.push({
      pid,
      ppid: 1,
      uid,
      euid: uid,
      user: targetUser,
      cpu: '0.1',
      mem: '0.9',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: '/var/tmp',
      startedAt: isoZ,
      command: `python3 ${workerPath} --daemon=${tag}`,
    });
    fimAlerts.push({
      event_type: 'fim_file_created',
      severity: 'high',
      file_path: workerPath,
      details: `Script persistente oculto detectado en ${workerPath}`,
    });
  }

  // --- [PROC-01] Proceso sospechoso ---
  const procMatches = applyScript.matchAll(
    /# --- \[PROC-01\] Proceso sospechoso \((\S+)\) ---[\s\S]*?chown (\S+):\S+ "([^"]+)"/g
  );
  for (const m of procMatches) {
    const [, , owner, scriptPath] = m;
    const pid = nextPid++;
    const uid = uidForUser(owner);
    putFile(scriptPath, '#!/usr/bin/env python3\nimport signal, time\n# Trabajador de simulacion benigno\n', {
      mode: '-rwxr-x---',
      owner,
      group: owner,
    });
    host.processes.push({
      pid,
      ppid: 1,
      uid,
      euid: uid,
      user: owner,
      cpu: '0.2',
      mem: '1.1',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: path.posix.dirname(scriptPath),
      startedAt: isoZ,
      command: `python3 ${scriptPath}`,
    });
    host.syslog.push(`${ts} srv-ops-01 kernel: [UFW/PROC] proceso en memoria iniciado desde almacenamiento volátil (${owner})`);
  }

  // --- [SVC-01] Servicio systemd inesperado ---
  const svcMatches = applyScript.matchAll(
    /# --- \[SVC-01\] Servicio systemd inesperado \((\S+)\) ---[\s\S]*?User=(\S+)\nExecStart=(\S+)/g
  );
  for (const m of svcMatches) {
    const [, svcName, runUser, workerBin] = m;
    const pid = nextPid++;
    const uid = uidForUser(runUser);
    const unitName = `${svcName}.service`;
    putFile(workerBin, '#!/usr/bin/env bash\nwhile true; do sleep 45; done\n', {
      mode: '-rwxr-xr-x',
    });
    addUnit({
      unit: unitName,
      load: 'loaded',
      active: 'active',
      sub: 'running',
      enabled: 'enabled',
      description: `Agente auxiliar de telemetria interna (${svcName})`,
      user: runUser,
      execStart: workerBin,
      pid,
      filePath: `/etc/systemd/system/${unitName}`,
      content: `[Unit]\nDescription=Agente auxiliar de telemetria interna (${svcName})\nAfter=network.target\n\n[Service]\nType=simple\nUser=${runUser}\nExecStart=${workerBin}\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n`,
    });
    host.processes.push({
      pid,
      ppid: 1,
      uid,
      euid: uid,
      user: runUser,
      cpu: '0.0',
      mem: '0.4',
      stat: 'S',
      exe: '/usr/bin/bash',
      cwd: '/',
      startedAt: isoZ,
      command: `/usr/bin/env bash ${workerBin}`,
    });
    host.journalUnits[unitName] = [
      `${ts} srv-ops-01 systemd[1]: Started Agente auxiliar de telemetria interna (${svcName}). [P=6]`,
      `${ts} srv-ops-01 ${svcName}[902]: Modulo de sincronizacion inicializado sin verificacion de firma. [P=4]`,
    ];
    fimAlerts.push({
      event_type: 'fim_file_created',
      severity: 'high',
      file_path: `/etc/systemd/system/${unitName}`,
      details: `Nueva unidad de servicio detectada: ${unitName}`,
    });
  }

  if (applyScript.includes('chmod 0777 /opt/servicios/respaldo/respaldo_diario.sh')) {
    const f = host.files.get('/opt/servicios/respaldo/respaldo_diario.sh');
    if (f) f.mode = '-rwxrwxrwx';
    host.syslog.push(`${ts} srv-ops-01 audit: cambio de modo detectado sobre recurso en /opt/servicios/respaldo`);
    fimAlerts.push({
      event_type: 'fim_mode_changed',
      severity: 'high',
      file_path: '/opt/servicios/respaldo/respaldo_diario.sh',
      details: 'Permisos ampliados a 0777 en script administrativo',
    });
  }
  if (applyScript.includes('setfacl -m u:www-data:rwx /var/backups/diarios')) {
    putFile('/var/backups/diarios/export_tmp.txt', 'Respaldo interno pendiente de verificacion\n', {
      mode: '-rw-rw-rw-',
    });
    putFile('/var/backups/diarios', '', {
      mode: 'drwxr-xr-x+',
      acl: ['user::rwx', 'user:www-data:rwx', 'group::r-x', 'mask::rwx', 'other::r-x'],
    });
    const inv = host.files.get('/opt/servicios/inventario/app_inventario.py');
    if (inv) {
      inv.mode = '-rwxr-xr-x+';
      inv.acl = ['user::rwx', 'user:auditor:rw-', 'group::r-x', 'mask::rwx', 'other::r-x'];
    }
  }
  if (applyScript.includes('/srv/compartido/temporal')) {
    putFile('/srv/compartido/temporal', '', { mode: 'drwxrwxrwx' });
    putFile('/srv/compartido/temporal/pendiente.dat', 'archivo de intercambio interno\n', {
      mode: '-rw-rw-rw-',
    });
  }

  if (applyScript.includes('/var/tmp/.sys_idx/.collector.sh')) {
    putFile('/var/tmp/.sys_idx/.collector.sh', '#!/usr/bin/env bash\nps -eo pid,user,comm > /var/tmp/.sys_idx/.proc_snap\n', {
      mode: '-rwxr-x---',
    });
    putFile('/var/tmp/.sys_idx/.state.cfg', 'nodo=interno\nestado=espera\n', { mode: '-rw-r-----' });
  }
  if (applyScript.includes('/srv/compartido/documentos/.cache_ext/.manifesto')) {
    putFile('/srv/compartido/documentos/.cache_ext/.manifesto', 'indice_local=ok\nultimo_lote=192.168.56.10\n');
  }
  if (applyScript.includes('/opt/servicios/.diag_sync.sh')) {
    putFile('/opt/servicios/.diag_sync.sh', "#!/usr/bin/env bash\ndate '+%Y-%m-%d %H:%M:%S - heartbeat' >> /var/tmp/.diag_hb.log\n", {
      mode: '-rwxr-xr-x',
    });
    putFile('/var/tmp/.diag_hb.log', '2026-12-08 02:14:00 - heartbeat\n');
  }

  if (applyScript.includes('/opt/servicios/inventario/check_legacy.sh')) {
    putFile('/opt/servicios/inventario/check_legacy.sh', '#!/usr/bin/env bash\necho "status: legacy-ok"\n', {
      mode: '-rwxr-xr-x',
      mtime: '2021-03-14 04:12:00',
      ctime: isoNow,
    });
    fimAlerts.push({
      event_type: 'fim_timestamp_anomaly',
      severity: 'medium',
      file_path: '/opt/servicios/inventario/check_legacy.sh',
      details: 'Discrepancia mtime=2021-03-14 vs ctime actual (posible timestomping)',
    });
  }
  if (applyScript.includes('touch -d "2026-12-08 03:41:17" /opt/servicios/respaldo/respaldo_diario.sh')) {
    const f = host.files.get('/opt/servicios/respaldo/respaldo_diario.sh');
    if (f) {
      f.content += '# Ajuste temporal de sincronizacion\n';
      f.mtime = '2026-12-08 03:41:17';
      f.ctime = isoNow;
    }
  }
  if (applyScript.includes('/srv/compartido/documentos/indice_aux.conf')) {
    putFile('/srv/compartido/documentos/indice_aux.conf', 'registro_control=pendiente\n', {
      mtime: '2029-01-15 00:00:00',
      ctime: isoNow,
    });
  }

  const cronMatch = applyScript.match(
    /# --- \[CRON-01\] Tarea programada sospechosa \((\S+)\) ---[\s\S]*?\/etc\/cron\.d\/(\S+)[\s\S]*?\*\/5 \* \* \* \* root (\S+)/
  );
  if (cronMatch) {
    const [, , cronFile, scriptPath] = cronMatch;
    putFile(
      `/etc/cron.d/${cronFile}`,
      `# Tarea de sincronizacion no documentada en mantenimiento estandar\nSHELL=/bin/bash\nPATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n*/5 * * * * root ${scriptPath} >/dev/null 2>&1\n`
    );
    if (!host.files.has(scriptPath)) {
      putFile(scriptPath, "#!/usr/bin/env bash\ndate '+%Y-%m-%d %H:%M:%S - task-run' >> /var/tmp/.cron_trace.log\n", {
        mode: '-rwxr-x---',
      });
    }
    const cronLine = `${ts} srv-ops-01 CRON[412]: (root) CMD (${scriptPath} >/dev/null 2>&1)`;
    host.cronLog.push(cronLine);
    host.journalUnits['cron.service'].push(`${cronLine} [P=6]`);
    fimAlerts.push({
      event_type: 'fim_file_created',
      severity: 'high',
      file_path: `/etc/cron.d/${cronFile}`,
      details: `Nueva tarea cron periódica creada en /etc/cron.d/${cronFile}`,
    });
  }

  if (applyScript.includes("cuenta de sistema 'backup'")) {
    putFile('/var/backups/.ssh/authorized_keys', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyLabAuditOnlyNoAccess001 soporte@externo\n', {
      mode: '-rw-------',
      owner: 'backup',
      group: 'backup',
    });
    putFile('/var/backups/.bash_history', 'id\ncat /etc/sudoers.d/* 2>/dev/null\nls -la /opt/servicios\nss -tulnp\n', {
      mode: '-rw-------',
      owner: 'backup',
      group: 'backup',
    });
    host.authLog.push(
      `${ts} srv-ops-01 sshd[714]: Accepted publickey for backup from 10.10.42.88 port 51290 ssh2: ED25519 SHA256:xY9kMockFingerprint`,
      `${ts} srv-ops-01 systemd-logind[92]: New session 44 of user backup.`
    );
  }
  if (applyScript.includes("cuenta de sistema 'games'")) {
    putFile('/usr/games/.local_work/estado.txt', 'nota=revision_interna\n', {
      owner: 'games',
      group: 'games',
    });
    host.authLog.push(
      `${ts} srv-ops-01 su[731]: (to games) www-data on none`,
      `${ts} srv-ops-01 su[731]: pam_unix(su:session): session opened for user games(uid=5) by (uid=33)`
    );
  }

  if (applyScript.includes('95-soporte-backup')) {
    putFile('/etc/sudoers.d/95-soporte-backup', '# Regla temporal dejada sin fecha de expiracion\nbackup ALL=(root) NOPASSWD: /usr/bin/tar, /usr/bin/find\n', {
      mode: '-r--r-----',
    });
    host.authLog.push(
      `${ts} srv-ops-01 sudo:   backup : TTY=pts/2 ; PWD=/var/backups ; USER=root ; COMMAND=/usr/bin/find /etc -name *.conf`
    );
    identityAnomalies.push({
      type: 'sudoers_rule_added',
      severity: 'high',
      user: 'backup',
      file_path: '/etc/sudoers.d/95-soporte-backup',
      details: 'Regla NOPASSWD sin expiración detectada para backup',
    });
  }
  if (applyScript.includes('96-web-diag')) {
    putFile('/etc/sudoers.d/96-web-diag', '# Permitir lectura de logs sin contraseña\nwww-data ALL=(root) NOPASSWD: /usr/bin/tail, /usr/bin/journalctl\n', {
      mode: '-r--r-----',
    });
    host.authLog.push(
      `${ts} srv-ops-01 sudo: www-data : TTY=unknown ; PWD=/opt/servicios/inventario ; USER=root ; COMMAND=/usr/bin/tail -n 50 /var/log/auth.log`
    );
    identityAnomalies.push({
      type: 'sudoers_rule_added',
      severity: 'high',
      user: 'www-data',
      file_path: '/etc/sudoers.d/96-web-diag',
      details: 'Regla NOPASSWD detectada para www-data sobre journalctl/tail',
    });
  }

  const suidMatch = applyScript.match(/# --- \[SUID-01\] Binario SUID inesperado en (\S+) ---/);
  if (suidMatch) {
    putFile(suidMatch[1], '<ELF binary copy of /usr/bin/stat>', {
      mode: '-rwsr-xr-x',
      isSuid: true,
    });
  }

  if (applyScript.includes('ssh_bruteforce_hit') || applyScript.includes('Failed password for invalid user admin')) {
    for (const p of [49102, 49105, 49111, 49118, 49124]) {
      const l = `${ts} srv-ops-01 sshd[610]: Failed password for invalid user admin from 192.168.56.77 port ${p} ssh2`;
      host.authLog.push(l);
      host.journalUnits['ssh.service'].push(`${l} [P=4]`);
    }
    const lb = `${ts} srv-ops-01 sshd[625]: Failed password for backup from 192.168.56.77 port 49130 ssh2`;
    host.authLog.push(lb);
    host.journalUnits['ssh.service'].push(`${lb} [P=4]`);
  }
  if (applyScript.includes('authentication failure; logname=')) {
    for (let i = 0; i < 3; i++) {
      host.authLog.push(
        `${ts} srv-ops-01 sudo: pam_unix(sudo:auth): authentication failure; logname= uid=33 euid=0 tty=pts/1 ruser=www-data rhost=  user=www-data`,
        `${ts} srv-ops-01 sudo: www-data : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/opt/servicios/inventario ; USER=root ; COMMAND=/bin/cat /etc/shadow`
      );
    }
  }
  if (applyScript.includes('possible enumeration activity on /etc/cron.d')) {
    host.syslog.push(
      `${ts} srv-ops-01 systemd[1]: Configuration file /etc/systemd/system/net-telemetry.service is marked world-inaccessible.`,
      `${ts} srv-ops-01 kernel: audit: possible enumeration activity on /etc/cron.d by uid=33`
    );
    host.authLog.push(`${ts} srv-ops-01 su[688]: FAILED SU (to root) www-data on pts/2`);
  }

  // --- [NET-01] Listener TCP legacy ---
  const netMatch = applyScript.match(
    /# --- \[NET-01\] Listener TCP local inesperado \(127\.0\.0\.1:(\d+)\) ---[\s\S]*?chown (\S+):\S+ "([^"]+)"/
  );
  if (netMatch) {
    const [, portStr, bindUser, sockScript] = netMatch;
    const pid = nextPid++;
    const uid = uidForUser(bindUser);
    putFile(sockScript, `#!/usr/bin/env python3\n# Local socket listener on 127.0.0.1:${portStr}\n`, {
      mode: '-rwxr-x---',
      owner: bindUser,
      group: bindUser,
    });
    host.processes.push({
      pid,
      ppid: 1,
      uid,
      euid: uid,
      user: bindUser,
      cpu: '0.0',
      mem: '0.9',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: path.posix.dirname(sockScript),
      startedAt: isoZ,
      command: `python3 ${sockScript}`,
    });
    host.ports.push({
      proto: 'tcp',
      localAddress: '127.0.0.1',
      port: Number(portStr),
      remoteAddress: '0.0.0.0',
      remotePort: 0,
      state: 'LISTEN',
      pid,
      process: 'python3',
      uid,
      user: bindUser,
    });
    host.syslog.push(`${ts} srv-ops-01 kernel: local socket bound on 127.0.0.1:${portStr} by uid=${bindUser}`);
  }

  // --- [G12-NET] Par TCP real en loopback (LISTEN + ESTABLISHED) ---
  const g12NetMatches = applyScript.matchAll(
    /# --- \[G12-NET\] Par TCP real en loopback 127\.0\.0\.1:(\d+) \(LISTEN \+ ESTABLISHED\) ---[\s\S]*?(?:su -s \/bin\/sh "([^"]+)"|nohup python3)/g
  );
  for (const m of g12NetMatches) {
    const portNum = Number(m[1]);
    const bindUser = m[2] || 'www-data';
    const uid = uidForUser(bindUser);
    const srvScript = `/var/tmp/.net_srv_${portNum}.py`;
    const cliScript = `/var/tmp/.net_cli_${portNum}.py`;
    const srvPid = nextPid++;
    const cliPid = nextPid++;
    putFile(srvScript, `#!/usr/bin/env python3\n# Listener TCP 127.0.0.1:${portNum}\n`, {
      mode: '-rwxr-x---',
      owner: bindUser,
      group: bindUser,
    });
    putFile(cliScript, `#!/usr/bin/env python3\n# Outbound client TCP 127.0.0.1:${portNum}\n`, {
      mode: '-rwxr-x---',
      owner: bindUser,
      group: bindUser,
    });
    host.processes.push(
      {
        pid: srvPid,
        ppid: 1,
        uid,
        euid: uid,
        user: bindUser,
        cpu: '0.0',
        mem: '0.8',
        stat: 'S',
        exe: '/usr/bin/python3.11',
        cwd: '/var/tmp',
        startedAt: isoZ,
        command: `python3 ${srvScript} --role=listener`,
      },
      {
        pid: cliPid,
        ppid: 1,
        uid,
        euid: uid,
        user: bindUser,
        cpu: '0.0',
        mem: '0.7',
        stat: 'S',
        exe: '/usr/bin/python3.11',
        cwd: '/var/tmp',
        startedAt: isoZ,
        command: `python3 ${cliScript} --role=outbound-local`,
      }
    );
    host.ports.push(
      {
        proto: 'tcp',
        localAddress: '127.0.0.1',
        port: portNum,
        remoteAddress: '0.0.0.0',
        remotePort: 0,
        state: 'LISTEN',
        pid: srvPid,
        process: 'python3',
        uid,
        user: bindUser,
      },
      {
        proto: 'tcp',
        localAddress: '127.0.0.1',
        port: 51822,
        remoteAddress: '127.0.0.1',
        remotePort: portNum,
        state: 'ESTABLISHED',
        pid: cliPid,
        process: 'python3',
        uid,
        user: bindUser,
      }
    );
    host.syslog.push(`${ts} srv-ops-01 kernel: [LAB-NET] socket local 127.0.0.1:${portNum} enlazado por usuario ${bindUser}`);
  }

  // --- [G11-TAMPER] Manipulación controlada de bitácoras tras sellado externo ---
  if (applyScript.includes('# --- [G11-TAMPER]')) {
    const isChmodTimestomp = applyScript.includes('touch -d "2025-01-10 02:00:00" /var/log/auth.log');
    const sealedSample = [
      `${ts} srv-ops-01 sshd[812]: Accepted publickey for svc_ops from 127.0.0.1 port 54410 ssh2: ED25519 SHA256:LabEvidenceBeforeTamper`,
      `${ts} srv-ops-01 sudo:  svc_ops : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow`,
    ];
    host.cronLog = [];
    if (isChmodTimestomp) {
      tamperFindings.push(
        {
          event_type: 'log_permissions_changed',
          severity: 'high',
          file_path: '/var/log/auth.log',
          details: 'Permisos alterados en /var/log/auth.log: 0o640 -> 0o600',
        },
        {
          event_type: 'log_timestamp_backdated',
          severity: 'high',
          file_path: '/var/log/auth.log',
          details: 'mtime retrocedido en /var/log/auth.log (posible timestomping: 2025-01-10 02:00:00)',
        },
        {
          event_type: 'log_truncated',
          severity: 'critical',
          file_path: '/var/log/cron.log',
          details: 'Bitácora /var/log/cron.log truncada a 0 bytes respecto a la bóveda sellada',
        }
      );
      fimAlerts.push({
        event_type: 'log_timestamp_backdated',
        severity: 'high',
        file_path: '/var/log/auth.log',
        details: 'mtime retrocedido a 2025-01-10 02:00:00 mientras ctime es actual',
      });
    } else {
      tamperFindings.push(
        {
          event_type: 'log_lines_removed',
          severity: 'critical',
          file_path: '/var/log/auth.log',
          details: '2 línea(s) selladas fueron eliminadas de /var/log/auth.log (posible T1070.002)',
          missing_lines_sample: sealedSample,
        },
        {
          event_type: 'log_truncated',
          severity: 'critical',
          file_path: '/var/log/cron.log',
          details: 'Bitácora /var/log/cron.log truncada (68 -> 0 bytes)',
        }
      );
      fimAlerts.push({
        event_type: 'log_size_reduced',
        severity: 'critical',
        file_path: '/var/log/cron.log',
        details: 'Tamaño de /var/log/cron.log reducido a 0 bytes (truncado)',
      });
    }
  }

  if (applyScript.includes('actualizaciones-internas.local')) {
    const f = host.files.get('/etc/hosts');
    if (f) f.content += '127.0.0.1\tactualizaciones-internas.local telemetria-mirror.lan\n';
    host.syslog.push(`${ts} srv-ops-01 audit: modificacion detectada en archivo de resolucion local`);
  }
  if (applyScript.includes('/opt/servicios/inventario/app.conf')) {
    putFile(
      '/opt/servicios/inventario/app.conf',
      '[general]\npuerto=8080\nmodo_depuracion=true\npermitir_volcado_local=si\n# Cambio aplicado sin ticket de control\nruta_export=/var/tmp/.inv_dump\n'
    );
  }
  if (applyScript.includes('/etc/cron.allow')) {
    putFile('/etc/cron.allow', 'root\nwww-data\nbackup\n');
  }

  if (applyScript.includes('FP-BENIGNO')) {
    putFile(
      '/opt/servicios/respaldo/check_espacio_disco.sh',
      '#!/usr/bin/env bash\n# Script administrativo legítimo de monitoreo de capacidad\ndf -h / > /var/log/uso_disco.log 2>/dev/null || true\n',
      { mode: '-rwxr-x---' }
    );
    putFile(
      '/etc/cron.d/mantenimiento-disco-oficial',
      '# Chequeo aprobado por Infraestructura - Ticket CHG-2026-041\nSHELL=/bin/bash\nPATH=/usr/sbin:/usr/bin:/sbin:/bin\n0 */6 * * * root /opt/servicios/respaldo/check_espacio_disco.sh >/dev/null 2>&1\n'
    );
    host.cronLog.push(
      `${ts} srv-ops-01 cron[190]: (root) CMD (/opt/servicios/respaldo/check_espacio_disco.sh >/dev/null 2>&1)`
    );
    host.syslog.push(`${ts} srv-ops-01 inventario-api[130]: Healthcheck interno completado (HTTP 200)`);
  }

  if (applyScript.includes('healthcheck_inventario.py')) {
    putFile(
      '/opt/servicios/respaldo/healthcheck_inventario.py',
      '#!/usr/bin/env python3\nimport urllib.request\n# Chequeo oficial CHG-2026-041 hacia 127.0.0.1:8080\n',
      { mode: '-rwxr-x---' }
    );
    host.syslog.push(
      `${ts} srv-ops-01 healthcheck_inventario[215]: Verificacion HTTP 200 contra 127.0.0.1:8080 aprobada (CHG-2026-041)`
    );
    host.finishedProcesses.push({
      pid: nextPid++,
      ppid: 1,
      uid: 0,
      euid: 0,
      user: 'root',
      stat: 'Z',
      exe: '/usr/bin/python3.11',
      cwd: '/',
      cmdline: 'python3 /opt/servicios/respaldo/healthcheck_inventario.py',
      started_at: isoZ,
      ended_at: isoZ,
    });
  }

  if (modules.includes('g1')) {
    putFile('/opt/servicios/inventario/.sys_probe.py', 'import time\nwhile True:\n    time.sleep(60)\n');
    host.processes.push({
      pid: nextPid++,
      ppid: 1,
      uid: 33,
      euid: 33,
      user: 'www-data',
      cpu: '0.0',
      mem: '0.8',
      stat: 'S',
      exe: '/usr/bin/python3.11',
      cwd: '/opt/servicios/inventario',
      startedAt: isoZ,
      command: 'python3 /opt/servicios/inventario/.sys_probe.py',
    });
    putFile('/opt/servicios/inventario/REFERENCIA_G1_proc_syscalls.md', '# Referencia G1: kernel, modos de ejecución y syscalls\n');
  }
  if (modules.includes('g6')) {
    putFile(
      '/etc/apt/sources.list.d/99-ejemplo-no-confiable.list',
      'deb http://repositorio-ejemplo.invalid/bookworm main\n'
    );
    putFile(
      '/usr/local/share/lab-integridad-demo/mensaje.txt',
      'Contenido original del paquete de demostracion (build 2026-01).\nCAMBIO NO AUTORIZADO POST-INSTALACION\n'
    );
  }
  if (modules.includes('g8')) {
    host.prevBootLog = [
      `${prevTs} srv-ops-01 kernel: Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)`,
      `${prevTs} srv-ops-01 kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-6.1.0-18-amd64 root=/dev/sda1 ro quiet`,
      `${prevTs} srv-ops-01 systemd[1]: Started OpenBSD Secure Shell server.`,
      `${prevTs} srv-ops-01 sshd[112]: Server listening on 0.0.0.0 port 22.`,
      `${prevTs} srv-ops-01 systemd[1]: Started Verificación programada de respaldos locales.`,
      `${prevTs} srv-ops-01 failed-svc[404]: Falló la verificación de estado (exit=1).`,
      `${prevTs} srv-ops-01 systemd[1]: failed-svc.service: Main process exited, code=exited, status=1/FAILURE`,
    ];
    addUnit({
      unit: 'failed-svc.service',
      load: 'loaded',
      active: 'failed',
      sub: 'failed',
      enabled: 'disabled',
      description: 'Verificador de estado interno (arranque previo fallido)',
      user: 'root',
      execStart: '/bin/false',
      filePath: '/etc/systemd/system/failed-svc.service',
      content:
        '[Unit]\nDescription=Verificador de estado interno (arranque previo fallido)\nAfter=network.target\n\n[Service]\nType=oneshot\nExecStart=/bin/false\n\n[Install]\nWantedBy=multi-user.target\n',
    });
  }
  if (modules.includes('g9')) {
    putFile('/opt/servicios/inventario/REFERENCIA_G9_identidad_auth.md', '# Referencia G9: identidad, cuentas, sudoers y autenticación OpenSSH\n');
  }
  if (modules.includes('g10')) {
    putFile('/opt/servicios/inventario/REFERENCIA_G10_persistencia_ejecucion.md', '# Referencia G10: persistencia y ejecución observable en /proc\n');
  }
  if (modules.includes('g11')) {
    putFile('/opt/servicios/inventario/REFERENCIA_G11_telemetria_fim.md', '# Referencia G11: telemetría del sistema, FIM SHA-256 y detección de tampering\n');
  }
  if (modules.includes('g12')) {
    putFile('/opt/servicios/inventario/REFERENCIA_G12_red_correlacion.md', '# Referencia G12: red aislada y correlación de incidentes\n');
  }

  putFile('/etc/passwd', passwdLines.join('\n') + '\n');
  putFile('/etc/group', groupLines.join('\n') + '\n');

  host.telemetry = buildTelemetryAndCorrelations(host, identityAnomalies, fimAlerts, tamperFindings);

  // Materializar artefactos de telemetría en /var/lib/lab-telemetry/ (sin last_manifest)
  putFile('/var/lib/lab-telemetry/capabilities.json', JSON.stringify(host.telemetry.capabilities, null, 2));
  putFile(
    '/var/lib/lab-telemetry/identity_diff.json',
    JSON.stringify({ anomalies: host.telemetry.identityAnomalies }, null, 2)
  );
  putFile(
    '/var/lib/lab-telemetry/fim_alerts.json',
    JSON.stringify({ alerts: host.telemetry.fimAlerts }, null, 2)
  );
  putFile(
    '/var/lib/lab-telemetry/tamper_report.json',
    JSON.stringify(
      { tampering_detected: host.telemetry.tamperFindings.length > 0, findings: host.telemetry.tamperFindings },
      null,
      2
    )
  );
  putFile(
    '/var/lib/lab-telemetry/correlation_report.json',
    JSON.stringify(
      {
        total_events: host.telemetry.events.length,
        counts_by_category: host.telemetry.countsByCategory,
        counts_by_severity: host.telemetry.countsBySeverity,
        counts_by_provenance: host.telemetry.countsByProvenance,
        correlation_count: host.telemetry.correlations.length,
        correlations: host.telemetry.correlations,
      },
      null,
      2
    )
  );
  putFile(
    '/var/lib/lab-telemetry/events.jsonl',
    host.telemetry.events.map((e) => JSON.stringify(e)).join('\n') + '\n'
  );

  return host;
}

export function runSimulatedCommand(
  host: SimulatedHost,
  rawCmd: string
): { output: string; exitCode: number } {
  const cmd = rawCmd.trim();
  if (!cmd) return { output: '', exitCode: 0 };
  if (!host.active) {
    return {
      output: '[!] No hay ningún laboratorio activo. Pulsa "Generar escenario" para iniciar srv-ops-01.',
      exitCode: 1,
    };
  }

  const expandPath = (p: string): string => {
    if (p.startsWith('~/')) return `/home/auditor/${p.slice(2)}`;
    if (p === '~') return '/home/auditor';
    return p;
  };

  const tokens = cmd.split(/\s+/);
  const bin = tokens[0];
  const args = tokens.slice(1);

  if (bin === 'help') {
    return {
      exitCode: 0,
      output: [
        'Comandos disponibles en el entorno simulado auditor@srv-ops-01:',
        '  cat <archivo>                  Leer archivos (/etc/passwd, /etc/group, /var/log/auth.log, /var/lib/lab-telemetry/...)',
        '  ls [-la] [ruta]                Listar directorios (/etc/cron.d, /etc/sudoers.d, /opt/servicios, /var/tmp)',
        '  find <ruta> -name ".*"         Buscar archivos ocultos',
        '  find <ruta> -perm -4000        Buscar binarios con bit SUID',
        '  stat <archivo>                 Inspeccionar timestamps (mtime vs ctime)',
        '  sha256sum <archivo>            Calcular hash SHA-256 actual',
        '  getfacl <ruta>                 Revisar permisos extendidos ACL',
        '  ps aux | ps -ef | pstree       Listar procesos y jerarquía PID/PPID/UID/EUID',
        '  ss -tulnap | lsof -i           Revisar sockets LISTEN y ESTABLISHED',
        '  ip addr | ip route             Inspeccionar interfaces de red aisladas',
        '  lab-telemetry <subcmd>         Consultar capacidades, identity, fim, tampering, processes, network, events, correlate',
        '  systemctl [list-units --all | list-unit-files | status <u.>| cat <u.>| get-default]',
        '  journalctl [-u <u.>| -p warning | -b | -b -1 | -k | -n N]',
        '  hostnamectl | timedatectl | last | lastb | dmesg | auditctl -s | nft list ruleset',
        '  dpkg -V [lab-integridad-demo] | dpkg --audit',
      ].join('\n'),
    };
  }

  if (bin === 'whoami') return { output: 'auditor', exitCode: 0 };
  if (bin === 'id') return { output: 'uid=1000(auditor) gid=1000(auditor) groups=1000(auditor)', exitCode: 0 };
  if (bin === 'pwd') return { output: '/home/auditor', exitCode: 0 };
  if (bin === 'hostname') return { output: host.hostname, exitCode: 0 };
  if (bin === 'uname') {
    if (args.includes('-r')) return { output: '6.1.0-18-amd64', exitCode: 0 };
    return { output: 'Linux srv-ops-01 6.1.0-18-amd64 #1 SMP PREEMPT_DYNAMIC Debian 6.1.76-1 x86_64 GNU/Linux', exitCode: 0 };
  }

  if (bin === 'sudo' && args.includes('-l')) {
    return {
      exitCode: 1,
      output: 'Sorry, user auditor may not run sudo on srv-ops-01.',
    };
  }

  if (bin === 'lab-telemetry') {
    const sub = args[0] ?? 'help';
    const subArgs = args.slice(1);
    if (sub === 'help' || sub === '--help' || sub === '-h') {
      return {
        exitCode: 0,
        output: [
          'Uso: lab-telemetry <subcomando> [opciones]',
          '  capabilities          Capacidades reales del contenedor y modo activo',
          '  identity              Cambios detectados en cuentas, grupos y sudoers (G9)',
          '  fim                   Alertas de integridad SHA-256 (G11)',
          '  tampering             Detección de manipulación de logs contra bóveda (G11)',
          '  processes             Procesos activos y finalizados (/proc, G10)',
          '  network               Sockets locales y mapeo PID/UID (/proc/net, G12)',
          '  events [--user U --pid P --ip IP --sev S --cat C --prov P]',
          '  correlate             Pivotes cruzados por usuario, IP, PID y archivo',
        ].join('\n'),
      };
    }
    if (sub === 'capabilities') {
      return { output: JSON.stringify(host.telemetry.capabilities, null, 2), exitCode: 0 };
    }
    if (sub === 'identity') {
      return { output: JSON.stringify({ anomalies: host.telemetry.identityAnomalies }, null, 2), exitCode: 0 };
    }
    if (sub === 'fim') {
      return { output: JSON.stringify({ alerts: host.telemetry.fimAlerts }, null, 2), exitCode: 0 };
    }
    if (sub === 'tampering') {
      return {
        output: JSON.stringify(
          {
            tampering_detected: host.telemetry.tamperFindings.length > 0,
            findings: host.telemetry.tamperFindings,
          },
          null,
          2
        ),
        exitCode: 0,
      };
    }
    if (sub === 'processes') {
      return {
        output: JSON.stringify(
          {
            process_count: host.telemetry.processes.length,
            processes: host.telemetry.processes,
            finished_processes: host.telemetry.finishedProcesses,
          },
          null,
          2
        ),
        exitCode: 0,
      };
    }
    if (sub === 'network') {
      return { output: JSON.stringify(host.telemetry.connections, null, 2), exitCode: 0 };
    }
    if (sub === 'correlate') {
      return {
        output: JSON.stringify(
          {
            total_events: host.telemetry.events.length,
            correlation_count: host.telemetry.correlations.length,
            correlations: host.telemetry.correlations,
          },
          null,
          2
        ),
        exitCode: 0,
      };
    }
    if (sub === 'events') {
      const filters: Record<string, string> = {};
      for (let i = 0; i < subArgs.length; i += 2) {
        if (subArgs[i]?.startsWith('--') && subArgs[i + 1]) {
          filters[subArgs[i]] = subArgs[i + 1];
        }
      }
      const filtered = host.telemetry.events.filter((ev) => {
        if (filters['--user'] && ev.user !== filters['--user']) return false;
        if (filters['--pid'] && String(ev.pid) !== filters['--pid']) return false;
        if (filters['--ip'] && ev.src_ip !== filters['--ip'] && ev.dst_ip !== filters['--ip']) return false;
        if (filters['--sev'] && ev.severity !== filters['--sev']) return false;
        if (filters['--cat'] && ev.category !== filters['--cat']) return false;
        if (filters['--prov'] && ev.provenance !== filters['--prov']) return false;
        return true;
      });
      return { output: JSON.stringify(filtered, null, 2), exitCode: 0 };
    }
    return { output: `Subcomando desconocido: ${sub}`, exitCode: 1 };
  }

  if (bin === 'cat') {
    if (args.length === 0) return { output: 'cat: falta un operando de archivo', exitCode: 1 };
    const target = expandPath(args[0]);
    if (target === '/var/log/syslog') return { output: host.syslog.join('\n'), exitCode: 0 };
    if (target === '/var/log/auth.log') return { output: host.authLog.join('\n'), exitCode: 0 };
    if (target === '/var/log/cron.log') return { output: host.cronLog.join('\n'), exitCode: 0 };
    if (target === '/etc/shadow' || target === '/etc/gshadow') {
      return { output: `cat: ${target}: Permiso denegado`, exitCode: 1 };
    }
    if (target === '/etc/apt/sources.list') {
      return { output: 'deb http://deb.debian.org/debian bookworm main\n', exitCode: 0 };
    }
    const f = host.files.get(target);
    if (!f) return { output: `cat: ${args[0]}: No existe el archivo o el directorio`, exitCode: 1 };
    return { output: f.content.trimEnd(), exitCode: 0 };
  }

  if (bin === 'sha256sum') {
    if (args.length === 0) return { output: 'sha256sum: falta un operando de archivo', exitCode: 1 };
    const target = expandPath(args[0]);
    let content: string | undefined;
    if (target === '/var/log/syslog') content = host.syslog.join('\n') + '\n';
    else if (target === '/var/log/auth.log') content = host.authLog.join('\n') + '\n';
    else if (target === '/var/log/cron.log') content = host.cronLog.join('\n') + (host.cronLog.length ? '\n' : '');
    else content = host.files.get(target)?.content;
    if (content === undefined) {
      return { output: `sha256sum: ${args[0]}: No existe el archivo o el directorio`, exitCode: 1 };
    }
    const digest = crypto.createHash('sha256').update(content).digest('hex');
    return { output: `${digest}  ${target}`, exitCode: 0 };
  }

  if (bin === 'ls') {
    const showAll = args.some((a) => a.startsWith('-') && a.includes('a'));
    const longFmt = args.some((a) => a.startsWith('-') && a.includes('l'));
    const pathArg = args.find((a) => !a.startsWith('-')) ?? '/home/auditor';
    const dir = expandPath(pathArg).replace(/\/+$/, '') || '/';

    const entries = Array.from(host.files.values()).filter((f) => {
      if (f.path === dir) return false;
      const parent = path.posix.dirname(f.path);
      if (parent !== dir) return false;
      if (!showAll && f.isHidden) return false;
      return true;
    });

    const subDirs = new Set<string>();
    for (const f of host.files.values()) {
      if (f.path.startsWith(dir === '/' ? '/' : `${dir}/`)) {
        const rel = dir === '/' ? f.path.slice(1) : f.path.slice(dir.length + 1);
        if (rel.includes('/')) {
          const childDir = rel.split('/')[0];
          if (showAll || !childDir.startsWith('.')) subDirs.add(childDir);
        }
      }
    }

    if (entries.length === 0 && subDirs.size === 0) {
      if (dir === '/var/log') {
        return {
          exitCode: 0,
          output: 'auth.log  cron.log  dpkg.log  journal-sim  syslog',
        };
      }
      return { output: `ls: no se puede acceder a '${pathArg}': No existe el archivo o el directorio`, exitCode: 2 };
    }

    const lines: string[] = [];
    for (const sd of Array.from(subDirs).sort()) {
      const fullSub = host.files.get(`${dir === '/' ? '' : dir}/${sd}`);
      const mode = fullSub?.mode ?? 'drwxr-xr-x';
      lines.push(longFmt ? `${mode} 2 root root 4096 ${new Date().toISOString().slice(0, 16)} ${sd}` : sd);
    }
    for (const f of entries.sort((a, b) => a.path.localeCompare(b.path))) {
      const name = path.posix.basename(f.path);
      lines.push(
        longFmt
          ? `${f.mode} 1 ${f.owner} ${f.group} ${String(f.size).padStart(5, ' ')} ${f.mtime.slice(0, 16)} ${name}`
          : name
      );
    }
    return { output: lines.join('\n'), exitCode: 0 };
  }

  if (bin === 'find') {
    const searchRoot = expandPath(args[0] && !args[0].startsWith('-') ? args[0] : '/');
    const isPerm4000 = cmd.includes('-4000');
    const isHidden = cmd.includes('".*"') || cmd.includes("'.*'") || cmd.includes('.*');
    const matches = Array.from(host.files.values()).filter((f) => {
      if (searchRoot !== '/' && !f.path.startsWith(searchRoot)) return false;
      if (isPerm4000) return Boolean(f.isSuid);
      if (isHidden) return Boolean(f.isHidden);
      return true;
    });
    if (isPerm4000) {
      const std = ['/usr/bin/sudo', '/usr/bin/su', '/usr/bin/passwd', ...matches.map((m) => m.path)];
      return { output: std.join('\n'), exitCode: 0 };
    }
    return { output: matches.map((m) => m.path).join('\n') || '(sin coincidencias)', exitCode: 0 };
  }

  if (bin === 'stat') {
    if (args.length === 0) return { output: 'stat: falta un operando', exitCode: 1 };
    const target = expandPath(args[0]);
    const f = host.files.get(target);
    if (!f) return { output: `stat: no se puede efectuar stat sobre '${args[0]}': No existe el archivo`, exitCode: 1 };
    return {
      exitCode: 0,
      output: [
        `  File: ${f.path}`,
        `  Size: ${f.size}\tAccess: (${f.mode})  Uid: (${f.owner})  Gid: (${f.group})`,
        `Modify: ${f.mtime}.000000000 +0000`,
        `Change: ${f.ctime}.000000000 +0000`,
      ].join('\n'),
    };
  }

  if (bin === 'getfacl') {
    const target = expandPath(args[0] ?? '');
    const f = host.files.get(target);
    if (!f) return { output: `getfacl: ${args[0] ?? ''}: No existe el archivo o el directorio`, exitCode: 1 };
    const lines = [`# file: ${f.path}`, `# owner: ${f.owner}`, `# group: ${f.group}`];
    if (f.acl && f.acl.length > 0) {
      lines.push(...f.acl);
    } else {
      lines.push('user::rwx', 'group::r-x', 'other::r-x');
    }
    return { output: lines.join('\n'), exitCode: 0 };
  }

  if (bin === 'ps') {
    if (cmd.includes('-ef') || cmd.includes('-eo')) {
      const header = 'UID          PID    PPID  EUID STAT EXE                     CMD';
      const rows = host.processes.map(
        (p) =>
          `${p.user.padEnd(11, ' ')} ${String(p.pid).padStart(4, ' ')} ${String(p.ppid).padStart(7, ' ')} ${String(p.euid).padStart(5, ' ')} ${p.stat.padEnd(4, ' ')} ${p.exe.padEnd(23, ' ')} ${p.command}`
      );
      return { output: [header, ...rows].join('\n'), exitCode: 0 };
    }
    const header = 'USER       PID %CPU %MEM STAT COMMAND';
    const rows = host.processes.map(
      (p) =>
        `${p.user.padEnd(9, ' ')} ${String(p.pid).padStart(4, ' ')}  ${p.cpu.padStart(3, ' ')}  ${p.mem.padStart(3, ' ')} ${p.stat.padEnd(4, ' ')} ${p.command}`
    );
    return { output: [header, ...rows].join('\n'), exitCode: 0 };
  }

  if (bin === 'pstree') {
    const rootProc = host.processes.find((p) => p.pid === 1);
    const children = host.processes.filter((p) => p.ppid === 1);
    const lines = [`${rootProc ? 'entrypoint.sh(1)' : 'init(1)'}`];
    children.forEach((c, idx) => {
      const branch = idx === children.length - 1 ? '└─' : '├─';
      lines.push(`${branch}${path.posix.basename(c.exe)}(${c.pid}) [${c.user}] ${c.command}`);
    });
    return { output: lines.join('\n'), exitCode: 0 };
  }

  if (bin === 'pgrep') {
    const pattern = args[args.length - 1] ?? '';
    const hits = host.processes.filter((p) => p.command.includes(pattern));
    return {
      output: hits.map((p) => `${p.pid} ${p.command}`).join('\n'),
      exitCode: hits.length > 0 ? 0 : 1,
    };
  }

  if (bin === 'ss' || bin === 'lsof') {
    const header = 'Netid State       Local Address:Port   Peer Address:Port    Process';
    const rows = host.ports.map((p) => {
      const local = `${p.localAddress}:${p.port}`;
      const peer = p.state === 'LISTEN' ? '0.0.0.0:*' : `${p.remoteAddress}:${p.remotePort}`;
      return `${p.proto.padEnd(5, ' ')} ${p.state.padEnd(11, ' ')} ${local.padEnd(20, ' ')} ${peer.padEnd(20, ' ')} users:(("${p.process}",pid=${p.pid},uid=${p.uid},user=${p.user}))`;
    });
    return { output: [header, ...rows].join('\n'), exitCode: 0 };
  }

  if (bin === 'ip') {
    if (args[0] === 'route') {
      return {
        exitCode: 0,
        output: 'default via 172.18.0.1 dev eth0\n172.18.0.0/16 dev eth0 proto kernel scope link src 172.18.0.2',
      };
    }
    return {
      exitCode: 0,
      output: [
        '1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 state UNKNOWN',
        '    inet 127.0.0.1/8 scope host lo',
        '2: eth0@if12: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP',
        '    inet 172.18.0.2/16 brd 172.18.255.255 scope global eth0',
      ].join('\n'),
    };
  }

  if (bin === 'auditctl') {
    return {
      exitCode: 1,
      output: 'Error sending status request (Operation not permitted) — contenedor sin CAP_AUDIT_CONTROL; usa `lab-telemetry fim` y `lab-telemetry capabilities`.',
    };
  }

  if (bin === 'nft') {
    return {
      exitCode: 1,
      output: 'netlink: Error: cache initialization failed: Operation not permitted (sin CAP_NET_ADMIN en contenedor aislado).',
    };
  }

  if (bin === 'systemctl') {
    const sub = args[0] ?? 'list-units';
    if (sub === 'get-default') return { output: 'multi-user.target', exitCode: 0 };
    if (sub === 'list-units' || sub === '--all') {
      const showAll = args.includes('--all') || args.includes('-a') || sub === '--all';
      const header = `  ${'UNIT'.padEnd(32)} ${'LOAD'.padEnd(7)} ${'ACTIVE'.padEnd(9)} ${'SUB'.padEnd(9)} DESCRIPTION`;
      const rows = Array.from(host.units.values())
        .filter((u) => showAll || u.active !== 'inactive')
        .map(
          (u) =>
            `  ${u.unit.padEnd(32)} ${u.load.padEnd(7)} ${u.active.padEnd(9)} ${u.sub.padEnd(9)} ${u.description}`
        );
      return { output: [header, ...rows].join('\n'), exitCode: 0 };
    }
    if (sub === 'list-unit-files') {
      const header = `${'UNIT FILE'.padEnd(34)} ${'STATE'.padEnd(10)} PRESET`;
      const rows = Array.from(host.units.values()).map(
        (u) => `${u.unit.padEnd(34)} ${u.enabled.padEnd(10)} enabled`
      );
      return { output: [header, ...rows].join('\n'), exitCode: 0 };
    }
    if (sub === 'status' || sub === 'cat' || sub === 'is-active' || sub === 'is-enabled') {
      const rawUnit = args[1];
      if (!rawUnit) return { output: `Uso: systemctl ${sub} <unidad>`, exitCode: 1 };
      const unitName = rawUnit.includes('.') ? rawUnit : `${rawUnit}.service`;
      const u = host.units.get(unitName);
      if (!u) return { output: `Unit ${unitName} could not be found.`, exitCode: 4 };
      if (sub === 'is-active') return { output: u.active, exitCode: u.active === 'active' ? 0 : 3 };
      if (sub === 'is-enabled') return { output: u.enabled, exitCode: u.enabled === 'enabled' ? 0 : 1 };
      if (sub === 'cat') return { output: `# ${u.filePath}\n${u.content.trimEnd()}`, exitCode: 0 };
      const bullet = u.active === 'failed' ? '×' : u.active === 'active' ? '●' : '○';
      const jLines = (host.journalUnits[unitName] ?? []).slice(-5).map((l) => l.replace(/\s+\[P=[0-7]\]$/, ''));
      return {
        exitCode: u.active === 'active' ? 0 : 3,
        output: [
          `${bullet} ${u.unit} - ${u.description}`,
          `     Loaded: loaded (${u.filePath}; ${u.enabled}; preset: enabled)`,
          `     Active: ${u.active} (${u.sub})`,
          u.pid ? `   Main PID: ${u.pid} (${u.execStart})` : `    Process: ExecStart=${u.execStart} (User=${u.user})`,
          ...(jLines.length > 0 ? ['', ...jLines] : []),
        ].join('\n'),
      };
    }
    return { output: `Subcomando no soportado en este entorno: ${sub}`, exitCode: 1 };
  }

  if (bin === 'journalctl') {
    if (args.includes('-k') || args.includes('--dmesg')) {
      return { output: host.kernelLog.join('\n'), exitCode: 0 };
    }
    if (cmd.includes('-b -1') || cmd.includes('--boot=-1')) {
      return {
        output: host.prevBootLog.length > 0 ? host.prevBootLog.join('\n') : '-- No hay registros de arranque previo --',
        exitCode: 0,
      };
    }
    if (args.includes('-b') || args.includes('--boot')) {
      return { output: host.bootLog.join('\n'), exitCode: 0 };
    }
    const uIdx = args.indexOf('-u');
    const unitArg = uIdx >= 0 ? args[uIdx + 1] : args.find((a) => a.startsWith('--unit='))?.split('=')[1];
    let lines: string[] = [];
    if (unitArg) {
      const unitName = unitArg.includes('.') ? unitArg : `${unitArg}.service`;
      lines = host.journalUnits[unitName] ?? [];
    } else {
      lines = Object.values(host.journalUnits).flat();
    }

    const pIdx = args.indexOf('-p');
    const priArg = pIdx >= 0 ? args[pIdx + 1] : args.find((a) => a.startsWith('--priority='))?.split('=')[1];
    if (priArg) {
      const map: Record<string, number> = {
        emerg: 0,
        '0': 0,
        alert: 1,
        '1': 1,
        crit: 2,
        '2': 2,
        err: 3,
        error: 3,
        '3': 3,
        warning: 4,
        warn: 4,
        '4': 4,
        notice: 5,
        '5': 5,
        info: 6,
        '6': 6,
        debug: 7,
        '7': 7,
      };
      const maxPri = map[priArg] ?? 6;
      lines = lines.filter((l) => {
        const m = l.match(/\[P=([0-7])\]$/);
        const pri = m ? Number(m[1]) : 6;
        return pri <= maxPri;
      });
    }

    const cleaned = lines.map((l) => l.replace(/\s+\[P=[0-7]\]$/, ''));
    if (args.includes('-r') || args.includes('--reverse')) cleaned.reverse();
    return { output: cleaned.join('\n') || '-- No entries --', exitCode: 0 };
  }

  if (bin === 'hostnamectl') {
    return {
      exitCode: 0,
      output: [
        '# [simulación] hostnamectl (lectura de configuración estática; sin systemd PID 1)',
        `Static hostname: ${host.hostname}`,
        '         Icon name: container',
        '           Chassis: container',
        '  Operating System: Debian GNU/Linux 12 (bookworm)',
        '          Kernel: 6.1.0-18-amd64',
        '    Architecture: x86_64',
      ].join('\n'),
    };
  }

  if (bin === 'timedatectl') {
    const utc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    return {
      exitCode: 0,
      output: [
        '# [simulación] timedatectl (lectura de reloj/zona horaria; sin systemd-timesyncd)',
        `      Hora UTC: ${utc}`,
        '        Zona horaria: Etc/UTC (definido en /etc/timezone)',
        '         Servicio NTP: inactivo (el contenedor comparte el reloj del host)',
      ].join('\n'),
    };
  }

  if (bin === 'last') {
    const accepted = host.authLog.filter((l) => l.includes('Accepted '));
    return {
      exitCode: 0,
      output: [
        '# [simulación] last (reconstruido desde /var/log/auth.log; sin wtmp real)',
        ...accepted,
        '-- Fin de la lista simulada de sesiones --',
      ].join('\n'),
    };
  }

  if (bin === 'lastb') {
    const failed = host.authLog.filter((l) => l.includes('Failed password') || l.includes('Failed publickey') || l.includes('Invalid user'));
    return {
      exitCode: 0,
      output: [
        '# [simulación] lastb (reconstruido desde /var/log/auth.log; sin btmp real)',
        ...failed,
        '-- Fin de la lista simulada de fallos de autenticación --',
      ].join('\n'),
    };
  }

  if (bin === 'dmesg') {
    return {
      exitCode: 0,
      output: [
        '# [simulación] dmesg (arranque simulado del kernel; /dev/kmsg no accesible)',
        ...host.kernelLog,
      ].join('\n'),
    };
  }

  if (bin === 'dpkg') {
    if (args.includes('-V')) {
      return {
        exitCode: 0,
        output: '??5??????   /usr/local/share/lab-integridad-demo/mensaje.txt',
      };
    }
    if (args.includes('--audit')) {
      return { exitCode: 0, output: '(sin paquetes parcialmente instalados)' };
    }
  }

  if (bin === 'df') {
    return {
      exitCode: 0,
      output: [
        'Filesystem     Type     Size  Used Avail Use% Mounted on',
        'overlay        overlay   32G  2.1G   28G   7% /',
        'tmpfs          tmpfs    256M  1.2M  255M   1% /dev/shm',
      ].join('\n'),
    };
  }

  if (bin === 'findmnt') {
    return {
      exitCode: 0,
      output: [
        'TARGET          SOURCE      FSTYPE  OPTIONS',
        '/               overlay     overlay rw,relatime',
        '/dev/shm        shm         tmpfs   rw,nosuid,nodev,noexec',
        '/mnt/evidencia  /dev/loop0  ext4    ro,nosuid,nodev,noexec,relatime',
      ].join('\n'),
    };
  }

  return {
    output: `${bin}: comando simulado no disponible en consola web (usa 'help' para ver comandos soportados)`,
    exitCode: 127,
  };
}
