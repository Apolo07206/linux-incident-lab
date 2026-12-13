import fs from 'node:fs';
import path from 'node:path';
import type {
  CatalogItem,
  Difficulty,
  KnowledgeModule,
  LabManifest,
  ReportContext,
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
  user: string;
  cpu: string;
  mem: string;
  stat: string;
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
  pid: number;
  process: string;
  user: string;
}

export interface SimulatedHost {
  active: boolean;
  hostname: string;
  difficulty: Difficulty | null;
  modules: string[];
  scenarioId: string | null;
  assignmentText: string;
  reportContext: ReportContext | null;
  manifest: LabManifest | null;
  files: Map<string, SimFile>;
  processes: SimProcess[];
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
  notesText: string;
}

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
  };

  if (!fs.existsSync(modDir)) return [];
  return fs
    .readdirSync(modDir, { withFileTypes: true })
    .filter((d) => d.isDirectory())
    .map((d) => {
      const id = d.name.split('_')[0];
      const meta = descriptions[d.name] ?? { title: d.name, summary: 'Módulo de conocimiento G1-G8.' };
      return {
        id,
        dirName: d.name,
        title: meta.title,
        summary: meta.summary,
      };
    })
    .sort((a, b) => a.dirName.localeCompare(b.dirName));
}

export function createEmptyHost(): SimulatedHost {
  return {
    active: false,
    hostname: 'srv-ops-01',
    difficulty: null,
    modules: ['g1', 'g2', 'g3', 'g6', 'g7', 'g8'],
    scenarioId: null,
    assignmentText: '',
    reportContext: null,
    manifest: null,
    files: new Map(),
    processes: [],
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
    notesText: '',
  };
}

export function buildSimulatedHostFromStaging(
  baseDir: string,
  difficulty: Difficulty,
  modules: string[]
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

  host.active = true;
  host.difficulty = difficulty;
  host.modules = modules;

  if (fs.existsSync(contextPath)) {
    host.reportContext = JSON.parse(fs.readFileSync(contextPath, 'utf-8')) as ReportContext;
    host.scenarioId = host.reportContext.scenario_id;
  }
  if (fs.existsSync(manifestPath)) {
    host.manifest = JSON.parse(fs.readFileSync(manifestPath, 'utf-8')) as LabManifest;
  }
  if (fs.existsSync(assignPath)) {
    host.assignmentText = fs.readFileSync(assignPath, 'utf-8');
  }

  const applyScript = fs.existsSync(applyPath) ? fs.readFileSync(applyPath, 'utf-8') : '';

  const putFile = (
    filePath: string,
    content: string,
    opts: Partial<SimFile> = {}
  ) => {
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
  const bannerArt = fs.existsSync(bannerPath) ? fs.readFileSync(bannerPath, 'utf-8').trimEnd() + '\n\n' : '';
  putFile(
    '/etc/motd',
    `${bannerArt}========================================================================\n srv-ops-01 :: SOC L1 / Blue Team Incident Lab (Acceso monitoreado)\n Orden de trabajo: ~/stock/asignacion_revision.txt\n========================================================================\n`
  );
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
    { pid: 1, user: 'root', cpu: '0.0', mem: '0.4', stat: 'Ss', command: '/bin/bash /usr/local/sbin/entrypoint.sh' },
    { pid: 18, user: 'root', cpu: '0.0', mem: '1.6', stat: 'S', command: 'python3 /usr/local/sbin/syslog_sim.py' },
    { pid: 112, user: 'root', cpu: '0.0', mem: '0.9', stat: 'Ss', command: 'sshd: /usr/sbin/sshd -D [listener]' },
    { pid: 118, user: 'root', cpu: '0.0', mem: '0.5', stat: 'Ss', command: '/usr/sbin/cron' },
    { pid: 130, user: 'www-data', cpu: '0.1', mem: '2.1', stat: 'S', command: 'python3 /opt/servicios/inventario/app_inventario.py' },
  ];

  host.ports = [
    { proto: 'tcp', localAddress: '0.0.0.0', port: 22, pid: 112, process: 'sshd', user: 'root' },
    { proto: 'tcp', localAddress: '127.0.0.1', port: 8080, pid: 130, process: 'python3', user: 'www-data' },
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
    content: '[Unit]\nDescription=OpenBSD Secure Shell server\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/sbin/sshd -D\n\n[Install]\nWantedBy=multi-user.target\n',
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
    content: '[Unit]\nDescription=Regular background program processing daemon\nAfter=network.target\n\n[Service]\nType=simple\nUser=root\nExecStart=/usr/sbin/cron -f\n\n[Install]\nWantedBy=multi-user.target\n',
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
    content: '[Unit]\nDescription=Servicio interno de consulta de inventario\nAfter=network.target\n\n[Service]\nType=simple\nUser=www-data\nExecStart=/usr/bin/python3 /opt/servicios/inventario/app_inventario.py\n\n[Install]\nWantedBy=multi-user.target\n',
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
    content: '[Unit]\nDescription=Verificación programada de respaldos locales\nAfter=local-fs.target\n\n[Service]\nType=oneshot\nUser=root\nExecStart=/opt/servicios/respaldo/respaldo_diario.sh\n\n[Install]\nWantedBy=multi-user.target\n',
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
    `${isoNow} [entrypoint] Escenario ${host.scenarioId ?? ''} aplicado correctamente.`,
    `${isoNow} [entrypoint] sshd iniciado (PID=112).`,
  ];

  let nextPid = 310;

  const procMatches = applyScript.matchAll(/# --- \[PROC-01\] Proceso sospechoso \((\S+)\) ---[\s\S]*?chown (\S+):\S+ "([^"]+)"/g);
  for (const m of procMatches) {
    const [, , owner, scriptPath] = m;
    const pid = nextPid++;
    putFile(scriptPath, '#!/usr/bin/env python3\nimport signal, time\n# Trabajador de simulacion benigno\n', {
      mode: '-rwxr-x---',
      owner,
      group: owner,
    });
    host.processes.push({
      pid,
      user: owner,
      cpu: '0.2',
      mem: '1.1',
      stat: 'S',
      command: `python3 ${scriptPath}`,
    });
    host.syslog.push(`${ts} srv-ops-01 kernel: [UFW/PROC] proceso en memoria iniciado desde almacenamiento volátil (${owner})`);
  }

  const svcMatches = applyScript.matchAll(/# --- \[SVC-01\] Servicio systemd inesperado \((\S+)\) ---[\s\S]*?User=(\S+)\nExecStart=(\S+)/g);
  for (const m of svcMatches) {
    const [, svcName, runUser, workerBin] = m;
    const pid = nextPid++;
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
      user: runUser,
      cpu: '0.0',
      mem: '0.4',
      stat: 'S',
      command: `/usr/bin/env bash ${workerBin}`,
    });
    host.journalUnits[unitName] = [
      `${ts} srv-ops-01 systemd[1]: Started Agente auxiliar de telemetria interna (${svcName}). [P=6]`,
      `${ts} srv-ops-01 ${svcName}[902]: Modulo de sincronizacion inicializado sin verificacion de firma. [P=4]`,
    ];
  }

  if (applyScript.includes('chmod 0777 /opt/servicios/respaldo/respaldo_diario.sh')) {
    const f = host.files.get('/opt/servicios/respaldo/respaldo_diario.sh');
    if (f) f.mode = '-rwxrwxrwx';
    host.syslog.push(`${ts} srv-ops-01 audit: cambio de modo detectado sobre recurso en /opt/servicios/respaldo`);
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

  const cronMatch = applyScript.match(/# --- \[CRON-01\] Tarea programada sospechosa \((\S+)\) ---[\s\S]*?\/etc\/cron\.d\/(\S+)[\s\S]*?\*\/5 \* \* \* \* root (\S+)/);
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
  }
  if (applyScript.includes('96-web-diag')) {
    putFile('/etc/sudoers.d/96-web-diag', '# Permitir lectura de logs sin contraseña\nwww-data ALL=(root) NOPASSWD: /usr/bin/tail, /usr/bin/journalctl\n', {
      mode: '-r--r-----',
    });
    host.authLog.push(
      `${ts} srv-ops-01 sudo: www-data : TTY=unknown ; PWD=/opt/servicios/inventario ; USER=root ; COMMAND=/usr/bin/tail -n 50 /var/log/auth.log`
    );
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

  const netMatch = applyScript.match(/# --- \[NET-01\] Listener TCP local inesperado \(127\.0\.0\.1:(\d+)\) ---[\s\S]*?chown (\S+):\S+ "([^"]+)"/);
  if (netMatch) {
    const [, portStr, bindUser, sockScript] = netMatch;
    const pid = nextPid++;
    putFile(sockScript, `#!/usr/bin/env python3\n# Local socket listener on 127.0.0.1:${portStr}\n`, {
      mode: '-rwxr-x---',
      owner: bindUser,
      group: bindUser,
    });
    host.processes.push({
      pid,
      user: bindUser,
      cpu: '0.0',
      mem: '0.9',
      stat: 'S',
      command: `python3 ${sockScript}`,
    });
    host.ports.push({
      proto: 'tcp',
      localAddress: '127.0.0.1',
      port: Number(portStr),
      pid,
      process: 'python3',
      user: bindUser,
    });
    host.syslog.push(`${ts} srv-ops-01 kernel: local socket bound on 127.0.0.1:${portStr} by uid=${bindUser}`);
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

  if (modules.includes('g1')) {
    putFile('/opt/servicios/inventario/.sys_probe.py', 'import time\nwhile True:\n    time.sleep(60)\n');
    host.processes.push({
      pid: nextPid++,
      user: 'www-data',
      cpu: '0.0',
      mem: '0.8',
      stat: 'S',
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
      content: '[Unit]\nDescription=Verificador de estado interno (arranque previo fallido)\nAfter=network.target\n\n[Service]\nType=oneshot\nExecStart=/bin/false\n\n[Install]\nWantedBy=multi-user.target\n',
    });
  }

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
        '  cat <archivo>                  Leer archivos (ej. ~/stock/asignacion_revision.txt, /var/log/auth.log)',
        '  ls [-la] [ruta]                Listar directorios (/etc/cron.d, /etc/sudoers.d, /opt/servicios, /var/tmp)',
        '  find <ruta> -name ".*"         Buscar archivos ocultos',
        '  find <ruta> -perm -4000        Buscar binarios con bit SUID',
        '  stat <archivo>                 Inspeccionar timestamps (mtime vs ctime)',
        '  getfacl <ruta>                 Revisar permisos extendidos ACL',
        '  ps aux | pgrep                 Listar procesos activos',
        '  ss -tulnp | lsof -i            Revisar puertos locales en escucha',
        '  systemctl [list-units --all | list-unit-files | status <u.>| cat <u.>| get-default]',
        '  journalctl [-u <u.>| -p warning | -b | -b -1 | -k | -n N]',
        '  hostnamectl | timedatectl | last | lastb | dmesg',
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

  if (bin === 'cat') {
    if (args.length === 0) return { output: 'cat: falta un operando de archivo', exitCode: 1 };
    const target = expandPath(args[0]);
    if (target === '/var/log/syslog') return { output: host.syslog.join('\n'), exitCode: 0 };
    if (target === '/var/log/auth.log') return { output: host.authLog.join('\n'), exitCode: 0 };
    if (target === '/var/log/cron.log') return { output: host.cronLog.join('\n'), exitCode: 0 };
    if (target === '/etc/apt/sources.list') {
      return { output: 'deb http://deb.debian.org/debian bookworm main\n', exitCode: 0 };
    }
    const f = host.files.get(target);
    if (!f) return { output: `cat: ${args[0]}: No existe el archivo o el directorio`, exitCode: 1 };
    return { output: f.content.trimEnd(), exitCode: 0 };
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
    const header = 'USER       PID %CPU %MEM STAT COMMAND';
    const rows = host.processes.map(
      (p) =>
        `${p.user.padEnd(9, ' ')} ${String(p.pid).padStart(4, ' ')}  ${p.cpu.padStart(3, ' ')}  ${p.mem.padStart(3, ' ')} ${p.stat.padEnd(4, ' ')} ${p.command}`
    );
    return { output: [header, ...rows].join('\n'), exitCode: 0 };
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
    const header = 'Netid State  Local Address:Port   Process';
    const rows = host.ports.map(
      (p) =>
        `${p.proto.padEnd(5, ' ')} LISTEN ${`${p.localAddress}:${p.port}`.padEnd(20, ' ')} users:(("${p.process}",pid=${p.pid},user=${p.user}))`
    );
    return { output: [header, ...rows].join('\n'), exitCode: 0 };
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
        emerg: 0, '0': 0, alert: 1, '1': 1, crit: 2, '2': 2,
        err: 3, error: 3, '3': 3, warning: 4, warn: 4, '4': 4,
        notice: 5, '5': 5, info: 6, '6': 6, debug: 7, '7': 7,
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
    const failed = host.authLog.filter((l) => l.includes('Failed password'));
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
