import React, { useMemo, useState } from 'react';
import type { LabStatusResponse, TelemetryEvent } from '../types';

interface Props {
  status: LabStatusResponse;
}

type TelemetrySubTab = 'events' | 'correlations' | 'processes' | 'network' | 'integrity';

const PROVENANCE_LABELS: Record<string, string> = {
  real_execution: 'real_execution (/proc · sockets)',
  real_telemetry: 'real_telemetry (sshd · PAM · FIM)',
  synthetic_event: 'synthetic_event (bitácora escenario)',
  planted_evidence: 'planted_evidence (demostración)',
};

const SEVERITY_STYLE: Record<string, string> = {
  critical: 'text-red-800 bg-red-50 border-red-200',
  high: 'text-amber-800 bg-amber-50 border-amber-200',
  medium: 'text-blue-800 bg-blue-50 border-blue-200',
  low: 'text-slate-700 bg-slate-100 border-slate-200',
  info: 'text-slate-600 bg-slate-50 border-slate-200',
};

export const TelemetryCorrelationView: React.FC<Props> = ({ status }) => {
  const { telemetry } = status;
  const [subTab, setSubTab] = useState<TelemetrySubTab>('events');
  const [userFilter, setUserFilter] = useState('');
  const [pidFilter, setPidFilter] = useState('');
  const [ipFilter, setIpFilter] = useState('');
  const [tsFilter, setTsFilter] = useState('');
  const [sevFilter, setSevFilter] = useState('all');
  const [catFilter, setCatFilter] = useState('all');
  const [provFilter, setProvFilter] = useState('all');
  const [expandedEventId, setExpandedEventId] = useState<string | null>(null);

  const categories = useMemo(() => {
    const set = new Set(telemetry.events.map((e) => e.category));
    return Array.from(set).sort();
  }, [telemetry.events]);

  const filteredEvents = useMemo(() => {
    return telemetry.events.filter((ev: TelemetryEvent) => {
      if (userFilter.trim()) {
        const q = userFilter.trim().toLowerCase();
        const uMatch = (ev.user || '').toLowerCase().includes(q);
        const fMatch = (ev.file_path || '').toLowerCase().includes(q);
        const dMatch = ev.details.toLowerCase().includes(q);
        if (!uMatch && !fMatch && !dMatch) return false;
      }
      if (pidFilter.trim()) {
        if (String(ev.pid ?? '') !== pidFilter.trim() && String(ev.ppid ?? '') !== pidFilter.trim()) {
          return false;
        }
      }
      if (ipFilter.trim()) {
        const ip = ipFilter.trim();
        if (ev.src_ip !== ip && ev.dst_ip !== ip && !ev.details.includes(ip)) return false;
      }
      if (tsFilter.trim()) {
        if (!ev.timestamp.toLowerCase().includes(tsFilter.trim().toLowerCase())) return false;
      }
      if (sevFilter !== 'all' && ev.severity !== sevFilter) return false;
      if (catFilter !== 'all' && ev.category !== catFilter) return false;
      if (provFilter !== 'all' && ev.provenance !== provFilter) return false;
      return true;
    });
  }, [telemetry.events, userFilter, pidFilter, ipFilter, tsFilter, sevFilter, catFilter, provFilter]);

  const resetFilters = () => {
    setUserFilter('');
    setPidFilter('');
    setIpFilter('');
    setTsFilter('');
    setSevFilter('all');
    setCatFilter('all');
    setProvFilter('all');
  };

  const pivotToEvents = (pivotType: 'user' | 'ip' | 'pid' | 'file', pivotValue: string) => {
    resetFilters();
    if (pivotType === 'user') setUserFilter(pivotValue);
    else if (pivotType === 'ip') setIpFilter(pivotValue);
    else if (pivotType === 'pid') setPidFilter(pivotValue);
    else if (pivotType === 'file') setUserFilter(pivotValue);
    setSubTab('events');
  };

  if (!status.active) {
    return (
      <div className="bg-white border border-slate-200 rounded-lg p-10 text-center text-sm text-slate-600">
        Genera un escenario para activar la recolección normalizada (G9–G12), el mapa de capacidades reales y la
        correlación cruzada de eventos.
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Plano de telemetría real y procedencia de eventos (G9–G12)
            </h2>
            <p className="text-sm text-slate-600 mt-0.5">
              Modo detectado:{' '}
              <code className="font-mono text-xs text-slate-900 bg-slate-100 px-1.5 py-0.5 rounded">
                {telemetry.capabilities.telemetry_mode}
              </code>{' '}
              · Sin ocultar limitaciones ni mezclar telemetría real con eventos sintéticos.
            </p>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            {(['real_execution', 'real_telemetry', 'synthetic_event', 'planted_evidence'] as const).map((prov) => (
              <div key={prov} className="border border-slate-200 rounded px-3 py-2 bg-slate-50">
                <div className="font-mono text-[11px] text-slate-500">{prov}</div>
                <div className="text-base font-semibold text-slate-900 tabular-nums mt-0.5">
                  {telemetry.countsByProvenance[prov] ?? 0}
                </div>
              </div>
            ))}
          </div>
        </div>

        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pt-2 border-t border-slate-100 text-xs">
          <div className="flex items-center justify-between border border-slate-200 rounded px-3 py-2">
            <span className="text-slate-600">auditd (CAP_AUDIT_CONTROL)</span>
            <span className="font-mono font-medium text-slate-900">
              {telemetry.capabilities.auditd_available ? 'activo' : 'no disponible'}
            </span>
          </div>
          <div className="flex items-center justify-between border border-slate-200 rounded px-3 py-2">
            <span className="text-slate-600">inotify (userspace)</span>
            <span className="font-mono font-medium text-slate-900">
              {telemetry.capabilities.inotify_available ? 'disponible' : 'no disponible'}
            </span>
          </div>
          <div className="flex items-center justify-between border border-slate-200 rounded px-3 py-2">
            <span className="text-slate-600">tcpdump (CAP_NET_RAW)</span>
            <span className="font-mono font-medium text-slate-900">
              {telemetry.capabilities.tcpdump_usable ? 'disponible' : 'limitado'}
            </span>
          </div>
          <div className="flex items-center justify-between border border-slate-200 rounded px-3 py-2">
            <span className="text-slate-600">nftables (CAP_NET_ADMIN)</span>
            <span className="font-mono font-medium text-slate-900">
              {telemetry.capabilities.nft_usable ? 'disponible' : 'limitado'}
            </span>
          </div>
        </div>

        {telemetry.capabilities.documented_limitations.length > 0 && (
          <div className="bg-slate-50 border border-slate-200 rounded px-4 py-2.5 text-xs text-slate-700 space-y-1">
            <div className="font-semibold text-slate-800">Limitaciones técnicas documentadas del contenedor:</div>
            {telemetry.capabilities.documented_limitations.map((lim) => (
              <div key={lim} className="font-mono text-[11px] text-slate-600">
                - {lim}
              </div>
            ))}
          </div>
        )}
      </section>

      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 bg-slate-200/70 p-1 rounded-md">
          {(
            [
              ['events', `Eventos normalizados (${filteredEvents.length})`],
              ['correlations', `Correlación cruzada (${telemetry.correlations.length})`],
              ['processes', `Procesos /proc (${telemetry.processes.length})`],
              ['network', `Sockets /proc/net (${telemetry.connections.length})`],
              [
                'integrity',
                `FIM / Identidad / Tampering (${
                  telemetry.fimAlerts.length +
                  telemetry.identityAnomalies.length +
                  telemetry.tamperFindings.length
                })`,
              ],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setSubTab(id)}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                subTab === id ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {subTab === 'events' && (
        <section className="bg-white border border-slate-200 rounded-lg">
          <div className="p-4 border-b border-slate-200 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 xl:grid-cols-7 gap-2.5">
            <input
              type="text"
              value={userFilter}
              onChange={(e) => setUserFilter(e.target.value)}
              placeholder="Usuario, ruta o texto..."
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <input
              type="text"
              value={pidFilter}
              onChange={(e) => setPidFilter(e.target.value)}
              placeholder="PID / PPID..."
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <input
              type="text"
              value={ipFilter}
              onChange={(e) => setIpFilter(e.target.value)}
              placeholder="IP (ej. 127.0.0.1)..."
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <input
              type="text"
              value={tsFilter}
              onChange={(e) => setTsFilter(e.target.value)}
              placeholder="Timestamp..."
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-blue-600"
            />
            <select
              value={sevFilter}
              onChange={(e) => setSevFilter(e.target.value)}
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="all">Severidad: todas</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="info">info</option>
            </select>
            <select
              value={catFilter}
              onChange={(e) => setCatFilter(e.target.value)}
              className="border border-slate-300 rounded px-2.5 py-1.5 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
            >
              <option value="all">Categoría: todas</option>
              {categories.map((c) => (
                <option key={c} value={c}>
                  {c}
                </option>
              ))}
            </select>
            <div className="flex gap-1.5">
              <select
                value={provFilter}
                onChange={(e) => setProvFilter(e.target.value)}
                className="flex-1 border border-slate-300 rounded px-2 py-1.5 text-xs bg-white focus:outline-none focus:ring-2 focus:ring-blue-600"
              >
                <option value="all">Procedencia: todas</option>
                <option value="real_execution">real_execution</option>
                <option value="real_telemetry">real_telemetry</option>
                <option value="synthetic_event">synthetic_event</option>
                <option value="planted_evidence">planted_evidence</option>
              </select>
              <button
                type="button"
                onClick={resetFilters}
                className="px-2.5 py-1.5 text-xs border border-slate-300 rounded bg-slate-50 hover:bg-slate-100 text-slate-700 whitespace-nowrap"
              >
                Limpiar
              </button>
            </div>
          </div>

          <div className="overflow-x-auto max-h-[34rem] overflow-y-auto">
            <table className="w-full text-left border-collapse">
              <thead className="sticky top-0 bg-slate-50 border-b border-slate-200 text-xs font-medium text-slate-500">
                <tr>
                  <th className="py-2.5 px-3">Timestamp</th>
                  <th className="py-2.5 px-3">Sev</th>
                  <th className="py-2.5 px-3">Categoría / Tipo</th>
                  <th className="py-2.5 px-3">Usuario / PID</th>
                  <th className="py-2.5 px-3">Procedencia</th>
                  <th className="py-2.5 px-3">Detalle</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-200 text-xs">
                {filteredEvents.map((ev) => {
                  const isOpen = expandedEventId === ev.id;
                  return (
                    <React.Fragment key={ev.id}>
                      <tr
                        onClick={() => setExpandedEventId(isOpen ? null : ev.id)}
                        className="hover:bg-slate-50 cursor-pointer transition-colors"
                      >
                        <td className="py-2.5 px-3 font-mono text-slate-600 whitespace-nowrap tabular-nums">
                          {ev.timestamp.slice(0, 19)}
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <span
                            className={`inline-block px-1.5 py-0.5 rounded border font-mono text-[11px] ${
                              SEVERITY_STYLE[ev.severity] ?? SEVERITY_STYLE.info
                            }`}
                          >
                            {ev.severity}
                          </span>
                        </td>
                        <td className="py-2.5 px-3 whitespace-nowrap">
                          <div className="font-medium text-slate-900">{ev.category}</div>
                          <div className="font-mono text-[11px] text-slate-500">{ev.event_type}</div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-slate-700 whitespace-nowrap tabular-nums">
                          <div>{ev.user ?? '-'}</div>
                          <div className="text-[11px] text-slate-500">
                            {ev.pid !== null ? `pid=${ev.pid}` : ''}
                            {ev.src_ip ? ` ${ev.src_ip}` : ''}
                          </div>
                        </td>
                        <td className="py-2.5 px-3 font-mono text-[11px] text-slate-600 whitespace-nowrap">
                          {PROVENANCE_LABELS[ev.provenance] ?? ev.provenance}
                        </td>
                        <td className="py-2.5 px-3 text-slate-700 max-w-md truncate">{ev.details}</td>
                      </tr>
                      {isOpen && (
                        <tr className="bg-slate-950 text-slate-200">
                          <td colSpan={6} className="p-3 font-mono text-[11px] space-y-1.5">
                            <div>
                              <span className="text-slate-400">ID:</span> {ev.id} ·{' '}
                              <span className="text-slate-400">Source:</span> {ev.source} ·{' '}
                              <span className="text-slate-400">Outcome:</span> {ev.outcome}
                              {ev.file_path ? ` · File: ${ev.file_path}` : ''}
                            </div>
                            <pre className="whitespace-pre-wrap break-all text-emerald-300 bg-slate-900 p-2 rounded border border-slate-800">
                              {ev.raw_event}
                            </pre>
                          </td>
                        </tr>
                      )}
                    </React.Fragment>
                  );
                })}
                {filteredEvents.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-500">
                      Sin eventos coincidentes con los filtros actuales.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </section>
      )}

      {subTab === 'correlations' && (
        <section className="bg-white border border-slate-200 rounded-lg divide-y divide-slate-200">
          <div className="px-5 py-4">
            <h3 className="text-sm font-semibold text-slate-900">
              Pivotes de correlación automática (sin spoilers)
            </h3>
            <p className="text-xs text-slate-600 mt-0.5">
              Pulsa cualquier pivote para filtrar los eventos normalizados por ese usuario, IP, PID o archivo.
            </p>
          </div>
          {telemetry.correlations.length === 0 ? (
            <div className="p-8 text-center text-sm text-slate-500">
              No se detectaron pivotes multi-dominio suficientes en este escenario.
            </div>
          ) : (
            telemetry.correlations.map((c) => (
              <div
                key={`${c.pivot_type}:${c.pivot_value}`}
                className="px-5 py-4 flex flex-wrap items-center justify-between gap-4 hover:bg-slate-50/70"
              >
                <div className="space-y-1">
                  <div className="flex items-center gap-2 text-xs">
                    <span className="font-mono uppercase px-1.5 py-0.5 rounded border border-slate-300 bg-slate-100 text-slate-800">
                      {c.pivot_type}
                    </span>
                    <span className="font-mono font-semibold text-slate-900">{c.pivot_value}</span>
                    <span
                      className={`px-1.5 py-0.5 rounded border font-mono text-[11px] ${
                        SEVERITY_STYLE[c.max_severity] ?? SEVERITY_STYLE.info
                      }`}
                    >
                      {c.max_severity}
                    </span>
                    <span className="text-slate-500 tabular-nums">{c.event_count} eventos</span>
                  </div>
                  <div className="text-sm text-slate-700">{c.summary}</div>
                </div>
                <button
                  type="button"
                  onClick={() => pivotToEvents(c.pivot_type, c.pivot_value)}
                  className="px-3 py-1.5 text-xs font-medium rounded border border-slate-300 bg-white hover:bg-slate-100 text-slate-800 whitespace-nowrap"
                >
                  Inspeccionar eventos
                </button>
              </div>
            ))
          )}
        </section>
      )}

      {subTab === 'processes' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              Procesos observados (/proc: PID, PPID, UID, EUID, exe, cwd)
            </h3>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              {telemetry.processes.length} activos · {telemetry.finishedProcesses.length} finalizados
            </span>
          </div>
          <table className="w-full text-left border-collapse text-xs">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
              <tr>
                <th className="py-2 px-3">PID</th>
                <th className="py-2 px-3">PPID</th>
                <th className="py-2 px-3">Usuario (UID/EUID)</th>
                <th className="py-2 px-3">Binario (exe)</th>
                <th className="py-2 px-3">CWD</th>
                <th className="py-2 px-3">Cmdline</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 font-mono">
              {telemetry.processes.map((p) => (
                <tr key={p.pid} className="hover:bg-slate-50">
                  <td className="py-2 px-3 tabular-nums text-slate-900">{p.pid}</td>
                  <td className="py-2 px-3 tabular-nums text-slate-600">{p.ppid}</td>
                  <td className="py-2 px-3 text-slate-800 whitespace-nowrap">
                    {p.user} ({p.uid}/{p.euid})
                  </td>
                  <td className="py-2 px-3 text-slate-600">{p.exe}</td>
                  <td className="py-2 px-3 text-slate-600">{p.cwd}</td>
                  <td className="py-2 px-3 text-slate-900 break-all">{p.cmdline}</td>
                </tr>
              ))}
              {telemetry.finishedProcesses.map((p) => (
                <tr key={`fin-${p.pid}`} className="bg-slate-50/70 text-slate-600">
                  <td className="py-2 px-3 tabular-nums">{p.pid} (exit)</td>
                  <td className="py-2 px-3 tabular-nums">{p.ppid}</td>
                  <td className="py-2 px-3 whitespace-nowrap">
                    {p.user} ({p.uid}/{p.euid})
                  </td>
                  <td className="py-2 px-3">{p.exe}</td>
                  <td className="py-2 px-3">{p.cwd}</td>
                  <td className="py-2 px-3 break-all">{p.cmdline}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {subTab === 'network' && (
        <section className="bg-white border border-slate-200 rounded-lg overflow-x-auto">
          <div className="px-5 py-3.5 border-b border-slate-200 flex items-center justify-between">
            <h3 className="text-sm font-semibold text-slate-900">
              Conexiones y sockets locales (/proc/net/tcp)
            </h3>
            <span className="text-xs font-mono text-slate-500 tabular-nums">
              {telemetry.connections.length} sockets
            </span>
          </div>
          <table className="w-full text-left border-collapse text-xs font-mono">
            <thead className="bg-slate-50 border-b border-slate-200 text-slate-500">
              <tr>
                <th className="py-2 px-3">Proto</th>
                <th className="py-2 px-3">Estado</th>
                <th className="py-2 px-3">Local</th>
                <th className="py-2 px-3">Remoto</th>
                <th className="py-2 px-3">PID</th>
                <th className="py-2 px-3">Usuario (UID)</th>
                <th className="py-2 px-3">Proceso</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200">
              {telemetry.connections.map((c, idx) => (
                <tr key={`${c.local_port}-${c.remote_port}-${idx}`} className="hover:bg-slate-50">
                  <td className="py-2 px-3">{c.proto}</td>
                  <td className="py-2 px-3 font-semibold text-slate-900">{c.state}</td>
                  <td className="py-2 px-3 tabular-nums">
                    {c.local_ip}:{c.local_port}
                  </td>
                  <td className="py-2 px-3 tabular-nums text-slate-600">
                    {c.remote_ip}:{c.remote_port}
                  </td>
                  <td className="py-2 px-3 tabular-nums">{c.pid ?? '-'}</td>
                  <td className="py-2 px-3">
                    {c.user} ({c.uid})
                  </td>
                  <td className="py-2 px-3 text-slate-800">{c.process ?? '-'}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </section>
      )}

      {subTab === 'integrity' && (
        <div className="space-y-4">
          <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
            <h3 className="text-sm font-semibold text-slate-900">
              Detección de manipulación de logs (bóveda sellada G11)
            </h3>
            {telemetry.tamperFindings.length === 0 ? (
              <p className="text-xs text-slate-500">Sin discrepancias de manipulación de logs en el escenario actual.</p>
            ) : (
              <div className="space-y-2">
                {telemetry.tamperFindings.map((t, i) => (
                  <div key={`${t.file_path}-${i}`} className="border border-red-200 bg-red-50/70 rounded p-3 text-xs space-y-1">
                    <div className="font-mono font-semibold text-red-900">
                      [{t.severity}] {t.event_type} · {t.file_path}
                    </div>
                    <div className="text-red-800">{t.details}</div>
                    {t.missing_lines_sample && t.missing_lines_sample.length > 0 && (
                      <pre className="bg-slate-950 text-slate-100 p-2 rounded font-mono text-[11px] overflow-x-auto">
                        {t.missing_lines_sample.join('\n')}
                      </pre>
                    )}
                  </div>
                ))}
              </div>
            )}
          </section>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">Cambios de identidad y sudoers (G9)</h3>
              {telemetry.identityAnomalies.length === 0 ? (
                <p className="text-xs text-slate-500">Sin cambios respecto a la línea base de identidad.</p>
              ) : (
                <ul className="divide-y divide-slate-200 text-xs">
                  {telemetry.identityAnomalies.map((a, i) => (
                    <li key={`${a.type}-${i}`} className="py-2.5 space-y-0.5">
                      <div className="font-mono font-semibold text-slate-900">
                        [{a.severity}] {a.type} {a.user ? `(${a.user})` : ''}
                      </div>
                      <div className="text-slate-700">{a.details}</div>
                    </li>
                  ))}
                </ul>
              )}
            </section>

            <section className="bg-white border border-slate-200 rounded-lg p-5 space-y-3">
              <h3 className="text-sm font-semibold text-slate-900">Alertas FIM SHA-256 y stat (G11)</h3>
              {telemetry.fimAlerts.length === 0 ? (
                <p className="text-xs text-slate-500">Sin modificaciones detectadas en rutas vigiladas.</p>
              ) : (
                <ul className="divide-y divide-slate-200 text-xs">
                  {telemetry.fimAlerts.map((f, i) => (
                    <li key={`${f.file_path}-${i}`} className="py-2.5 space-y-0.5">
                      <div className="font-mono font-semibold text-slate-900">
                        [{f.severity}] {f.event_type} · {f.file_path}
                      </div>
                      <div className="text-slate-700">{f.details}</div>
                    </li>
                  ))}
                </ul>
              )}
            </section>
          </div>
        </div>
      )}
    </div>
  );
};
