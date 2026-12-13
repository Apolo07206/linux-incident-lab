import React, { useState } from 'react';
import type { LabStatusResponse } from '../types';

interface Props {
  status: LabStatusResponse;
  revealManifest: boolean;
  onToggleManifest: () => void;
}

export const LogsTraceabilityView: React.FC<Props> = ({
  status,
  revealManifest,
  onToggleManifest,
}) => {
  const [selectedAnalystLog, setSelectedAnalystLog] = useState<'syslog' | 'auth' | 'cron' | 'journal'>('auth');

  const journalEntries = Object.entries(status.analystLogs.journalUnits).flatMap(
    ([unit, lines]) => lines.map((l) => `[${unit}] ${l.replace(/\s+\[P=[0-7]\]$/, '')}`)
  );

  const activeAnalystLines =
    selectedAnalystLog === 'syslog'
      ? status.analystLogs.syslog
      : selectedAnalystLog === 'auth'
        ? status.analystLogs.authLog
        : selectedAnalystLog === 'cron'
          ? status.analystLogs.cronLog
          : journalEntries;

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6 items-stretch">
        <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Bitácoras internas del motor y arranque
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Host: runtime/logs/lab-engine.log · Contenedor: /run/lab-engine/entrypoint.log
              </p>
            </div>
            <span className="text-xs font-medium text-slate-600 whitespace-nowrap">
              Solo operador
            </span>
          </div>

          <div className="p-4 space-y-4 flex-1 flex flex-col">
            <div>
              <div className="text-xs font-medium text-slate-600 mb-2">
                Host (cleanup / scenario_generator)
              </div>
              <pre className="bg-slate-950 text-slate-200 rounded-md p-3 text-xs font-mono overflow-x-auto max-h-56 overflow-y-auto leading-relaxed">
                {status.engineLogs.length > 0
                  ? status.engineLogs.join('\n')
                  : 'Sin eventos registrados todavía en runtime/logs/lab-engine.log.'}
              </pre>
            </div>

            <div>
              <div className="text-xs font-medium text-slate-600 mb-2">
                Arranque del contenedor (/run/lab-engine/entrypoint.log)
              </div>
              <pre className="bg-slate-950 text-slate-200 rounded-md p-3 text-xs font-mono overflow-x-auto max-h-56 overflow-y-auto leading-relaxed">
                {status.containerBootLogs.length > 0
                  ? status.containerBootLogs.join('\n')
                  : 'Inicia un escenario para inspeccionar la secuencia de arranque interno.'}
              </pre>
            </div>
          </div>
        </section>

        <section className="bg-white border border-slate-200 rounded-lg flex flex-col">
          <div className="px-5 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
            <div>
              <h2 className="text-base font-semibold text-slate-900">
                Evidencia del analista (/var/log)
              </h2>
              <p className="text-xs text-slate-500 mt-0.5">
                Aislado de errores internos del motor para preservar la investigación SOC L1
              </p>
            </div>
            <div className="flex items-center gap-1 bg-slate-100 p-1 rounded-md">
              {(
                [
                  ['auth', 'auth.log'],
                  ['syslog', 'syslog'],
                  ['cron', 'cron.log'],
                  ['journal', 'journal-sim'],
                ] as const
              ).map(([key, label]) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSelectedAnalystLog(key)}
                  className={`px-2.5 py-1 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                    selectedAnalystLog === key
                      ? 'bg-white text-slate-900 shadow-sm'
                      : 'text-slate-600 hover:text-slate-900'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>
          </div>

          <div className="p-4 flex-1 flex flex-col">
            <pre className="bg-slate-950 text-emerald-200 rounded-md p-3 text-xs font-mono overflow-x-auto flex-1 min-h-72 max-h-[28rem] overflow-y-auto leading-relaxed">
              {status.active
                ? activeAnalystLines.length > 0
                  ? activeAnalystLines.join('\n')
                  : '-- Sin entradas en esta bitácora --'
                : 'Genera un escenario para poblar /var/log/auth.log, /var/log/syslog y /var/log/journal-sim.'}
            </pre>
          </div>
        </section>
      </div>

      <section className="bg-white border border-slate-200 rounded-lg p-5">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h3 className="text-sm font-semibold text-slate-900">
              Manifiesto privado del operador (runtime/last_manifest.json)
            </h3>
            <p className="text-xs text-slate-600 mt-0.5">
              Nunca se copia dentro del contenedor. Úsalo solo si deseas verificar qué cadena inyectó el escenario.
            </p>
          </div>
          <button
            type="button"
            onClick={onToggleManifest}
            className="px-3.5 py-2 text-xs font-medium rounded-md border border-slate-300 bg-white text-slate-700 hover:bg-slate-50 whitespace-nowrap shrink-0"
          >
            {revealManifest ? 'Ocultar manifiesto' : 'Mostrar manifiesto'}
          </button>
        </div>

        {revealManifest && (
          <div className="mt-4 pt-4 border-t border-slate-200">
            {status.manifest ? (
              <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-sm">
                <div>
                  <div className="text-xs text-slate-500">Cadena seleccionada</div>
                  <div className="font-mono text-xs font-semibold text-slate-900 mt-1">
                    {status.manifest.chain}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500">Falsos positivos</div>
                  <div className="text-xs text-slate-700 mt-1">
                    {status.manifest.false_positives}
                  </div>
                </div>
                <div>
                  <div className="text-xs text-slate-500">Anomalías inyectadas</div>
                  <ul className="mt-1 space-y-1 font-mono text-xs text-slate-700">
                    {status.manifest.anomalies.map((a) => (
                      <li key={a}>{a}</li>
                    ))}
                  </ul>
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-500">
                No hay manifiesto activo. Genera un escenario primero.
              </p>
            )}
          </div>
        )}
      </section>
    </div>
  );
};
