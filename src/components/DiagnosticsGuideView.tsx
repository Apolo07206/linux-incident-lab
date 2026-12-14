import React, { useEffect, useState } from 'react';

const DIAGNOSTIC_STEPS = [
  {
    area: 'Memoria y CPU (Host y Contenedor)',
    commands: [
      'free -m',
      'docker stats --no-stream linux-incident-lab',
      'ps aux --sort=-%mem | head -n 15',
    ],
    criteria:
      'Si MemUsage se acerca al límite configurado (512m) o MemAvailable en el host cae bajo 1500 MB durante inferencia IA, el contenedor o backend entra en presión OOM o intercambio lento.',
  },
  {
    area: 'Procesos bloqueados en I/O (estado D) o zombies (Z)',
    commands: [
      "ps -eo pid,ppid,stat,wchan:24,comm | awk '$3 ~ /D|Z/'",
    ],
    criteria:
      'El estado D indica espera ininterrumpible de E/S (por ejemplo un montaje loop dañado o disco saturado); la columna WCHAN señala la función del kernel donde espera y no responde a kill -9.',
  },
  {
    area: 'Red local y acceso SSH',
    commands: [
      'docker ps --filter name=linux-incident-lab',
      'ss -tulnp | grep 2222',
      'docker logs --tail 50 linux-incident-lab',
    ],
    criteria:
      'Si ssh se congela antes del prompt, revisa ufw status en el host y valida que LAB_SSH_BIND_IP en config/lab.conf coincida con la IP LAN activa (ip -4 addr).',
  },
  {
    area: 'Montajes de evidencia G3 y carpetas compartidas',
    commands: [
      'findmnt /mnt/evidencia-host',
      'losetup -a',
      'lsof +f -- /mnt/evidencia-host',
    ],
    criteria:
      'Si umount falla por recurso ocupado, identifica procesos reteniendo /mnt/evidencia-host con lsof/fuser y detén primero el contenedor con ./lab.sh --stop.',
  },
];

export const DiagnosticsGuideView: React.FC = () => {
  const [selectedDoc, setSelectedDoc] = useState<'guia' | 'guia_g9_g12' | 'arquitectura' | 'entrypoint' | 'systemctl'>('guia_g9_g12');
  const [docContent, setDocContent] = useState<string>('');
  const [loading, setLoading] = useState<boolean>(false);

  useEffect(() => {
    let cancelled = false;
    setLoading(true);
    fetch(`/api/lab/docs/${selectedDoc}`)
      .then((r) => r.json())
      .then((data: { content?: string; error?: string }) => {
        if (!cancelled) {
          setDocContent(data.content || data.error || 'No se pudo cargar el documento.');
        }
      })
      .catch(() => {
        if (!cancelled) setDocContent('Error de conexión cargando el documento.');
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [selectedDoc]);

  return (
    <div className="space-y-8">
      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200">
          <h2 className="text-base font-semibold text-slate-900">
            Guía práctica de diagnóstico de cuelgues (srv-ops-01 y host)
          </h2>
          <p className="text-sm text-slate-600 mt-0.5">
            Comandos reales y criterios operativos para aislar bloqueos de memoria, I/O, red o montajes.
          </p>
        </div>

        <div className="divide-y divide-slate-200">
          {DIAGNOSTIC_STEPS.map((step) => (
            <div key={step.area} className="p-6 grid grid-cols-1 lg:grid-cols-12 gap-6">
              <div className="lg:col-span-5">
                <h3 className="text-sm font-semibold text-slate-900">{step.area}</h3>
                <p className="text-sm text-slate-600 mt-1.5 leading-relaxed">{step.criteria}</p>
              </div>
              <div className="lg:col-span-7">
                <pre className="bg-slate-950 text-slate-100 rounded-md p-3.5 text-xs font-mono overflow-x-auto leading-relaxed">
                  {step.commands.join('\n')}
                </pre>
              </div>
            </div>
          ))}
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex flex-wrap items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Documentación y scripts del repositorio
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Lectura directa de los archivos reales del proyecto
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1 bg-slate-100 p-1 rounded-md">
            {(
              [
                ['guia_g9_g12', 'guia_investigacion_g9_g12.md'],
                ['guia', 'guia_investigacion_g1_g8.md'],
                ['arquitectura', 'arquitectura_y_modulos.md'],
                ['entrypoint', 'docker/entrypoint.sh'],
                ['systemctl', 'docker/shims/systemctl'],
              ] as const
            ).map(([id, label]) => (
              <button
                key={id}
                type="button"
                onClick={() => setSelectedDoc(id)}
                className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors ${
                  selectedDoc === id
                    ? 'bg-white text-slate-900 shadow-sm'
                    : 'text-slate-600 hover:text-slate-900'
                }`}
              >
                {label}
              </button>
            ))}
          </div>
        </div>

        <div className="p-5">
          {loading ? (
            <div className="text-sm text-slate-500 py-8">Cargando archivo...</div>
          ) : (
            <pre className="bg-slate-950 text-slate-200 rounded-md p-4 text-xs font-mono overflow-x-auto max-h-[32rem] overflow-y-auto leading-relaxed">
              {docContent}
            </pre>
          )}
        </div>
      </section>
    </div>
  );
};
