import React from 'react';
import type { CatalogItem, KnowledgeModule } from '../types';

interface Props {
  catalog: CatalogItem[];
  modules: KnowledgeModule[];
  selectedModules: string[];
  onToggleModule: (modId: string) => void;
}

export const CatalogModulesView: React.FC<Props> = ({
  catalog,
  modules,
  selectedModules,
  onToggleModule,
}) => {
  return (
    <div className="space-y-8">
      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Catálogo cerrado de anomalías (Núcleo G5)
            </h2>
            <p className="text-sm text-slate-600 mt-0.5">
              12 categorías deterministas definidas en <code className="text-xs">engine/catalog/01..12.sh</code>
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap">
            {catalog.length} categorías
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-500">
                <th className="py-2.5 px-4 w-16">#</th>
                <th className="py-2.5 px-4 w-28">ID</th>
                <th className="py-2.5 px-4 w-64">Categoría</th>
                <th className="py-2.5 px-4">Descripción y pista sutil</th>
                <th className="py-2.5 px-4 w-56">Archivo</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 text-sm">
              {catalog.map((item) => (
                <tr key={item.number} className="hover:bg-slate-50/70 transition-colors">
                  <td className="py-3 px-4 font-mono text-xs text-slate-500 tabular-nums">
                    {item.number}
                  </td>
                  <td className="py-3 px-4 font-mono text-xs font-medium text-slate-800 whitespace-nowrap">
                    {item.id}
                  </td>
                  <td className="py-3 px-4 font-medium text-slate-900">{item.category}</td>
                  <td className="py-3 px-4 text-slate-600">
                    <div>{item.description || item.hint}</div>
                  </td>
                  <td className="py-3 px-4 font-mono text-xs text-slate-500">{item.filename}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>

      <section className="bg-white border border-slate-200 rounded-lg">
        <div className="px-6 py-4 border-b border-slate-200 flex items-center justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Módulos de conocimiento G1–G12
            </h2>
            <p className="text-sm text-slate-600 mt-0.5">
              Selecciona los módulos que se inyectarán al generar el próximo escenario
            </p>
          </div>
          <span className="text-xs font-mono text-slate-500 tabular-nums whitespace-nowrap">
            {selectedModules.length} de {modules.length} activos
          </span>
        </div>

        <div className="divide-y divide-slate-200">
          {modules.map((mod) => {
            const active = selectedModules.includes(mod.id);
            return (
              <label
                key={mod.id}
                className="flex items-start justify-between gap-6 px-6 py-4 cursor-pointer hover:bg-slate-50/70 transition-colors"
              >
                <div className="flex items-start gap-3">
                  <input
                    type="checkbox"
                    checked={active}
                    onChange={() => onToggleModule(mod.id)}
                    className="mt-1 h-4 w-4 rounded border-slate-300 text-blue-700 focus:ring-blue-600"
                  />
                  <div>
                    <div className="text-sm font-medium text-slate-900">{mod.title}</div>
                    <div className="text-sm text-slate-600 mt-0.5">{mod.summary}</div>
                  </div>
                </div>
                <span className="font-mono text-xs text-slate-500 whitespace-nowrap">
                  engine/modules/{mod.dirName}
                </span>
              </label>
            );
          })}
        </div>
      </section>
    </div>
  );
};
