#!/usr/bin/env python3
"""Backend determinista basado en plantillas combinatorias (0 riesgos, <15 MB RAM)."""

import json
import random
from pathlib import Path
from typing import Dict, Any


def generate_from_template(context: Dict[str, Any], templates_path: Path) -> str:
    with templates_path.open("r", encoding="utf-8") as f:
        tpl = json.load(f)

    diff = context.get("difficulty", "facil")
    scenario_id = context.get("scenario_id", "INC-LOCAL")
    theme_es = context.get("theme_es", "cambios inesperados en el comportamiento del servidor")
    theme_en = context.get("theme_en", "unexpected changes in server behavior")
    hints = context.get("subtle_hints", [])
    rng = random.Random(str(context["seed"])) if context.get("deterministic") and context.get("seed") else random.Random()

    opening_es = rng.choice(tpl["openings_es"])
    opening_en = rng.choice(tpl["openings_en"])
    req_es = rng.choice(tpl["requests_es"])
    req_en = rng.choice(tpl["requests_en"])
    note_es = tpl["difficulty_notes_es"].get(diff, tpl["difficulty_notes_es"]["facil"])
    note_en = tpl["difficulty_notes_en"].get(diff, tpl["difficulty_notes_en"]["facil"])

    # Redactar observaciones sutiles sin revelar rutas exactas ni comandos
    if hints:
        obs_es = "\n".join(f"- {h}" for h in hints)
    else:
        obs_es = "- Se han detectado discrepancias menores entre el estado esperado y el comportamiento actual."

    # Equivalente general en inglés sin filtrar detalles técnicos específicos
    obs_en = (
        f"- Initial triage points toward {theme_en}.\n"
        "- Please correlate system state, service health, access controls, and local logs carefully."
    )

    report = f"""================================================================================
ORDEN DE INVESTIGACIÓN - SOC L1 / INFRAESTRUCTURA
Referencia: {scenario_id}
================================================================================

[ESPAÑOL]

De: Jefatura de Infraestructura y Operaciones
Para: Analista de Seguridad Linux (SOC L1)
Asunto: Revisión de comportamiento anómalo en servidor interno

Estimado/a analista:

{opening_es} De acuerdo con los reportes preliminares del área de soporte, la situación podría guardar relación con {theme_es}.

{req_es}

Observaciones iniciales del equipo de turno:
{obs_es}

{note_es}

Por favor, recopila las evidencias relevantes, evalúa el impacto potencial y prepara tu informe técnico de análisis y contención en tu directorio de notas.

Atentamente,
Jefatura de Infraestructura

--------------------------------------------------------------------------------

[ENGLISH]

From: Infrastructure & Operations Lead
To: Linux Security Analyst (SOC L1)
Subject: Review of anomalous behavior on internal Linux server

Hello Analyst,

{opening_en} Based on preliminary notes from on-call support, the issue appears linked to {theme_en}.

{req_en}

Initial observations from the operations team:
{obs_en}

{note_en}

Please gather relevant evidence, assess potential impact, and document your technical analysis and containment steps in your investigation notes directory.

Regards,
Infrastructure Lead
================================================================================
"""
    return report
