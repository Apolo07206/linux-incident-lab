#!/usr/bin/env python3
"""
linux-incident-lab - Orquestador de redacción del reporte (ai/narrator.py)

Reglas de seguridad y rendimiento:
- Se ejecuta únicamente en el host Lubuntu durante la preparación del escenario.
- Finaliza y libera toda la memoria antes de abrir acceso SSH.
- Nunca devuelve comandos ejecutables ni rutas de archivo reales.
- Si el motor de IA no está disponible, supera límites o falla validación,
  utiliza automáticamente el motor determinista de plantillas.
"""

import json
import os
import re
import sys
from pathlib import Path

BASE_DIR = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(BASE_DIR / "ai"))

from backends.template_backend import generate_from_template
from backends.llamacpp_backend import generate_with_llamacpp
from backends.bitnet_backend import generate_with_bitnet

# Patrones prohibidos en la salida de modelos locales para evitar fugas o comandos
FORBIDDEN_PATTERNS = [
    r"/etc/",
    r"/var/",
    r"/opt/",
    r"/dev/shm",
    r"/usr/local/",
    r"systemctl\b",
    r"journalctl\b",
    r"\bsudo\b",
    r"\bchmod\b",
    r"\bchown\b",
    r"\bfind\s+/",
    r"\bss\s+-",
    r"\brm\s+-",
    r"FLAG\{",
]


def load_conf(conf_path: Path) -> dict:
    cfg = {}
    if not conf_path.is_file():
        return cfg
    for raw in conf_path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        cfg[k.strip()] = v.strip().strip('"').strip("'")
    return cfg


def is_safe_report(text: str) -> bool:
    if not text or len(text) < 220:
        return False
    if "[ESPAÑOL]" not in text or "[ENGLISH]" not in text:
        return False
    for pat in FORBIDDEN_PATTERNS:
        if re.search(pat, text, flags=re.IGNORECASE):
            return False
    return True


def main() -> int:
    context_path = BASE_DIR / "runtime" / "staging" / "report_context.json"
    output_path = BASE_DIR / "runtime" / "staging" / "asignacion_revision.txt"
    templates_path = BASE_DIR / "ai" / "templates_bilingual.json"
    conf = load_conf(BASE_DIR / "config" / "lab.conf")

    if not context_path.is_file():
        print("Error: falta runtime/staging/report_context.json", file=sys.stderr)
        return 1

    context = json.loads(context_path.read_text(encoding="utf-8"))
    engine = os.environ.get("AI_ENGINE", conf.get("AI_ENGINE", "auto")).lower()
    min_ram = int(conf.get("AI_MIN_FREE_RAM_MB", "1500"))
    bitnet_ram = int(conf.get("AI_BITNET_MIN_FREE_RAM_MB", "2000"))
    timeout_sec = int(conf.get("AI_TIMEOUT_SEC", "45"))

    report_text = None
    used_backend = "template"

    if engine in ("llamacpp", "auto"):
        candidate = generate_with_llamacpp(
            context=context,
            bin_path=conf.get("AI_LLAMACPP_BIN", ""),
            model_path=conf.get("AI_LLAMACPP_MODEL", ""),
            min_free_ram_mb=min_ram,
            timeout_sec=timeout_sec,
        )
        if candidate and is_safe_report(candidate):
            report_text = candidate
            used_backend = "llamacpp"

    if report_text is None and engine in ("bitnet", "auto"):
        candidate = generate_with_bitnet(
            context=context,
            bitnet_dir=conf.get("AI_BITNET_DIR", ""),
            model_path=conf.get("AI_BITNET_MODEL", ""),
            min_free_ram_mb=bitnet_ram,
            timeout_sec=timeout_sec,
        )
        if candidate and is_safe_report(candidate):
            report_text = candidate
            used_backend = "bitnet"

    if report_text is None:
        report_text = generate_from_template(context, templates_path)
        used_backend = "template"

    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(report_text, encoding="utf-8")
    print(f"Reporte generado ({used_backend}): {output_path.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
