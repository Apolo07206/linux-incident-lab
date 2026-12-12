#!/usr/bin/env python3
"""Adaptador opcional para llama.cpp en CPU (ej. Qwen2.5-0.5B-Instruct / SmolLM2)."""

import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Optional, Dict, Any


def get_available_ram_mb() -> int:
    try:
        with open("/proc/meminfo", "r", encoding="utf-8") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    kb = int(line.split()[1])
                    return kb // 1024
    except Exception:
        return 0
    return 0


def generate_with_llamacpp(
    context: Dict[str, Any],
    bin_path: str,
    model_path: str,
    min_free_ram_mb: int = 1500,
    timeout_sec: int = 45,
) -> Optional[str]:
    if not bin_path or not model_path:
        return None
    if not (Path(bin_path).is_file() and os.access(bin_path, os.X_OK)):
        return None
    if not Path(model_path).is_file():
        return None

    free_mb = get_available_ram_mb()
    if free_mb < min_free_ram_mb:
        return None

    theme_es = context.get("theme_es", "actividad inusual en el servidor")
    theme_en = context.get("theme_en", "unusual server activity")
    scenario_id = context.get("scenario_id", "INC-LOCAL")

    prompt = (
        "Redacta un breve memorando profesional de jefe de infraestructura para un analista SOC L1.\n"
        "Incluye primero una sección [ESPAÑOL] y después una sección [ENGLISH].\n"
        f"Referencia: {scenario_id}.\n"
        f"Contexto general en español: {theme_es}.\n"
        f"Contexto general en inglés: {theme_en}.\n"
        "REGLAS ESTRICTAS: No menciones rutas de archivos, no menciones comandos de Linux, "
        "no uses formato de juego CTF ni reveles la solución.\n"
    )

    threads = str(min(os.cpu_count() or 2, 4))
    cmd = [
        bin_path,
        "-m", model_path,
        "-p", prompt,
        "-n", "320",
        "-c", "1024",
        "-t", threads,
        "--temp", "0.6",
        "--no-display-prompt",
    ]

    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        if proc.returncode != 0 or not stdout:
            err_msg = (stderr or "").strip().splitlines()[-1:] or ["sin detalle"]
            print(f"[llamacpp_backend] falló (rc={proc.returncode}): {err_msg[0]}", file=sys.stderr)
            return None
        return stdout.strip()
    except subprocess.TimeoutExpired:
        print(f"[llamacpp_backend] timeout tras {timeout_sec}s; pasando a respaldo.", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"[llamacpp_backend] error ejecutando backend: {exc}", file=sys.stderr)
        return None
    finally:
        # Garantizar que el grupo de procesos de IA muere y libera toda su RAM antes de SSH
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait(timeout=3)
            except Exception:
                pass
