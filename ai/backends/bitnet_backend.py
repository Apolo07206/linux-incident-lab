#!/usr/bin/env python3
"""Adaptador opcional para Microsoft BitNet.cpp en CPU (requiere AVX2 o NEON y RAM suficiente)."""

import os
import signal
import subprocess
import sys
from pathlib import Path
from typing import Optional, Dict, Any

from backends.llamacpp_backend import get_available_ram_mb


def cpu_supports_bitnet() -> bool:
    try:
        with open("/proc/cpuinfo", "r", encoding="utf-8") as f:
            data = f.read().lower()
        return ("avx2" in data) or ("asimd" in data) or ("neon" in data)
    except Exception:
        return False


def generate_with_bitnet(
    context: Dict[str, Any],
    bitnet_dir: str,
    model_path: str,
    min_free_ram_mb: int = 2000,
    timeout_sec: int = 45,
) -> Optional[str]:
    if not bitnet_dir or not model_path:
        return None

    runner = Path(bitnet_dir) / "run_inference.py"
    if not runner.is_file() or not Path(model_path).is_file():
        return None

    if not cpu_supports_bitnet():
        return None

    if get_available_ram_mb() < min_free_ram_mb:
        return None

    theme_es = context.get("theme_es", "actividad inusual en el servidor")
    theme_en = context.get("theme_en", "unusual server activity")
    scenario_id = context.get("scenario_id", "INC-LOCAL")

    prompt = (
        "Write a concise infrastructure lead assignment memo for a SOC L1 Linux analyst.\n"
        "Include a [ESPAÑOL] section first and an [ENGLISH] section below.\n"
        f"Reference: {scenario_id}. Theme ES: {theme_es}. Theme EN: {theme_en}.\n"
        "STRICT RULES: Never mention file paths, Linux commands, or solutions.\n"
    )

    threads = str(min(os.cpu_count() or 2, 4))
    cmd = [
        "python3",
        str(runner),
        "-m", model_path,
        "-p", prompt,
        "-n", "280",
        "-t", threads,
        "-c", "1024",
    ]

    proc = None
    try:
        proc = subprocess.Popen(
            cmd,
            cwd=bitnet_dir,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            start_new_session=True,
        )
        stdout, stderr = proc.communicate(timeout=timeout_sec)
        if proc.returncode != 0 or not stdout:
            err_msg = (stderr or "").strip().splitlines()[-1:] or ["sin detalle"]
            print(f"[bitnet_backend] falló (rc={proc.returncode}): {err_msg[0]}", file=sys.stderr)
            return None
        return stdout.strip()
    except subprocess.TimeoutExpired:
        print(f"[bitnet_backend] timeout tras {timeout_sec}s; pasando a respaldo.", file=sys.stderr)
        return None
    except Exception as exc:
        print(f"[bitnet_backend] error ejecutando backend: {exc}", file=sys.stderr)
        return None
    finally:
        if proc is not None and proc.poll() is None:
            try:
                os.killpg(os.getpgid(proc.pid), signal.SIGKILL)
                proc.wait(timeout=3)
            except Exception:
                pass
