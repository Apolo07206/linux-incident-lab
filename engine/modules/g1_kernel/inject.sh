#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G1 - Kernel, modos de ejecución y syscalls (inyección al contenedor)
# ==============================================================================
# Proporciona: un proceso residente de referencia para inspección vía /proc y
# una ficha de referencia de solo lectura. No modifica configuraciones ni
# ejecuta trazas; la inspección de syscalls se hace por lectura de /proc.
# ==============================================================================

emit_g1_kernel() {
    cat <<'CHUNKEOF'
# --- [MOD-G1] Kernel, modos de ejecución y syscalls (consulta de solo lectura) ---
# Proceso residente de referencia para inspección vía /proc (usuario www-data)
cat <<'PYEOF' > /opt/servicios/inventario/.sys_probe.py
import signal
import time

running = True


def _stop(_signum, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

while running:
    time.sleep(5)
PYEOF
chmod 644 /opt/servicios/inventario/.sys_probe.py
if ! pgrep -f "inventario/.sys_probe.py" >/dev/null 2>&1; then
    nohup su -s /bin/sh www-data -c "exec python3 /opt/servicios/inventario/.sys_probe.py" >/dev/null 2>&1 </dev/null &
fi

# Ficha de referencia de solo lectura (contenido educativo del laboratorio)
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G1_proc_syscalls.md
# Referencia de lectura: kernel, modos de ejecución y syscalls (G1)

## Puntos que debe verificar el analista
- `uname -r` y `/proc/version`: versión y compilador del kernel. En este
  entorno el kernel es el del host Linux (el contenedor no posee kernel
  propio), por lo que esa versión NO identifica el kernel del host aislado.
- `/proc/<PID>/cmdline`, `status`, `syscall`, `fd`, `exe`: estado real de un
  proceso en ejecución; `syscall` muestra el último syscall en curso (solo
  visible con permisos apropiados sobre el proceso).
- Modo usuario vs. kernel: todo el código de usuario se ejecuta en modo usuario
  y solicita servicios del kernel mediante syscalls; un syscall mal formado o
  una capacidad insuficiente provoca errores que aparecen en los registros.
- Syscalls: números estables por ABI; `syscall` expone el número en curso.
  Este entorno aplica restricciones (seccomp/capacidades) que limitan qué
  syscalls están disponibles para los procesos del contenedor.
- `strace`: NO está instalado y trazar procesos ajenos requeriría la capacidad
  CAP_SYS_PTRACE, que el laboratorio no concede por política (sin --privileged).
  La inspección de actividad se realiza por lectura de /proc y registros.

## Uso defensivo
Formule hipótesis sobre qué proceso originó cada syscall anómala antes de
proponer contención; no confunda actividad esperada del kernel con evidencia
comprometida.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G1_proc_syscalls.md
CHUNKEOF
}
