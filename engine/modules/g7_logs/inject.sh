#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G7 - Logs y diagnóstico (inyección al contenedor)
# ==============================================================================
# Prepara ficheros de historial de sesiones (wtmp/btmp) para dar contexto a las
# simulaciones `last`/`lastb` y una ficha de correlación de registros. No
# modifica bitácoras reales ni elimina registros (T1070 es una técnica que el
# analista debe detectar, no ejecutar aquí).
# ==============================================================================

emit_g7_logs() {
    cat <<'CHUNKEOF'
# --- [MOD-G7] Logs y diagnóstico: contexto de historial de sesiones ---
mkdir -p /var/log
touch /var/log/wtmp /var/log/btmp 2>/dev/null || true
chmod 664 /var/log/wtmp /var/log/btmp 2>/dev/null || true

cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G7_logs.md
# Referencia de lectura: logs y diagnóstico (G7)

## Puntos que debe verificar el analista
- Diferencia journald vs syslog: este entorno mantiene registros de texto en
  `/var/log/syslog`, `/var/log/auth.log` y un journal simulado en
  `/var/log/journal-sim/`. `journalctl` con filtros (`-b`, `-p err`, `-u`,
  `--since/--until`, `_COMM=`) permite consultas estructuradas.
- Logins fallidos: `lastb` (simulación) reconstruye intentos fallidos desde
  `/var/log/auth.log`; las ráfagas desde una misma IP son indicador de fuerza
  bruta (T1110). Correlacione IP, usuario y ventana temporal.
- IPs origen: analice si provienen de rangos internos esperados o externos
  inesperados; en este laboratorio todo es local/loopback salvo los eventos
  simulados.
- Manipulación o borrado de logs (T1070): busque ausencias, truncados o
  discrepancias de marcas de tiempo entre bitácoras; un archivo vacío o
  con saltos temporales es un hallazgo relevante, no ausencia de evidencia.
- `dmesg` en este entorno es simulado (lee el registro de arranque del
  laboratorio; /dev/kmsg no está accesible sin privilegios).

## Uso defensivo
Documente cada correlación (evento -> fuente -> conclusión) y distinga entre
falta de datos por diseño del entorno y manipulación real de registros.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G7_logs.md
CHUNKEOF
}
