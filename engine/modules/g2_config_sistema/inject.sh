#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G2 - Configuración de sistema (inyección al contenedor)
# ==============================================================================
# Asegura la información base de identidad y tiempo del sistema para lectura
# del analista: /etc/os-release, /etc/hostname, /etc/timezone y /etc/localtime.
# No modifica husos horarios reales del host ni sincronización NTP.
# ==============================================================================

emit_g2_config_sistema() {
    cat <<'CHUNKEOF'
# --- [MOD-G2] Configuración de sistema: identidad y reloj (solo lectura) ---
mkdir -p /etc
if [[ ! -f /etc/timezone ]]; then
    printf 'Etc/UTC\n' > /etc/timezone
    chmod 644 /etc/timezone
fi
if [[ -f /usr/share/zoneinfo/Etc/UTC ]]; then
    ln -sf /usr/share/zoneinfo/Etc/UTC /etc/localtime
fi

# Ficha de referencia de solo lectura
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G2_configuracion.md
# Referencia de lectura: configuración del sistema (G2)

## Puntos que debe verificar el analista
- `/etc/os-release` y `/etc/hostname`: distribución, versión y nombre del nodo.
- `hostnamectl` y `timedatectl`: en este entorno son SIMULACIONES de solo lectura
  (no hay systemd como PID 1). Muestran el kernel compartido con el host.
- Sincronización horaria: el contenedor comparte el reloj del host Lubuntu y no
  tiene servicio NTP propio. Esto impacta la correlación de logs: si dos
  máquinas usan husos distintos, los eventos correlacionados deben normalizarse
  a UTC; también influye el desajuste de reloj entre nodos.
- Paquetes actualizables: el contenedor no tiene red ni caché APT completa
  (se purga la caché de imagen), por lo que `apt list --upgradable` mostrará
  cero candidatos. En un servidor real, un repositorio añadido sin autorización
  es un hallazgo relevante (revisar /etc/apt/sources.list*).
- `swapon --show`: en el contenedor no hay swap asignado; en el host refleja el
  uso de memoria. Un swap inesperado puede correlacionarse con presión de
  memoria de procesos sospechosos.

## Uso defensivo
Diferencie entre estado esperado (host como fuente de reloj) y cambios no
autorizados (p. ej. husos horarios alterados o repositorios añadidos sin ticket).
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G2_configuracion.md
CHUNKEOF
}
