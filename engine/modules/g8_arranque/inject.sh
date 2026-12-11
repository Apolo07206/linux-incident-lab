#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G8 - Arranque, kernel y recuperación (inyección al contenedor)
# ==============================================================================
# Genera el registro simulado del arranque anterior (journalctl -b -1) y una
# unidad en estado fallido para entrenar diagnóstico de arranque. Los registros
# son de laboratorio (coherentes en marcas de tiempo); el contenedor no
# reinicia el kernel real ni posee /boot, GRUB ni initrd propios.
# ==============================================================================

emit_g8_arranque() {
    cat <<'CHUNKEOF'
# --- [MOD-G8] Arranque, kernel y recuperación: arranque previo simulado ---
mkdir -p /var/log/journal-sim /etc/systemd/system /run/systemd-sim
PREV_TS="$(date -d '1 day ago' '+%b %e %H:%M:%S')"
PREV_HOST="$(hostname)"
cat <<BEOF > /var/log/journal-sim/boot-1.log
${PREV_TS} ${PREV_HOST} kernel: Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)
${PREV_TS} ${PREV_HOST} kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-6.1.0-18-amd64 root=/dev/sda1 ro quiet
${PREV_TS} ${PREV_HOST} systemd[1]: Started OpenBSD Secure Shell server.
${PREV_TS} ${PREV_HOST} sshd[112]: Server listening on 0.0.0.0 port 22.
${PREV_TS} ${PREV_HOST} systemd[1]: Started Verificación programada de respaldos locales.
${PREV_TS} ${PREV_HOST} failed-svc[404]: Falló la verificación de estado (exit=1).
${PREV_TS} ${PREV_HOST} systemd[1]: failed-svc.service: Main process exited, code=exited, status=1/FAILURE
BEOF

# Unidad en estado fallido (simula un servicio que no arrancó en el arranque previo)
cat <<'UNITEOF' > /etc/systemd/system/failed-svc.service
[Unit]
Description=Verificador de estado interno (arranque previo fallido)
After=network.target

[Service]
Type=oneshot
ExecStart=/bin/false

[Install]
WantedBy=multi-user.target
UNITEOF
chmod 644 /etc/systemd/system/failed-svc.service
touch /run/systemd-sim/failed-svc.service.failed

cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G8_arranque.md
# Referencia de lectura: arranque, kernel y recuperación (G8)

## Puntos que debe verificar el analista
- `systemctl get-default`: objetivo de arranque del entorno (multi-user.target).
- Arranques previos: `journalctl -b -1` muestra el registro simulado del
  arranque anterior (coherente en marcas de tiempo con el arranque actual).
- Flujo de arranque real (firmware -> bootloader -> kernel -> init/systemd):
  ocurre en el HOST Lubuntu. El contenedor no tiene /boot, GRUB ni initrd
  propios; el kernel que comparte es el del host. Para inspeccionar el flujo
  real use el host (guía host/guia_arranque_host.md de este módulo) y consulte
  el estado de arranque del contenedor con los shims de solo lectura.
- Unidades fallidas: una unidad en estado `failed` con evento en el arranque
  previo sugiere un servicio que no arrancó; correlate con registros antes de
  concluir compromiso.

## Uso defensivo
Diferencie entre fallo de arranque benigno (dependencia, timeout) y actividad
comprometida que reescribe el flujo de arranque; proponga contención y
recuperación desde copias de confianza.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G8_arranque.md
CHUNKEOF
}
