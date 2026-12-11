#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G3 - Filesystem, rutas y montajes (inyección al contenedor)
# ==============================================================================
# Crea el punto de montaje de evidencia de solo lectura (/mnt/evidencia) y
# directorios FHS de referencia (/var/www, /dev/shm). El montaje real de una
# imagen de evidencia (ro,loop,noexec,nodev,nosuid) se realiza en el HOST con
# engine/modules/g3_filesystem/host/mount_evidence_image.sh; dentro del
# contenedor solo se expone de forma de solo lectura.
# ==============================================================================

emit_g3_filesystem() {
    cat <<'CHUNKEOF'
# --- [MOD-G3] Estructura FHS y punto de montaje de evidencia (solo lectura) ---
mkdir -p /var/www/html /mnt/evidencia
chmod 1777 /dev/shm 2>/dev/null || true
printf '<html><body>Pagina interna de referencia</body></html>\n' > /var/www/html/index.html
chmod 644 /var/www/html/index.html

# Ficha de referencia de solo lectura
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G3_filesystem.md
# Referencia de lectura: filesystem, rutas y montajes (G3)

## Puntos que debe verificar el analista
- Estructura FHS: `/etc` (configuración), `/var/log` (bitácoras), `/tmp` y
  `/dev/shm` (temporales; /dev/shm es tmpfs en memoria), `/var/www` (contenido
  web), `/mnt` (puntos de montaje).
- `df -hT`: uso de sistemas de archivos y tipos; /dev/shm y /tmp suelen ser
  tmpfs/ramfs con límites de memoria; un uso anómalo puede correlacionarse con
  procesos que escriben en almacenamiento volátil.
- `lsblk -f`: en el contenedor los dispositivos de bloque del host NO se
  exponen (sin privilegios), por lo que la salida será mínima. El análisis real
  de discos debe hacerse en el host Lubuntu.
- `findmnt`: lista los montajes activos del entorno.
- Evidencia de laboratorio: `engine/modules/g3_filesystem/host/mount_evidence_image.sh`
  monta en el HOST una imagen de evidencia con opciones de solo lectura
  (`ro,loop,noexec,nodev,nosuid`); dentro del contenedor se expone en
  `/mnt/evidencia` solo lectura. Verifique que la evidencia no puede ser
  modificada ni ejecutada desde el montaje.
- Verificación defensiva: un montaje sin `noexec,nodev,nosuid` o con permisos
  de escritura sobre evidencia es una debilidad que debe reportarse.

## Uso defensivo
Trate /mnt/evidencia como fuente de verdad de solo lectura: la evidencia debe
cambiarse únicamente en copias de trabajo, nunca en el montaje original.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G3_filesystem.md
CHUNKEOF
}
