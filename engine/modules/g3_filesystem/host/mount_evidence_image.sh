#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G3 (HOST Lubuntu) - Monta imagen de evidencia de SOLO LECTURA
# ==============================================================================
# Ejecutar en el HOST Lubuntu como root/operador. Monta una imagen de evidencia
# en un directorio del host con opciones de seguridad:
#   ro,loop,noexec,nodev,nosuid
# Después, configura LAB_EVIDENCE_HOST_DIR en config/lab.conf para que lab.sh
# lo exponga de forma de solo lectura dentro del contenedor (/mnt/evidencia).
# Requiere permisos de montaje (root) y solo debe usarse en el entorno de
# laboratorio autorizado (red local). No expone nada a Internet.
#
# Uso: sudo ./mount_evidence_image.sh /ruta/a/imagen.dd /mnt/evidencia-host
# ==============================================================================

set -Eeuo pipefail

IMG="${1:-}"
MNT="${2:-/mnt/evidencia-host}"

if [[ -z "$IMG" ]]; then
    echo "Uso: $0 <imagen-de-evidencia> [directorio-de-montaje]" >&2
    exit 1
fi
if [[ ! -f "$IMG" ]]; then
    echo "[!] No se encontró la imagen de evidencia: $IMG" >&2
    exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "[!] Este script requiere permisos de montaje (root). Ejecútalo con sudo." >&2
    exit 1
fi

case "$MNT" in
    /|/bin|/boot|/dev|/etc|/lib|/lib64|/proc|/root|/run|/sbin|/sys|/usr|/var)
        echo "[!] Error: ruta de montaje no segura '${MNT}'." >&2
        exit 1
        ;;
esac

mkdir -p "$MNT"

if findmnt -n "$MNT" >/dev/null 2>&1; then
    echo "[i] Ya existe un montaje activo en ${MNT}:"
    findmnt -no TARGET,SOURCE,FSTYPE,OPTIONS "$MNT" || true
    echo "[i] Desmonta primero con umount_evidence_image.sh si deseas reemplazarlo."
    exit 0
fi

echo "[*] Montando imagen de evidencia (solo lectura) en ${MNT}..."
timeout 15 mount -o ro,loop,noexec,nodev,nosuid "$IMG" "$MNT"

echo "[+] Montado completado. Verificación del montaje:"
findmnt "$MNT" || true

cat <<EOF

Pasos siguientes:
  1. Edita config/lab.conf y define:
       LAB_EVIDENCE_HOST_DIR="${MNT}"
  2. Inicia/reinicia el laboratorio: ./lab.sh --start medio
  3. Dentro del contenedor, la evidencia aparece en /mnt/evidencia (solo lectura).
  4. Cuando termines, desmonta con:
       sudo ./engine/modules/g3_filesystem/host/umount_evidence_image.sh ${MNT}
EOF
