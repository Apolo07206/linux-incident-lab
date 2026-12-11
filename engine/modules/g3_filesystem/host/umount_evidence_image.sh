#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G3 (HOST Lubuntu) - Desmonta la imagen de evidencia de solo lectura
# ==============================================================================
# Uso: sudo ./umount_evidence_image.sh /mnt/evidencia-host
# ==============================================================================

set -Eeuo pipefail

MNT="${1:-/mnt/evidencia-host}"

if [[ -z "$MNT" ]]; then
    echo "Uso: $0 <directorio-de-montaje>" >&2
    exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "[!] Este script requiere permisos de montaje (root). Ejecútalo con sudo." >&2
    exit 1
fi

if ! findmnt "$MNT" >/dev/null 2>&1; then
    echo "[i] No hay montaje activo en ${MNT}."
    exit 0
fi

echo "[*] Desmontando ${MNT}..."
umount "$MNT"
echo "[+] Desmontado completado."
