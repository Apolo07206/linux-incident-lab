#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 09: Archivos con bit SUID inesperado
# ==============================================================================
# Identificador : SUID-01
# Categoría     : Archivos SUID
# Desc. interna : Crea una copia de un binario inofensivo (/usr/bin/stat) con bit
#                 SUID (4755) en una ruta no estándar para entrenar detección SUID.
# Parámetros    : suid_location (local_bin_dot | opt_helper | var_tmp_bin)
# Evidencias    : Binario con permisos -rwsr-xr-x detectable con find / -perm -4000.
# Pista sutil   : Podría existir un ejecutable con privilegios especiales fuera de inventario.
# Limpieza      : Retirar bit SUID (chmod 0755) y eliminar la copia.
# ==============================================================================

catalog_09_emit() {
    local suid_location="${1:-local_bin_dot}"

    case "$suid_location" in
        local_bin_dot|opt_helper|var_tmp_bin) ;;
        *) suid_location="local_bin_dot" ;;
    esac

    local dest_path="/usr/local/bin/.maint_stat"
    case "$suid_location" in
        local_bin_dot) dest_path="/usr/local/bin/.maint_stat" ;;
        opt_helper)    dest_path="/opt/servicios/.check_stat" ;;
        var_tmp_bin)   dest_path="/var/tmp/.fs_probe" ;;
    esac

    cat <<EOF
# --- [SUID-01] Binario SUID inesperado en ${dest_path} ---
cp /usr/bin/stat "${dest_path}"
chown root:root "${dest_path}"
chmod 4755 "${dest_path}"
EOF
}

catalog_09_meta() {
    cat <<'EOF'
id=SUID-01
categoria=Archivos SUID
pista=Se recomienda auditar ejecutables con bits especiales de elevación fuera del catálogo estándar del sistema.
EOF
}
