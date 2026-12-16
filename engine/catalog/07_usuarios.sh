#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 07: Actividad de cuentas locales inesperadas
# ==============================================================================
# Identificador : USER-01
# Categoría     : Usuarios locales inesperados
# Desc. interna : Simula uso interactivo anómalo de una cuenta de sistema ya
#                 existente (backup o games) SIN modificar /etc/passwd ni
#                 /etc/shadow. Planta rastros de sesión, clave SSH y archivos.
# Parámetros    : target_acct (backup | games)
# Evidencias    : Archivos propiedad de esa cuenta, historial/clave en su ruta,
#                 registros de sesión en /var/log/auth.log.
# Pista sutil   : Una cuenta técnica sin uso interactivo habitual registra actividad.
# Limpieza      : Eliminar artefactos creados en /var/backups o /var/games.
# ==============================================================================

catalog_07_emit() {
    local target_acct="${1:-backup}"
    local src_ip="${2:-10.10.42.88}"
    local src_port="${3:-51290}"

    case "$target_acct" in
        backup|games) ;;
        *) target_acct="backup" ;;
    esac
    case "$src_ip" in
        10.10.42.88|10.10.42.105|172.16.31.44) ;;
        *) src_ip="10.10.42.88" ;;
    esac
    case "$src_port" in
        51290|52418|53804|54112) ;;
        *) src_port="51290" ;;
    esac

    if [[ "$target_acct" == "backup" ]]; then
        cat <<EOF
# --- [USER-01] Actividad anómala en cuenta de sistema 'backup' ---
mkdir -p /var/backups/.ssh
printf "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockKeyLabAuditOnlyNoAccess001 soporte@externo\n" > /var/backups/.ssh/authorized_keys
chown -R backup:backup /var/backups/.ssh
chmod 700 /var/backups/.ssh
chmod 600 /var/backups/.ssh/authorized_keys

cat <<'HISTEOF' > /var/backups/.bash_history
id
cat /etc/sudoers.d/* 2>/dev/null
ls -la /opt/servicios
ss -tulnp
HISTEOF
chown backup:backup /var/backups/.bash_history
chmod 600 /var/backups/.bash_history

printf "%s %s sshd[714]: Accepted publickey for backup from %s port %s ssh2: ED25519 SHA256:xY9kMockFingerprint\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${src_ip}" "${src_port}" >> /var/log/auth.log
printf "%s %s systemd-logind[92]: New session 44 of user backup.\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" >> /var/log/auth.log
EOF
    else
        cat <<EOF
# --- [USER-01] Actividad anómala en cuenta de sistema 'games' ---
mkdir -p /usr/games/.local_work
printf "nota=revision_interna\norigen=%s\n" "${src_ip}" > /usr/games/.local_work/estado.txt
chown -R games:games /usr/games/.local_work
chmod 700 /usr/games/.local_work

printf "%s %s su[731]: (to games) www-data on none\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" >> /var/log/auth.log
printf "%s %s su[731]: pam_unix(su:session): session opened for user games(uid=5) by (uid=33)\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" >> /var/log/auth.log
EOF
    fi
}

catalog_07_meta() {
    cat <<'EOF'
id=USER-01
categoria=Usuarios locales inesperados
pista=Se detectaron indicios de uso interactivo por parte de una cuenta técnica que no debería iniciar sesiones.
EOF
}
