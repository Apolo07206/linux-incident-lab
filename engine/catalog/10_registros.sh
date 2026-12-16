#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 10: Actividad sospechosa en registros
# ==============================================================================
# Identificador : LOG-01
# Categoría     : Actividad sospechosa en registros
# Desc. interna : Inyecta secuencias coherentes de intentos fallidos, errores de
#                 sudo o accesos fuera de horario en /var/log/auth.log y syslog.
# Parámetros    : log_pattern (ssh_bruteforce_hit | sudo_failures | offhours_recon)
# Evidencias    : Eventos repetitivos en /var/log/auth.log, /var/log/syslog y journalctl.
# Pista sutil   : Las bitácoras de autenticación muestran patrones anómalos recientes.
# Limpieza      : Los logs pertenecen al ciclo de vida efímero del contenedor.
# ==============================================================================

catalog_10_emit() {
    local log_pattern="${1:-ssh_bruteforce_hit}"
    local src_ip="${2:-192.168.56.77}"
    local bad_user="${3:-admin}"

    case "$log_pattern" in
        ssh_bruteforce_hit|sudo_failures|offhours_recon) ;;
        *) log_pattern="ssh_bruteforce_hit" ;;
    esac
    case "$src_ip" in
        192.168.56.77|192.168.56.84|192.168.56.91|172.16.31.44) ;;
        *) src_ip="192.168.56.77" ;;
    esac
    case "$bad_user" in
        admin|deploy_ext|oracle|soporte_ext) ;;
        *) bad_user="admin" ;;
    esac

    case "$log_pattern" in
        ssh_bruteforce_hit)
            cat <<EOF
# --- [LOG-01] Ráfaga de intentos SSH fallidos y acceso inusual ---
for p in 49102 49105 49111 49118 49124; do
    printf "%s %s sshd[610]: Failed password for invalid user %s from %s port %s ssh2\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${bad_user}" "${src_ip}" "\$p" >> /var/log/auth.log
    printf "%s %s sshd[610]: Failed password for invalid user %s from %s port %s ssh2\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${bad_user}" "${src_ip}" "\$p" >> /var/log/journal-sim/ssh.service.log
done
printf "%s %s sshd[625]: Failed password for backup from %s port 49130 ssh2\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${src_ip}" >> /var/log/auth.log
printf "%s %s sshd[625]: Failed password for backup from %s port 49130 ssh2\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${src_ip}" >> /var/log/journal-sim/ssh.service.log
EOF
            ;;
        sudo_failures)
            cat <<'EOF'
# --- [LOG-01] Intentos fallidos reiterados de elevación sudo ---
for i in 1 2 3; do
    printf "%s %s sudo: pam_unix(sudo:auth): authentication failure; logname= uid=33 euid=0 tty=pts/1 ruser=www-data rhost=  user=www-data\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/auth.log
    printf "%s %s sudo: www-data : 3 incorrect password attempts ; TTY=pts/1 ; PWD=/opt/servicios/inventario ; USER=root ; COMMAND=/bin/cat /etc/shadow\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/auth.log
done
EOF
            ;;
        offhours_recon)
            cat <<'EOF'
# --- [LOG-01] Eventos anómalos de manipulación de registros/servicios ---
printf "%s %s systemd[1]: Configuration file /etc/systemd/system/net-telemetry.service is marked world-inaccessible.\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
printf "%s %s su[688]: FAILED SU (to root) www-data on pts/2\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/auth.log
printf "%s %s kernel: audit: possible enumeration activity on /etc/cron.d by uid=33\n" "$(date '+%b %e %H:%M:%S')" "$(hostname)" >> /var/log/syslog
EOF
            ;;
    esac
}

catalog_10_meta() {
    cat <<'EOF'
id=LOG-01
categoria=Actividad sospechosa en registros
pista=Los registros de autenticación y eventos del sistema reflejan intentos repetidos fuera de lo común.
EOF
}
