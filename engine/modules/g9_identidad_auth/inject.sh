#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G9 - Identidad, cuentas y autenticación SSH real (inyección)
# ==============================================================================
# Proporciona:
#   - Gestión real de cuentas de laboratorio dentro del contenedor (sin tocar host)
#   - Pruebas reales de autenticación SSH sobre 127.0.0.1:22 tras arrancar sshd
#   - Ficha de referencia defensiva G9 en /opt/servicios/inventario/
# ==============================================================================

emit_g9_identidad_auth() {
    cat <<'CHUNKEOF'
# --- [MOD-G9] Identidad y autenticación (referencia + baseline de cuentas) ---
mkdir -p /opt/servicios/inventario
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G9_identidad_auth.md
# Referencia de investigación: Identidad y Autenticación (G9)

## Puntos que debe verificar el analista
- Cuentas e integridad (`/etc/passwd`, `/etc/group`, `/etc/sudoers.d/`):
  busque usuarios nuevos, UID=0 inesperados, cuentas de sistema con shell
  interactivo (`/bin/bash` o `/bin/sh`) o cambios de directorio HOME.
- Privilegios (`sudo`, grupos `sudo`/`adm`/`shadow`): revise reglas `NOPASSWD`
  y delegaciones en `/etc/sudoers.d/`.
- Autenticación OpenSSH (`/var/log/auth.log`, `journalctl -u ssh`, `last`, `lastb`):
  distinga entre eventos reales generados contra `sshd` en `127.0.0.1`
  (`real_execution`) y ráfagas sintéticas marcadas o de escenario externo.
- Correlación obligatoria: vincule IP origen, usuario objetivo, PID de `sshd`,
  resultado (`Accepted` / `Failed` / `Invalid user`) y comandos posteriores
  (`sudo`, `su`, `.bash_history`, claves en `~/.ssh/authorized_keys`).

## Limitaciones honestas del entorno
- Sin acceso privilegiado, el usuario `auditor` no puede leer `/etc/shadow` ni
  `/etc/gshadow` directamente; las diferencias detectadas por el colector de
  integridad quedan disponibles en `/var/lib/lab-telemetry/fim_alerts.jsonl`
  (solo cuando el módulo G11 está activo).
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G9_identidad_auth.md
CHUNKEOF
}

# Helper reutilizable por cadenas de escenarios G9 (emite bloque Bash para apply_scenario.sh)
g9_emit_real_account_lifecycle() {
    local acct="${1:-svc_ops}"
    local variant="${2:-persistence_sudo}"

    case "$acct" in
        svc_ops|maint_sync|deploy_aux) ;;
        *) acct="svc_ops" ;;
    esac
    case "$variant" in
        persistence_sudo|locked_unlock_shell|legit_admin_change) ;;
        *) variant="persistence_sudo" ;;
    esac

    cat <<EOF
# --- [G9-REAL-ACCT] Gestión real de cuenta '${acct}' (${variant}) ---
if ! id "${acct}" >/dev/null 2>&1; then
    useradd -l -m -d "/home/${acct}" -s /bin/bash "${acct}"
fi
EOF

    if [[ "$variant" == "persistence_sudo" ]]; then
        cat <<EOF
printf '%s:%s\n' "${acct}" "LabOnly_$(date +%s)_#9" | chpasswd
usermod -aG adm "${acct}"
cat <<'SUDOEOF' > "/etc/sudoers.d/94-${acct}.tmp"
# Regla de diagnóstico temporal sin expiración
${acct} ALL=(root) NOPASSWD: /usr/bin/cat /var/log/*, /usr/bin/id
SUDOEOF
chmod 440 "/etc/sudoers.d/94-${acct}.tmp"
if visudo -cf "/etc/sudoers.d/94-${acct}.tmp" >/dev/null 2>&1; then
    mv "/etc/sudoers.d/94-${acct}.tmp" "/etc/sudoers.d/94-${acct}"
else
    rm -f "/etc/sudoers.d/94-${acct}.tmp"
fi
mkdir -p "/home/${acct}/.ssh"
ssh-keygen -t ed25519 -f "/home/${acct}/.ssh/id_lab_ed25519" -N "" -C "${acct}@srv-ops-01" -q
cp "/home/${acct}/.ssh/id_lab_ed25519.pub" "/home/${acct}/.ssh/authorized_keys"
chown -R "${acct}:${acct}" "/home/${acct}/.ssh"
chmod 700 "/home/${acct}/.ssh"
chmod 600 "/home/${acct}/.ssh/authorized_keys" "/home/${acct}/.ssh/id_lab_ed25519"
timeout 10 su -s /bin/bash "${acct}" -c "id >/dev/null; sudo -n /usr/bin/id >/dev/null 2>&1 || true" </dev/null >/dev/null 2>&1 || true
EOF
    elif [[ "$variant" == "locked_unlock_shell" ]]; then
        cat <<EOF
usermod -s /usr/sbin/nologin "${acct}"
usermod -L "${acct}"
usermod -U "${acct}" 2>/dev/null || true
printf '%s:%s\n' "${acct}" "LabRotate_$(date +%s)_#7" | chpasswd
usermod -s /bin/sh -d "/var/tmp/${acct}_home" "${acct}"
mkdir -p "/var/tmp/${acct}_home"
chown "${acct}:${acct}" "/var/tmp/${acct}_home"
EOF
    else
        cat <<EOF
# Cambio administrativo legítimo documentado en cuenta auxiliar
usermod -c "Cuenta temporal aprobada CHG-2026-118" "${acct}"
usermod -s /usr/sbin/nologin "${acct}"
usermod -L "${acct}"
EOF
    fi
}

# Helper para programar tráfico SSH real contra sshd local (post-arranque de sshd)
g9_emit_real_ssh_activity() {
    local mode="${1:-auth_burst_and_key_login}"
    cat <<EOF
# --- [G9-REAL-SSH] Programar actividad SSH real contra 127.0.0.1:22 tras iniciar sshd ---
mkdir -p /run/lab-init
cat <<'POSTSSH' >> /run/lab-init/post_boot_activity.sh
# Autenticación real contra sshd en loopback (127.0.0.1:22)
if command -v ssh >/dev/null 2>&1; then
    for bad_user in deploy_ext admin_ops sysmaint; do
        timeout 6 ssh -o BatchMode=yes -o ConnectionAttempts=1 -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 -p 22 "\${bad_user}@127.0.0.1" "id" >/dev/null 2>&1 || true
    done
    # Intento fallido de clave pública para usuario real auditor
    ssh-keygen -t ed25519 -f /run/lab-engine/untrusted_probe_key -N "" -q
    timeout 6 ssh -i /run/lab-engine/untrusted_probe_key -o BatchMode=yes -o ConnectionAttempts=1 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=2 -p 22 auditor@127.0.0.1 "id" >/dev/null 2>&1 || true
    rm -f /run/lab-engine/untrusted_probe_key /run/lab-engine/untrusted_probe_key.pub

    if [[ "${mode}" == "auth_burst_and_key_login" ]]; then
        # Clave SSH funcional efímera de laboratorio para verificar sesión real exitosa
        mkdir -p /home/auditor/.ssh
        ssh-keygen -t ed25519 -f /run/lab-engine/lab_session_key -N "" -C "lab-audit-session@srv-ops-01" -q
        cat /run/lab-engine/lab_session_key.pub >> /home/auditor/.ssh/authorized_keys
        chown -R auditor:auditor /home/auditor/.ssh
        chmod 700 /home/auditor/.ssh
        chmod 600 /home/auditor/.ssh/authorized_keys
        timeout 6 ssh -i /run/lab-engine/lab_session_key -o BatchMode=yes -o ConnectionAttempts=1 -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o ConnectTimeout=3 -p 22 auditor@127.0.0.1 "id && uname -n" >/dev/null 2>&1 || true
        # Retirar clave efímera de prueba tras registrar sesión real (si no es escenario de persistencia de clave)
        grep -v "lab-audit-session@srv-ops-01" /home/auditor/.ssh/authorized_keys > /home/auditor/.ssh/authorized_keys.tmp 2>/dev/null || true
        mv /home/auditor/.ssh/authorized_keys.tmp /home/auditor/.ssh/authorized_keys 2>/dev/null || true
        chmod 600 /home/auditor/.ssh/authorized_keys 2>/dev/null || true
        chown auditor:auditor /home/auditor/.ssh/authorized_keys 2>/dev/null || true
        rm -f /run/lab-engine/lab_session_key /run/lab-engine/lab_session_key.pub
    fi
fi
POSTSSH
chmod 700 /run/lab-init/post_boot_activity.sh
EOF
}
