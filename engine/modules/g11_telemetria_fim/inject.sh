#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G11 - Telemetría del sistema, FIM y Log Tampering (inyección)
# ==============================================================================
# Proporciona:
#   - Sonda real de capacidades (auditd cuando haya CAP_AUDIT_CONTROL, o modo
#     compatible con contenedor mediante FIM SHA-256 + snapshots /proc)
#   - Sellado externo de bitácoras y detección real de manipulación de logs
#   - Ficha de referencia defensiva G11
# ==============================================================================

emit_g11_telemetria_fim() {
    cat <<'CHUNKEOF'
# --- [MOD-G11] Telemetría del sistema, FIM y evidencia anti-tampering ---
mkdir -p /opt/servicios/inventario /var/lib/lab-telemetry
chmod 755 /var/lib/lab-telemetry

cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G11_telemetria_fim.md
# Referencia de investigación: Telemetría del Sistema y FIM (G11)

## Qué telemetría está activa realmente
Consulte `/var/lib/lab-telemetry/capabilities.json` para verificar qué mecanismos
soportan las capacidades reales del contenedor:
- **Si `auditd.available=true`**: reglas en `/etc/audit/rules.d/lab-g11.rules` y
  eventos en `/var/log/audit/audit.log`.
- **Modo contenedor restringido (`container_restricted_fim_proc`)**: cuando no
  se concede `CAP_AUDIT_CONTROL`, el laboratorio usa verificación criptográfica
  SHA-256 + `stat` (`fim_monitor.py`) y snapshots de `/proc` (`proc_net_collector.py`).

## Investigación de Integridad y Log Tampering
- Alertas FIM: `/var/lib/lab-telemetry/fim_alerts.json`
- Detección de manipulación de logs: `/var/lib/lab-telemetry/tamper_report.json`
- Eventos normalizados y correlacionados: `/var/lib/lab-telemetry/events.jsonl`
  y `/var/lib/lab-telemetry/correlation_report.json`.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G11_telemetria_fim.md
CHUNKEOF
}

# Helper controlado para escenarios de Log Tampering (Escenario D)
# Sella primero la bóveda externa para que el analista pueda probar la manipulación
g11_emit_log_tampering() {
    local tamper_mode="${1:-strip_and_truncate}"
    case "$tamper_mode" in
        strip_and_truncate|chmod_and_timestomp) ;;
        *) tamper_mode="strip_and_truncate" ;;
    esac

    cat <<EOF
# --- [G11-TAMPER] Manipulación controlada de bitácoras tras sellado externo ---
mkdir -p /var/lib/lab-telemetry/vault
# Registrar evento previo antes del tampering para preservar evidencia externa
printf "%s %s sshd[812]: Accepted publickey for svc_ops from 127.0.0.1 port 54410 ssh2: ED25519 SHA256:LabEvidenceBeforeTamper\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" >> /var/log/auth.log
printf "%s %s sudo:  svc_ops : TTY=pts/3 ; PWD=/tmp ; USER=root ; COMMAND=/usr/bin/cat /etc/shadow\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" >> /var/log/auth.log

if [[ -x /opt/lab-telemetry/fim_monitor.py ]] || [[ -f /opt/lab-telemetry/fim_monitor.py ]]; then
    python3 /opt/lab-telemetry/fim_monitor.py seal-logs --vault /var/lib/lab-telemetry/vault >/dev/null
fi

if [[ "${tamper_mode}" == "strip_and_truncate" ]]; then
    # Eliminar líneas incriminatorias y truncar syslog simulando evasión de defensa (T1070)
    grep -v "LabEvidenceBeforeTamper" /var/log/auth.log > /var/log/auth.log.tmp 2>/dev/null || true
    mv /var/log/auth.log.tmp /var/log/auth.log
    chmod 640 /var/log/auth.log
    : > /var/log/cron.log
else
    chmod 600 /var/log/auth.log
    touch -d "2025-01-10 02:00:00" /var/log/auth.log
    : > /var/log/cron.log
fi
EOF
}
