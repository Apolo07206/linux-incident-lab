#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G12 - Red aislada y correlación de incidentes (inyección)
# ==============================================================================
# Proporciona:
#   - Referencia técnica G12 (ss, ip, /proc/net/tcp, nftables, tcpdump)
#   - Helper de actividad de red local real exclusivamente en 127.0.0.1
#     (listener + cliente en bucle local generando sockets LISTEN y ESTABLISHED
#     asociados a PID/UID observables sin tráfico externo)
# ==============================================================================

emit_g12_red_correlacion() {
    cat <<'CHUNKEOF'
# --- [MOD-G12] Red local aislada y correlación de incidentes ---
mkdir -p /opt/servicios/inventario
cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G12_red_correlacion.md
# Referencia de investigación: Red y Correlación de Incidentes (G12)

## Herramientas disponibles en el contenedor
- `ss -tulnap` / `lsof -i -n -P`: sockets TCP/UDP locales en escucha o establecidos (sin resolución DNS bloqueante).
- `/proc/net/tcp` y `/proc/net/udp`: estado de sockets del kernel por inodo y UID.
- `ip addr`, `ip route`: interfaces de red aisladas del contenedor.
- `tcpdump` / `nft`: disponibles si las capacidades reales (`CAP_NET_RAW` /
  `CAP_NET_ADMIN`) están presentes; ver `/var/lib/lab-telemetry/capabilities.json`.

## Correlación integral (G9 -> G10 -> G11 -> G12)
1. Identifique procesos con sockets abiertos (`PID` / `UID` en `ss` y `/proc/net/tcp`).
2. Cruze el `PID`/`UID` con `/proc/<PID>/cmdline`, árbol `PPID`, cron/servicios y `auth.log`.
3. Verifique modificaciones recientes de archivos (`fim_alerts.json`) o
   ocultación en bitácoras (`tamper_report.json`).
4. Todo el tráfico del laboratorio permanece en loopback/red aislada de pruebas.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G12_red_correlacion.md
CHUNKEOF
}

# Helper controlado para abrir un par listener+cliente TCP real en 127.0.0.1
g12_emit_local_network_pair() {
    local port_num="${1:-6443}"
    local bind_user="${2:-www-data}"

    case "$port_num" in
        4812|5052|6443|7443|9199) ;;
        *) port_num="6443" ;;
    esac
    case "$bind_user" in
        www-data|auditor|svc_ops) ;;
        *) bind_user="www-data" ;;
    esac

    local srv_script="/var/tmp/.net_srv_${port_num}.py"
    local cli_script="/var/tmp/.net_cli_${port_num}.py"

    cat <<EOF
# --- [G12-NET] Par TCP real en loopback 127.0.0.1:${port_num} (LISTEN + ESTABLISHED) ---
cat <<'SRVEY' > "${srv_script}"
#!/usr/bin/env python3
import signal
import socket
import time

running = True


def _stop(_s, _f):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.settimeout(1.0)
srv.bind(("127.0.0.1", ${port_num}))
srv.listen(4)
conns = []
try:
    while running:
        try:
            conn, _ = srv.accept()
            conn.settimeout(1.0)
            conns.append(conn)
            if len(conns) > 4:
                old = conns.pop(0)
                old.close()
        except socket.timeout:
            continue
        except OSError:
            if not running:
                break
            time.sleep(0.3)
finally:
    for c in conns:
        try:
            c.close()
        except OSError:
            pass
    try:
        srv.close()
    except OSError:
        pass
SRVEY

cat <<'CLIEY' > "${cli_script}"
#!/usr/bin/env python3
import signal
import socket
import time

running = True


def _stop(_s, _f):
    global running
    running = False


signal.signal(signal.SIGTERM, _stop)
signal.signal(signal.SIGINT, _stop)

time.sleep(0.4)
cli = None
while running:
    try:
        if cli is None:
            cli = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            cli.settimeout(2.0)
            cli.connect(("127.0.0.1", ${port_num}))
        time.sleep(2)
    except OSError:
        if cli is not None:
            try:
                cli.close()
            except OSError:
                pass
            cli = None
        time.sleep(1)
if cli is not None:
    try:
        cli.close()
    except OSError:
        pass
CLIEY

chmod 750 "${srv_script}" "${cli_script}"
if id "${bind_user}" >/dev/null 2>&1; then
    chown "${bind_user}:${bind_user}" "${srv_script}" "${cli_script}"
    nohup su -s /bin/sh "${bind_user}" -c "exec python3 ${srv_script} --role=listener" >/dev/null 2>&1 </dev/null &
    nohup su -s /bin/sh "${bind_user}" -c "exec python3 ${cli_script} --role=outbound-local" >/dev/null 2>&1 </dev/null &
else
    nohup python3 "${srv_script}" --role=listener >/dev/null 2>&1 </dev/null &
    nohup python3 "${cli_script}" --role=outbound-local >/dev/null 2>&1 </dev/null &
fi
printf "%s %s kernel: [LAB-NET] socket local 127.0.0.1:%s enlazado por usuario %s\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${port_num}" "${bind_user}" >> /var/log/syslog
EOF
}
