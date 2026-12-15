#!/usr/bin/env bash
# ==============================================================================
# linux-incident-lab - Script de arranque interno del contenedor (entrypoint.sh)
# ==============================================================================
# Responsabilidades:
#   1. Inicializar claves SSH persistentes y credenciales del usuario 'auditor'.
#   2. Levantar colector syslog ligero (/dev/log) para registros reales en tiempo real.
#   3. Crear servicios base legítimos y registros iniciales del servidor.
#   4. Ejecutar inyección controlada de escenario (si existe en /run/lab-init) y
#      eliminar inmediatamente cualquier script de preparación antes de abrir SSH.
#   5. Iniciar cron y sshd en primer plano con manejo limpio de señales.
# ==============================================================================

set -euo pipefail

AUDITOR_USER="auditor"
PASS_FILE="/run/lab-auth/auditor.pass"
SSH_KEY_ONLY="${LAB_SSH_KEY_ONLY:-false}"
STATE_DIR="/run/systemd-sim"
JOURNAL_DIR="/var/log/journal-sim"
HOST_KEYS_DIR="/etc/ssh/host_keys_persist"
ENGINE_LOG_DIR="/run/lab-engine"

mkdir -p "$STATE_DIR" "$JOURNAL_DIR" "$ENGINE_LOG_DIR" /var/run/sshd /run/sshd /var/log
chmod 700 "$ENGINE_LOG_DIR"
rm -f /run/nologin /etc/nologin /run/lab-ready 2>/dev/null || true
ulimit -n 4096 2>/dev/null || ulimit -n 1024 2>/dev/null || true

# ------------------------------------------------------------------------------
# 1. Claves SSH persistentes (evita alertas de fingerprint en la estación cliente)
# ------------------------------------------------------------------------------
mkdir -p "$HOST_KEYS_DIR"
if [[ ! -f "${HOST_KEYS_DIR}/ssh_host_ed25519_key" ]]; then
    ssh-keygen -t ed25519 -f "${HOST_KEYS_DIR}/ssh_host_ed25519_key" -N "" -q
fi
if [[ ! -f "${HOST_KEYS_DIR}/ssh_host_rsa_key" ]]; then
    ssh-keygen -t rsa -b 3072 -f "${HOST_KEYS_DIR}/ssh_host_rsa_key" -N "" -q
fi
chmod 700 "$HOST_KEYS_DIR"
chmod 600 "${HOST_KEYS_DIR}/ssh_host_ed25519_key" "${HOST_KEYS_DIR}/ssh_host_rsa_key"
chmod 644 "${HOST_KEYS_DIR}/ssh_host_ed25519_key.pub" "${HOST_KEYS_DIR}/ssh_host_rsa_key.pub"

# ------------------------------------------------------------------------------
# 2. Credenciales y acceso SSH del usuario investigador 'auditor'
# ------------------------------------------------------------------------------
if [[ ! -f "$PASS_FILE" ]]; then
    echo "[!] Error: falta el archivo de credenciales temporales para el usuario auditor." >&2
    rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true
    exit 1
fi

AUDITOR_PASS=""
IFS= read -r AUDITOR_PASS < "$PASS_FILE" || true
rm -f "$PASS_FILE"

if [[ -z "${AUDITOR_PASS//[[:space:]]/}" ]]; then
    echo "[!] Error: la contraseña proporcionada para auditor está vacía o solo contiene espacios." >&2
    unset AUDITOR_PASS LAB_AUDITOR_PASS
    rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true
    exit 1
fi

if id "$AUDITOR_USER" >/dev/null 2>&1; then
    printf '%s:%s\n' "$AUDITOR_USER" "$AUDITOR_PASS" | chpasswd >/dev/null 2>&1
fi
unset AUDITOR_PASS LAB_AUDITOR_PASS

# Si el host montó una clave pública autorizada del analista, instalarla
if [[ -s /run/lab-auth/authorized_keys ]]; then
    mkdir -p "/home/${AUDITOR_USER}/.ssh"
    cp /run/lab-auth/authorized_keys "/home/${AUDITOR_USER}/.ssh/authorized_keys"
    chown -R "${AUDITOR_USER}:${AUDITOR_USER}" "/home/${AUDITOR_USER}/.ssh"
    chmod 700 "/home/${AUDITOR_USER}/.ssh"
    chmod 600 "/home/${AUDITOR_USER}/.ssh/authorized_keys"
    if [[ "$SSH_KEY_ONLY" == "true" ]]; then
        sed -i 's/^PasswordAuthentication.*/PasswordAuthentication no/' /etc/ssh/sshd_config
        if ! grep -q '^PasswordAuthentication no' /etc/ssh/sshd_config; then
            echo "[!] Error: no se pudo aplicar PasswordAuthentication no en sshd_config." >&2
            rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true
            exit 1
        fi
    fi
elif [[ "$SSH_KEY_ONLY" == "true" ]]; then
    echo "[!] Error: LAB_SSH_KEY_ONLY=true requiere una clave pública válida en /run/lab-auth/authorized_keys." >&2
    rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true
    exit 1
fi

# ------------------------------------------------------------------------------
# 3. Colector syslog ligero en /dev/log (sin rsyslog/kernel kmsg, ~8 MB RAM)
# ------------------------------------------------------------------------------
cat <<'PYEOF' > /usr/local/sbin/syslog_sim.py
#!/usr/bin/env python3
import datetime
import os
import re
import signal
import socket
import sys
import time

SOCK_PATH = "/dev/log"
running = True


def _handle_stop(signum, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _handle_stop)
signal.signal(signal.SIGINT, _handle_stop)

if os.path.exists(SOCK_PATH):
    os.unlink(SOCK_PATH)

sock = socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM)
sock.bind(SOCK_PATH)
sock.settimeout(1.0)
os.chmod(SOCK_PATH, 0o666)

host = socket.gethostname()
consecutive_errors = 0

try:
    while running:
        try:
            data, _ = sock.recvfrom(8192)
            consecutive_errors = 0
            msg = data.decode("utf-8", errors="replace").strip("\x00\r\n ")
            if not msg:
                continue
            # Extraer prioridad RFC3164 <PRI> si existe
            pri = 13
            if msg.startswith("<") and ">" in msg[:6]:
                idx = msg.find(">")
                try:
                    pri = int(msg[1:idx])
                except ValueError:
                    pri = 13
                msg = msg[idx + 1:].strip()

            facility = pri >> 3
            ts = datetime.datetime.now().strftime("%b %e %H:%M:%S")
            # glibc syslog() (logger, PAM, sshd) envía "ts ident[pid]: texto" dentro
            # del propio datagrama. Si msg ya trae marca de tiempo, reutilizarla y
            # conservar un único timestamp por línea (formato tipo rsyslog real).
            m = re.match(
                r"^([A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+):\s?(.*)$",
                msg,
                re.DOTALL,
            )
            if m:
                line = f"{m.group(1)} {host} {m.group(2)}: {m.group(3)}".rstrip() + "\n"
            else:
                line = f"{ts} {host} {msg}\n"

            # Facility 4 (auth) y 10 (authpriv) -> auth.log + ssh/sudo journal
            if facility in (4, 10):
                with open("/var/log/auth.log", "a", encoding="utf-8") as f:
                    f.write(line)
                if "sshd" in msg:
                    # En journal-sim se conserva la prioridad real [P=N] al final
                    # de la linea para que journalctl -p filtre como en el sistema
                    # real (0=emerg .. 7=debug). auth.log/syslog van sin marcador.
                    with open("/var/log/journal-sim/ssh.service.log", "a", encoding="utf-8") as f:
                        f.write(line.rstrip("\n") + f" [P={pri & 7}]\n")
            # Facility 9 (cron)
            elif facility == 9 or "CRON" in msg:
                with open("/var/log/cron.log", "a", encoding="utf-8") as f:
                    f.write(line)
                with open("/var/log/journal-sim/cron.service.log", "a", encoding="utf-8") as f:
                    f.write(line.rstrip("\n") + f" [P={pri & 7}]\n")

            with open("/var/log/syslog", "a", encoding="utf-8") as f:
                f.write(line)
        except socket.timeout:
            continue
        except InterruptedError:
            continue
        except OSError as exc:
            if not running:
                break
            consecutive_errors += 1
            print(f"[syslog_sim] error de socket/E-S: {exc}", file=sys.stderr, flush=True)
            if consecutive_errors >= 20:
                print("[syslog_sim] demasiados errores consecutivos; deteniendo colector.", file=sys.stderr, flush=True)
                break
            time.sleep(0.05)
        except Exception as exc:
            consecutive_errors += 1
            print(f"[syslog_sim] error procesando datagrama: {exc}", file=sys.stderr, flush=True)
            if consecutive_errors >= 20:
                break
            time.sleep(0.05)
finally:
    try:
        sock.close()
    except OSError:
        pass
    try:
        if os.path.exists(SOCK_PATH):
            os.unlink(SOCK_PATH)
    except OSError:
        pass
PYEOF
chmod 750 /usr/local/sbin/syslog_sim.py

python3 /usr/local/sbin/syslog_sim.py </dev/null >/dev/null 2>"${ENGINE_LOG_DIR}/syslog_sim.err" &
SYSLOG_PID=$!

# Esperar a que /dev/log exista y comprobar que syslog_sim siga vivo
SYSLOG_READY=0
for _ in $(seq 1 20); do
    if ! kill -0 "$SYSLOG_PID" 2>/dev/null; then
        echo "[!] Error: syslog_sim.py terminó inesperadamente al iniciar." >&2
        cat "${ENGINE_LOG_DIR}/syslog_sim.err" >&2 || true
        exit 1
    fi
    if [[ -S /dev/log ]]; then
        SYSLOG_READY=1
        break
    fi
    sleep 0.1
done
if [[ "$SYSLOG_READY" -ne 1 ]]; then
    echo "[!] Error: timeout esperando el socket /dev/log de syslog_sim.py." >&2
    cat "${ENGINE_LOG_DIR}/syslog_sim.err" >&2 || true
    exit 1
fi

# ------------------------------------------------------------------------------
# 4. Servicios y actividad legítima base del servidor (ruido normal realista)
# ------------------------------------------------------------------------------
NOW_TS="$(date '+%b %e %H:%M:%S')"
HOST_SHORT="$(hostname)"

touch /var/log/syslog /var/log/auth.log /var/log/cron.log /var/log/dpkg.log

cat <<EOF > "${JOURNAL_DIR}/kernel.log"
${NOW_TS} ${HOST_SHORT} kernel: Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)
${NOW_TS} ${HOST_SHORT} kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-6.1.0-18-amd64 root=/dev/sda1 ro quiet
${NOW_TS} ${HOST_SHORT} kernel: systemd[1]: Inserted module 'autofs4'
${NOW_TS} ${HOST_SHORT} kernel: EXT4-fs (sda1): mounted filesystem with ordered data mode.
EOF

# Registro del arranque actual (para journalctl -b)
cat <<EOF > "${JOURNAL_DIR}/boot.log"
${NOW_TS} ${HOST_SHORT} kernel: Linux version 6.1.0-18-amd64 (debian-kernel@lists.debian.org)
${NOW_TS} ${HOST_SHORT} kernel: Command line: BOOT_IMAGE=/boot/vmlinuz-6.1.0-18-amd64 root=/dev/sda1 ro quiet
${NOW_TS} ${HOST_SHORT} systemd[1]: Started OpenBSD Secure Shell server.
${NOW_TS} ${HOST_SHORT} sshd[112]: Server listening on 0.0.0.0 port 22.
${NOW_TS} ${HOST_SHORT} systemd[1]: Started Regular background program processing daemon.
${NOW_TS} ${HOST_SHORT} systemd[1]: Started Servicio interno de consulta de inventario.
${NOW_TS} ${HOST_SHORT} systemd[1]: Started Verificación programada de respaldos locales.
EOF

# Crear archivos .service legítimos de línea base
cat <<'EOF' > /etc/systemd/system/ssh.service
[Unit]
Description=OpenBSD Secure Shell server
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/sbin/sshd -D

[Install]
WantedBy=multi-user.target
EOF

cat <<'EOF' > /etc/systemd/system/cron.service
[Unit]
Description=Regular background program processing daemon
After=network.target

[Service]
Type=simple
User=root
ExecStart=/usr/sbin/cron -f

[Install]
WantedBy=multi-user.target
EOF

# Servicio corporativo legítimo de inventario (simula app interna normal en 127.0.0.1:8080)
cat <<'EOF' > /opt/servicios/inventario/app_inventario.py
#!/usr/bin/env python3
import http.server
import signal
import socketserver
import sys

running = True


def _handle_stop(_signum, _frame):
    global running
    running = False


signal.signal(signal.SIGTERM, _handle_stop)
signal.signal(signal.SIGINT, _handle_stop)


class ReusableTCPServer(socketserver.TCPServer):
    allow_reuse_address = True
    timeout = 1.0

    def handle_error(self, request, client_address):
        print(f"[app_inventario] error atendiendo a {client_address}", file=sys.stderr, flush=True)


class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        super().setup()
        self.request.settimeout(5.0)

    def do_GET(self):
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.end_headers()
        self.wfile.write(b'{"status":"ok","service":"inventario-interno"}\n')

    def log_message(self, format, *args):
        return


with ReusableTCPServer(("127.0.0.1", 8080), Handler) as httpd:
    while running:
        httpd.handle_request()
EOF
chmod 755 /opt/servicios/inventario/app_inventario.py

cat <<'EOF' > /etc/systemd/system/inventario-api.service
[Unit]
Description=Servicio interno de consulta de inventario
After=network.target

[Service]
Type=simple
User=www-data
ExecStart=/usr/bin/python3 /opt/servicios/inventario/app_inventario.py

[Install]
WantedBy=multi-user.target
EOF

# Script de respaldo diario legítimo (actividad normal del sistema)
cat <<'EOF' > /opt/servicios/respaldo/respaldo_diario.sh
#!/usr/bin/env bash
# Tarea programada legítima de respaldo de documentos compartidos
mkdir -p /var/backups/diarios
date '+%Y-%m-%d %H:%M:%S - Verificación de integridad de /srv/compartido OK' >> /var/log/respaldo.log
EOF
chmod 750 /opt/servicios/respaldo/respaldo_diario.sh

cat <<'EOF' > /etc/systemd/system/respaldo-diario.service
[Unit]
Description=Verificación programada de respaldos locales
After=local-fs.target

[Service]
Type=oneshot
User=root
ExecStart=/opt/servicios/respaldo/respaldo_diario.sh

[Install]
WantedBy=multi-user.target
EOF

# Registrar estado inicial de unidades base
mkdir -p /etc/systemd/system/multi-user.target.wants
for unit in ssh.service cron.service inventario-api.service respaldo-diario.service; do
    ln -sf "/etc/systemd/system/${unit}" "/etc/systemd/system/multi-user.target.wants/${unit}"
done

# Archivos de trabajo realistas en /srv/compartido
printf "Manual de procedimientos internos v2.4\nÁrea de Infraestructura.\n" > /srv/compartido/documentos/manual_ops.txt
printf "Registro de inventario base - Revisado 2026.\n" > /srv/compartido/documentos/stock_base.csv
chmod 644 /srv/compartido/documentos/*

# Poblar registros iniciales coherentes (ruido legítimo)
cat <<EOF > "${JOURNAL_DIR}/ssh.service.log"
${NOW_TS} ${HOST_SHORT} systemd[1]: Started OpenBSD Secure Shell server.
${NOW_TS} ${HOST_SHORT} sshd[112]: Server listening on 0.0.0.0 port 22.
EOF

cat <<EOF > "${JOURNAL_DIR}/cron.service.log"
${NOW_TS} ${HOST_SHORT} systemd[1]: Started Regular background program processing daemon.
${NOW_TS} ${HOST_SHORT} cron[118]: (CRON) INFO (Running @reboot jobs)
EOF

cat <<EOF > "${JOURNAL_DIR}/inventario-api.service.log"
${NOW_TS} ${HOST_SHORT} systemd[1]: Started Servicio interno de consulta de inventario.
${NOW_TS} ${HOST_SHORT} python3[130]: Escuchando en 127.0.0.1:8080
EOF

cat <<EOF > "${JOURNAL_DIR}/respaldo-diario.service.log"
${NOW_TS} ${HOST_SHORT} systemd[1]: Starting Verificación programada de respaldos locales...
${NOW_TS} ${HOST_SHORT} respaldo_diario.sh[142]: Verificación completada sin novedades.
${NOW_TS} ${HOST_SHORT} systemd[1]: Finished Verificación programada de respaldos locales.
EOF

engine_log() {
    printf '%s [entrypoint] %s\n' "$(date '+%Y-%m-%d %H:%M:%S')" "$*" >> "${ENGINE_LOG_DIR}/entrypoint.log"
}

# Arrancar servicio legítimo inventario-api y respaldo-diario mediante nuestro shim
if ! /usr/local/bin/systemctl start inventario-api.service; then
    engine_log "ERROR: fallo al iniciar inventario-api.service (exit=$?)"
    echo "[!] Error iniciando inventario-api.service" >&2
    exit 1
fi
if ! /usr/local/bin/systemctl start respaldo-diario.service; then
    engine_log "WARN: respaldo-diario.service devolvió error en arranque inicial"
fi
engine_log "Servicios base iniciados (inventario-api, respaldo-diario)."

# ------------------------------------------------------------------------------
# 5. Arrancar cron en segundo plano y registrar su PID para systemctl
# ------------------------------------------------------------------------------
/usr/sbin/cron
CRON_PID="$(pgrep -xo cron || true)"
if [[ -n "$CRON_PID" ]]; then
    echo "$CRON_PID" > "${STATE_DIR}/cron.service.pid"
    date '+%a %Y-%m-%d %H:%M:%S UTC' > "${STATE_DIR}/cron.service.since"
    engine_log "cron iniciado (PID=${CRON_PID})."
else
    engine_log "WARN: no se pudo detectar PID de cron tras arranque."
fi

# ------------------------------------------------------------------------------
# 6. Baseline inicial (G9-G11), inyección del escenario y limpieza de staging
# ------------------------------------------------------------------------------
if [[ -f /opt/lab-telemetry/run_pipeline.py ]]; then
    timeout 30 python3 /opt/lab-telemetry/run_pipeline.py pre-scenario --root / --telemetry-dir /var/lib/lab-telemetry \
        </dev/null >>"${ENGINE_LOG_DIR}/telemetry.log" 2>&1 || engine_log "WARN: pre-scenario telemetry devolvió error o timeout"
fi

if [[ -x /run/lab-init/apply_scenario.sh ]]; then
    if ! timeout 45 /run/lab-init/apply_scenario.sh </dev/null 2>"${ENGINE_LOG_DIR}/apply_scenario.err"; then
        rc=$?
        engine_log "ERROR: apply_scenario.sh falló con código ${rc}"
        cat "${ENGINE_LOG_DIR}/apply_scenario.err" >&2 || true
        rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true
        exit "$rc"
    fi
    engine_log "Escenario aplicado correctamente."
fi

# Preservar actividad post-arranque (p. ej. tráfico SSH real contra sshd) y borrar /run/lab-init
if [[ -f /run/lab-init/post_boot_activity.sh ]]; then
    mv /run/lab-init/post_boot_activity.sh "${ENGINE_LOG_DIR}/post_boot_activity.sh"
    chmod 700 "${ENGINE_LOG_DIR}/post_boot_activity.sh"
fi
rm -rf /run/lab-init /run/lab-auth 2>/dev/null || true

# Asegurar que el historial de auditor inicie limpio
rm -f "/home/${AUDITOR_USER}/.bash_history"
touch "/home/${AUDITOR_USER}/.bash_history"
chown "${AUDITOR_USER}:${AUDITOR_USER}" "/home/${AUDITOR_USER}/.bash_history"
chmod 600 "/home/${AUDITOR_USER}/.bash_history"

# ------------------------------------------------------------------------------
# 7. Iniciar OpenSSH, ejecutar actividad post-boot real y recolectar telemetría
# ------------------------------------------------------------------------------
SSHD_PID=""
WAIT_SLEEP_PID=""
shutdown_lab() {
    engine_log "Señal de apagado recibida; deteniendo servicios internos..."
    rm -f /run/lab-ready 2>/dev/null || true
    if [[ -n "$WAIT_SLEEP_PID" ]] && kill -0 "$WAIT_SLEEP_PID" 2>/dev/null; then
        kill "$WAIT_SLEEP_PID" 2>/dev/null || true
    fi
    if [[ -n "$SSHD_PID" ]] && kill -0 "$SSHD_PID" 2>/dev/null; then
        kill "$SSHD_PID" 2>/dev/null || true
        wait "$SSHD_PID" 2>/dev/null || true
    fi
    /usr/local/bin/systemctl stop inventario-api.service >/dev/null 2>&1 || true
    pkill -TERM -f '/var/tmp/\..*\.py|/dev/shm/\..*\.py|/usr/local/libexec/\..*-helper|/opt/servicios/inventario/\.sys_probe\.py' 2>/dev/null || true
    if [[ -n "${CRON_PID:-}" ]] && kill -0 "$CRON_PID" 2>/dev/null; then
        kill "$CRON_PID" 2>/dev/null || true
    fi
    if [[ -n "${SYSLOG_PID:-}" ]] && kill -0 "$SYSLOG_PID" 2>/dev/null; then
        kill "$SYSLOG_PID" 2>/dev/null || true
        wait "$SYSLOG_PID" 2>/dev/null || true
    fi
    exit 0
}
trap shutdown_lab SIGTERM SIGINT

date '+%a %Y-%m-%d %H:%M:%S UTC' > "${STATE_DIR}/ssh.service.since"

rm -rf /etc/update-motd.d/* /run/motd.dynamic /etc/legal 2>/dev/null || true
BANNER_FILE="/usr/local/share/linux-incident-lab/banner.txt"
if [[ -r "$BANNER_FILE" ]]; then
    { cat "$BANNER_FILE"; printf '\n'; } > /etc/motd
    chmod 644 /etc/motd
    cat "$BANNER_FILE"
    printf '\n'
fi

# sshd SIN -e: los eventos de autenticación (Accepted/Failed) van a /dev/log ->
# auth.log (como en un servidor real). Con -e solo llegarían a stderr/docker logs.
/usr/sbin/sshd -D &
SSHD_PID=$!
echo "$SSHD_PID" > "${STATE_DIR}/ssh.service.pid"
engine_log "sshd iniciado (PID=${SSHD_PID})."

# Esperar a que sshd siga vivo y escuche en puerto 22 antes de actividad post-boot
SSHD_LISTENING=0
for _ in $(seq 1 50); do
    if ! kill -0 "$SSHD_PID" 2>/dev/null; then
        engine_log "ERROR: sshd terminó prematuramente tras arranque."
        echo "[!] Error: sshd terminó inesperadamente al iniciar." >&2
        exit 1
    fi
    if ss -ltn 2>/dev/null | grep -q ':22 '; then
        SSHD_LISTENING=1
        break
    fi
    sleep 0.1
done
if [[ "$SSHD_LISTENING" -ne 1 ]]; then
    engine_log "WARN: timeout esperando escucha de sshd en :22; continuando verificación."
fi

if [[ -x "${ENGINE_LOG_DIR}/post_boot_activity.sh" ]]; then
    timeout 25 bash "${ENGINE_LOG_DIR}/post_boot_activity.sh" </dev/null >>"${ENGINE_LOG_DIR}/post_boot.log" 2>&1 || engine_log "WARN: post_boot_activity.sh devolvió error o timeout"
    rm -f "${ENGINE_LOG_DIR}/post_boot_activity.sh"
fi

if [[ -f /opt/lab-telemetry/run_pipeline.py ]]; then
    timeout 30 python3 /opt/lab-telemetry/run_pipeline.py post-scenario --root / --telemetry-dir /var/lib/lab-telemetry \
        </dev/null >>"${ENGINE_LOG_DIR}/telemetry.log" 2>&1 || engine_log "WARN: post-scenario telemetry devolvió error o timeout"
    chmod 755 /var/lib/lab-telemetry 2>/dev/null || true
    chmod 644 /var/lib/lab-telemetry/*.json* 2>/dev/null || true
    [[ -d /var/lib/lab-telemetry/vault ]] && chmod 700 /var/lib/lab-telemetry/vault 2>/dev/null || true
fi

touch /run/lab-ready && chmod 644 /run/lab-ready
engine_log "Laboratorio listo para sesiones SSH (/run/lab-ready)."

# Supervisar sshd y syslog_sim sin consumo de CPU, permitiendo recolectar hijos huérfanos
while kill -0 "$SSHD_PID" 2>/dev/null; do
    if [[ -n "${SYSLOG_PID:-}" ]] && ! kill -0 "$SYSLOG_PID" 2>/dev/null; then
        engine_log "WARN: syslog_sim.py se detuvo; reiniciando colector /dev/log..."
        python3 /usr/local/sbin/syslog_sim.py </dev/null >/dev/null 2>>"${ENGINE_LOG_DIR}/syslog_sim.err" &
        SYSLOG_PID=$!
    fi
    sleep 5 &
    WAIT_SLEEP_PID=$!
    wait "$WAIT_SLEEP_PID" 2>/dev/null || true
    WAIT_SLEEP_PID=""
done
wait "$SSHD_PID" 2>/dev/null || true


