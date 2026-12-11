#!/usr/bin/env bash
# ==============================================================================
# CATÁLOGO G5 - CATEGORÍA 11: Conexiones y puertos locales inesperados
# ==============================================================================
# Identificador : NET-01
# Categoría     : Conexiones locales
# Desc. interna : Levanta un socket TCP inofensivo exclusivamente en 127.0.0.1
#                 (loopback interno, sin exposición externa ni tráfico saliente).
# Parámetros    : port_num (4812 | 5052 | 7443 | 9199)
#                 bind_user (www-data | auditor)
# Evidencias    : Socket en estado LISTEN visible con ss -tulnp y lsof -i.
# Pista sutil   : Se reporta actividad de escucha local no registrada en la documentación.
# Limpieza      : Detener el PID del socket y eliminar el script temporal.
# ==============================================================================

catalog_11_emit() {
    local port_num="${1:-4812}"
    local bind_user="${2:-www-data}"

    case "$port_num" in
        4812|5052|7443|9199) ;;
        *) port_num="4812" ;;
    esac
    case "$bind_user" in
        www-data|auditor) ;;
        *) bind_user="www-data" ;;
    esac

    local sock_script="/var/tmp/.local_bus_${port_num}.py"

    cat <<EOF
# --- [NET-01] Listener TCP local inesperado (127.0.0.1:${port_num}) ---
cat <<'SOCKEOF' > "${sock_script}"
#!/usr/bin/env python3
import socket
s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind(("127.0.0.1", ${port_num}))
s.listen(2)
while True:
    try:
        conn, _ = s.accept()
        conn.sendall(b"OK\n")
        conn.close()
    except Exception:
        pass
SOCKEOF
chown ${bind_user}:${bind_user} "${sock_script}"
chmod 750 "${sock_script}"
nohup su -s /bin/sh ${bind_user} -c "exec python3 ${sock_script}" >/dev/null 2>&1 </dev/null &
printf "%s %s kernel: local socket bound on 127.0.0.1:%s by uid=%s\n" "\$(date '+%b %e %H:%M:%S')" "\$(hostname)" "${port_num}" "${bind_user}" >> /var/log/syslog
EOF
}

catalog_11_meta() {
    cat <<'EOF'
id=NET-01
categoria=Conexiones locales
pista=Conviene revisar qué procesos mantienen puertos locales en escucha dentro del servidor.
EOF
}
