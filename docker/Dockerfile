# ==============================================================================
# linux-incident-lab - Dockerfile (Base Debian Bookworm Slim, Nivel G5)
# ==============================================================================
# Diseñado para bajo consumo de RAM (< 100 MB en ejecución) y sin --privileged.
# Incluye herramientas estándar de investigación Linux para SOC L1 (G5).
# ==============================================================================

FROM debian:bookworm-slim

# Evitar prompts interactivos durante la instalación de paquetes
ENV DEBIAN_FRONTEND=noninteractive

# Instalar únicamente herramientas necesarias para SSH, cron y análisis G5.
# No se instalan herramientas pesadas ni plataformas SIEM.
RUN apt-get update && apt-get install -y --no-install-recommends \
    openssh-server \
    sudo \
    cron \
    acl \
    procps \
    iproute2 \
    lsof \
    findutils \
    coreutils \
    util-linux \
    jq \
    nano \
    vim-tiny \
    less \
    grep \
    gawk \
    sed \
    psmisc \
    netcat-openbsd \
    python3 \
    passwd \
    ca-certificates \
    tzdata \
    libcap2-bin \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Preparar directorios base de OpenSSH, evitar fallo de pam_loginuid.so en
# contenedores sin privilegios y desactivar pam_motd/update-motd para evitar
# mensajes genéricos de Debian o duplicación del MOTD al iniciar sesión SSH.
RUN mkdir -p /var/run/sshd /etc/ssh/host_keys_persist /usr/local/share/linux-incident-lab \
    && sed -i 's@session\s*required\s*pam_loginuid.so@session optional pam_loginuid.so@g' /etc/pam.d/sshd \
    && sed -i 's@session\s*required\s*pam_loginuid.so@session optional pam_loginuid.so@g' /etc/pam.d/cron \
    && sed -Ei 's@^([[:space:]]*session[[:space:]].*pam_motd\.so.*)@# \1@g' /etc/pam.d/sshd \
    && rm -rf /etc/update-motd.d/* /run/motd.dynamic /etc/legal

# Crear el usuario investigador 'auditor' con shell bash y directorio de trabajo.
# Se evita darle acceso sudo sin restricción; su perfil simula un analista SOC L1
# con cuenta operativa estándar (las escaladas o anomalías se gestionan por escenario).
RUN useradd -m -s /bin/bash -u 1000 auditor \
    && mkdir -p /home/auditor/stock /home/auditor/notas_investigacion \
    && chown -R auditor:auditor /home/auditor \
    && chmod 750 /home/auditor

# Crear estructura realista de un servidor Linux operativo (actividad base legítima)
# para evitar un contenedor vacío y obligar a diferenciar lo normal de lo anómalo.
RUN mkdir -p \
    /etc/systemd/system \
    /var/log/journal-sim \
    /run/systemd-sim \
    /opt/servicios/inventario \
    /opt/servicios/respaldo \
    /srv/compartido/documentos \
    /var/backups/diarios \
    && chmod 755 /opt/servicios /srv/compartido /var/backups/diarios

# Instalar arte ASCII corporativo y generar /etc/motd limpio (sin mensajes Debian/Ubuntu ni pistas CTF)
COPY public/assets/aistudio/ascii-art-1797202837998_c8159d68.txt /usr/local/share/linux-incident-lab/banner.txt
RUN chmod 644 /usr/local/share/linux-incident-lab/banner.txt \
    && { \
        cat /usr/local/share/linux-incident-lab/banner.txt; \
        printf '\n%s\n' \
            "========================================================================" \
            " srv-ops-01 :: SOC L1 / Blue Team Incident Lab (Acceso monitoreado)" \
            " Orden de trabajo: ~/stock/asignacion_revision.txt" \
            "========================================================================"; \
    } > /etc/motd \
    && chmod 644 /etc/motd

# Copiar configuración endurecida de OpenSSH
COPY docker/sshd_config /etc/ssh/sshd_config
RUN chmod 644 /etc/ssh/sshd_config

# Copiar shims ligeros de systemctl y journalctl en /usr/local/bin
# (preceden a /usr/bin en PATH para funcionar sin systemd PID 1 ni --privileged)
COPY docker/shims/systemctl /usr/local/bin/systemctl
COPY docker/shims/journalctl /usr/local/bin/journalctl
# Shims de solo lectura/simulación para G2, G7 y G8 (sin inventar capacidades)
COPY docker/shims/hostnamectl /usr/local/bin/hostnamectl
COPY docker/shims/timedatectl /usr/local/bin/timedatectl
COPY docker/shims/last /usr/local/bin/last
COPY docker/shims/lastb /usr/local/bin/lastb
COPY docker/shims/dmesg /usr/local/bin/dmesg
RUN chmod 755 /usr/local/bin/systemctl /usr/local/bin/journalctl \
    /usr/local/bin/hostnamectl /usr/local/bin/timedatectl \
    /usr/local/bin/last /usr/local/bin/lastb /usr/local/bin/dmesg

# Copiar el script de arranque principal (solo legible/ejecutable por root)
COPY docker/entrypoint.sh /usr/local/sbin/entrypoint.sh
RUN chmod 750 /usr/local/sbin/entrypoint.sh

# Asegurar que /usr/local/bin esté siempre al inicio del PATH estándar
RUN echo 'export PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"' >> /etc/profile

# Exponer únicamente el puerto SSH interno del contenedor
EXPOSE 22

# Iniciar mediante el entrypoint controlado
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
