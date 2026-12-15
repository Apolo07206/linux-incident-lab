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
    openssh-client \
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
    auditd \
    nftables \
    tcpdump \
    && apt-get clean \
    && rm -rf /var/lib/apt/lists/*

# Preparar directorios base de OpenSSH, evitar fallo de pam_loginuid.so/pam_limits.so
# en contenedores sin privilegios y desactivar pam_motd/update-motd para evitar
# mensajes genéricos de sistema o duplicación del MOTD al iniciar sesión SSH.
RUN mkdir -p /var/run/sshd /etc/ssh/host_keys_persist /usr/local/share/linux-incident-lab \
    && for pam_f in /etc/pam.d/sshd /etc/pam.d/cron /etc/pam.d/su /etc/pam.d/su-l /etc/pam.d/sudo /etc/pam.d/common-session /etc/pam.d/common-session-noninteractive; do \
         if [ -f "$pam_f" ]; then \
           sed -Ei 's@^([[:space:]]*session[[:space:]]+)required([[:space:]]+.*(pam_loginuid|pam_limits)\.so)@\1optional\2@g' "$pam_f"; \
         fi; \
       done \
    && sed -Ei 's@^([[:space:]]*-?session[[:space:]].*(pam_motd|pam_lastlog|pam_mail)\.so.*)@# \1@g' /etc/pam.d/sshd \
    && rm -rf /etc/update-motd.d/* /run/motd.dynamic /etc/legal /etc/issue /etc/issue.net

# Crear el usuario investigador 'auditor' con shell bash y directorio de trabajo.
# -l (--no-log-init) evita crear /var/log/lastlog disperso gigante en Docker.
# Se evita darle acceso sudo sin restricción; su perfil simula un analista SOC L1
# con cuenta operativa estándar (las escaladas o anomalías se gestionan por escenario).
RUN useradd -l -m -s /bin/bash -u 1000 auditor \
    && mkdir -p /home/auditor/stock /home/auditor/notas_investigacion \
    && chown -R auditor:auditor /home/auditor \
    && chmod 750 /home/auditor \
    && rm -f /etc/cron.daily/apt-compat /etc/cron.daily/dpkg /etc/cron.d/e2scrub_all \
    && mkdir -p /etc/security/limits.d \
    && printf '* soft nofile 1024\n* hard nofile 4096\n' > /etc/security/limits.d/99-lab-nofile.conf \
    && chmod 644 /etc/security/limits.d/99-lab-nofile.conf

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

# Instalar únicamente el arte ASCII/Braille en /etc/motd (sin texto extra ni avisos genéricos)
COPY public/assets/aistudio/ascii-art-1797202837998_c8159d68.txt /usr/local/share/linux-incident-lab/banner.txt
RUN chmod 644 /usr/local/share/linux-incident-lab/banner.txt \
    && { cat /usr/local/share/linux-incident-lab/banner.txt; printf '\n'; } > /etc/motd \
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
COPY docker/shims/lab-telemetry /usr/local/bin/lab-telemetry
RUN chmod 755 /usr/local/bin/systemctl /usr/local/bin/journalctl \
    /usr/local/bin/hostnamectl /usr/local/bin/timedatectl \
    /usr/local/bin/last /usr/local/bin/lastb /usr/local/bin/dmesg \
    /usr/local/bin/lab-telemetry

# Instalar colector de telemetría, FIM, normalizador y correlador (G9-G12)
RUN mkdir -p /opt/lab-telemetry /var/lib/lab-telemetry /etc/audit/rules.d \
    && chmod 755 /opt/lab-telemetry /var/lib/lab-telemetry
COPY engine/telemetry/*.py /opt/lab-telemetry/
COPY engine/telemetry/audit_rules.conf /etc/audit/rules.d/lab-g11.rules
RUN chmod 755 /opt/lab-telemetry/*.py && chmod 644 /etc/audit/rules.d/lab-g11.rules

# Copiar el script de arranque principal (solo legible/ejecutable por root)
COPY docker/entrypoint.sh /usr/local/sbin/entrypoint.sh
RUN chmod 750 /usr/local/sbin/entrypoint.sh

# Instalar archivos de inicio de shell auditados, deterministas y no bloqueantes
COPY docker/shell/etc_profile /etc/profile
COPY docker/shell/etc_bash.bashrc /etc/bash.bashrc
COPY docker/shell/auditor_profile /home/auditor/.profile
COPY docker/shell/auditor_bashrc /home/auditor/.bashrc
RUN chmod 644 /etc/profile /etc/bash.bashrc /home/auditor/.profile /home/auditor/.bashrc \
    && chown auditor:auditor /home/auditor/.profile /home/auditor/.bashrc

# Exponer únicamente el puerto SSH interno del contenedor
EXPOSE 22

# Iniciar mediante el entrypoint controlado
ENTRYPOINT ["/usr/local/sbin/entrypoint.sh"]
