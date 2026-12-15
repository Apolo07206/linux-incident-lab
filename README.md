# linux-incident-lab

**Laboratorio autónomo de investigación Blue Team, SOC L1 y análisis de incidentes en Linux**, diseñado para hardware modesto (**4 GB de RAM**), funcionamiento **offline** tras la instalación inicial y acceso remoto mediante **SSH** desde una estación de análisis.

> **Estado actual del proyecto:** Versión **G1–G12**: núcleo **G5** + módulos **G1–G8** + módulos avanzados **G9** (identidad/SSH real), **G10** (persistencia/`/proc`), **G11** (telemetría/capacidades/FIM/anti-tampering) y **G12** (red loopback/correlación), con dificultades hasta **Experto** y escenarios narrativos **A–E**.  
> **Licencia:** [MIT License](LICENSE) · [`docs/arquitectura_y_modulos.md`](docs/arquitectura_y_modulos.md) · [`docs/guia_investigacion_g9_g12.md`](docs/guia_investigacion_g9_g12.md) · [`CONTRIBUTING.md`](CONTRIBUTING.md) · [`SECURITY.md`](SECURITY.md)

---

## 1. ¿Qué es linux-incident-lab?

**linux-incident-lab** es un entorno práctico en contenedores Docker que simula un servidor Linux interno con comportamientos sospechosos controlados, pensado para investigarse de forma remota como lo haría un analista **SOC L1** o de respuesta a incidentes.

### Propósito y problema que resuelve
Muchos laboratorios de ciberseguridad exigen máquinas virtuales pesadas (8–16 GB de RAM), plataformas SIEM complejas o conexión constante a Internet, o bien reducen el aprendizaje a buscar una cadena tipo `FLAG{...}`. En equipos domésticos con recursos limitados (como un equipo Linux con 4 GB de RAM), desplegar entornos realistas suele resultar lento o inviable.

Este proyecto resuelve ese problema ofreciendo un laboratorio:
- **Muy ligero**: el contenedor en ejecución consume menos de 100 MB de RAM reales (acotado por defecto a 768 MB).
- **Autónomo y reproducible**: cada ejecución genera una combinación distinta y coherente de anomalías dentro de un catálogo seguro.
- **Orientado a criterio técnico**: simula una asignación laboral real en lugar de un reto tipo CTF.

### ¿A quién está dirigido?
- Estudiantes de ciberseguridad defensiva en etapa **G5** (fundamentos sólidos de Linux, permisos, procesos, servicios y registros).
- Aspirantes a **SOC L1 / Blue Team Junior** que quieren entrenar diagnóstico remoto por SSH sin depender de plataformas pesadas.

### Habilidades que permite practicar
- Inspección de estructura de directorios, archivos ocultos y marcas temporales (`find`, `stat`, `ls`).
- Auditoría de permisos tradicionales, bits especiales (**SUID/SGID/Sticky**) y **ACL** (`getfacl`).
- Revisión de cuentas locales, grupos y reglas `sudo` / `/etc/sudoers.d/`.
- Análisis de procesos activos y archivos abiertos (`ps`, `pgrep`, `top`, `lsof`).
- Revisión de unidades y bitácoras mediante `systemctl` y `journalctl` (simulados) junto a `/var/log/*`.
- Detección de tareas programadas (`cron`), puertos locales en escucha (`ss`) y alteraciones en configuración local.
- Consulta de kernel, modo usuario vs. kernel y syscalls vía `/proc` (sin trazas reales: limitación documentada).
- Revisión de configuración del sistema, reloj y repositorios de paquetes con verificación de integridad (`dpkg -V`).
- Práctica de filesystem y montajes de evidencia de solo lectura (en el host) con opciones `ro,loop,noexec,nodev,nosuid`.
- Diagnóstico de arranque: arranque previo, unidades fallidas y flujo firmware → bootloader → kernel → systemd.
- Correlación de evidencias y diferenciación entre actividad legítima y sospechosa.

### ¿Por qué no es un CTF tradicional?
| Enfoque CTF tradicional | Enfoque linux-incident-lab |
| :--- | :--- |
| Busca una *flag* oculta o contraseña para sumar puntos. | Busca comprender qué ocurrió, qué persistencia existe y cómo contenerlo. |
| Suele orientar la resolución con pistas mecánicas. | Presenta una orden de trabajo realista de Jefatura de Infraestructura (`~/stock/asignacion_revision.txt`). |
| Con frecuencia incluye vulnerabilidades de explotación ofensiva. | No contiene exploits ni malware real; entrena investigación defensiva pura. |
| Escenarios estáticos tras completarlos una vez. | Escenarios dinámicos y correlacionados en cada ejecución. |

### Cómo funciona internamente y tecnologías utilizadas
- **Bash + Python 3 (Host Linux)**: menú interactivo (`lab.sh`), generador y correlador de escenarios (`engine/`), limpieza segura y redactor bilingüe (`ai/`).
- **Docker (`debian:bookworm-slim`)**: contenedor aislado sin `--privileged`, con límites estrictos de memoria, CPU y procesos.
- **OpenSSH (`openssh-server`)**: punto único de entrada remota para el usuario sin privilegios `auditor`.
- **Simulación ligera de servicios y registros**: colector `/dev/log` (`syslog_sim.py`) y utilidades `systemctl` / `journalctl` en `/usr/local/bin/` que operan sobre unidades `.service` y procesos reales sin ejecutar `systemd` como PID 1.

---

## 2. Requisitos y compatibilidad

### Requisitos del laboratorio básico (implementado y verificado)

| Equipo | Componente | Mínimo / Requerido | Recomendado |
| :--- | :--- | :--- | :--- |
| **Host servidor** | Sistema operativo | Cualquier distribución Linux con Docker (`Debian`, `Ubuntu`, `Fedora`, `Arch`, `openSUSE`, `Alpine`, etc.) | Modo servidor / TTY o entorno ligero |
| **Host servidor** | Memoria RAM | 4 GB totales (contenedor acotado a 768 MB; consumo típico < 100 MB) | 4 GB o superior |
| **Host servidor** | Almacenamiento | ~1.5 GB libres para imagen del contenedor y utilidades | 3 GB libres |
| **Host servidor** | Software | `docker`, `python3`, `iproute2`, `openssh-client`, `bash` | Firewall local activo en LAN (`ufw`/`firewalld`/`nftables`) |
| **Estación analista** | Sistema y cliente | Cualquier cliente SSH (`openssh-client` en Linux/macOS/WSL) | Terminal con soporte UTF-8 |
| **Red** | Conectividad | Red local (LAN) o loopback entre cliente y servidor | Sin exposición a Internet |

### Requisitos adicionales para redacción experimental con IA local (opcional)

> **Nota de estado:** El modo por plantillas (`template_backend.py`) está **implementado y verificado**. Los adaptadores de IA local (`llamacpp_backend.py` y `bitnet_backend.py`) están **implementados a nivel de integración experimental** en código, pero requieren instalar binarios y pesos GGUF externos manualmente y **no cuentan con benchmarks propios en hardware físico dentro de este repositorio**.

| Motor en `config/lab.conf` | RAM libre (`MemAvailable`) mínima exigida por el código | Requisitos adicionales | Estado |
| :--- | :--- | :--- | :--- |
| `template` | < 15 MB (siempre disponible) | Solo Python 3 estándar | **Implementado** |
| `llamacpp` (ej. modelo GGUF ~0.5B Q4_K_M) | ≥ 1500 MB libres configurados (`AI_MIN_FREE_RAM_MB`) | Binario `llama-cli` compilado + archivo `.gguf` local | **Experimental (opcional)** |
| `bitnet` (BitNet.cpp) | ≥ 2000 MB libres configurados (`AI_BITNET_MIN_FREE_RAM_MB`) | CPU con instrucciones `AVX2` (o `NEON`/`ASIMD`), `run_inference.py`, `Clang >= 18`, `CMake >= 3.22` | **Experimental (opcional)** |

*NVIDIA Nemotron-Mini-4B* fue evaluado y **descartado** para este hardware porque su uso real de memoria en inferencia CPU (pesos Q4 + caché KV + runtime) excede el margen seguro de un equipo con 4 GB de RAM.

---

## 3. Instrucciones de instalación

### A. En el host Linux con Docker

> **Atajo recomendado:** si quieres preparar todo de una vez (detectar gestor de paquetes o herramientas presentes, instalar dependencias faltantes, arrancar docker, agregarte al grupo docker, validar requisitos y lanzar `./lab.sh`), ejecuta desde este directorio:
> ```bash
> ./setup_and_run.sh
> ```
> El script no incluye credenciales; debes editar `config/lab.conf` y definir `LAB_AUDITOR_PASS` antes de iniciar un escenario. Usa `./setup_and_run.sh --help` para el detalle de cada paso y las notas sobre el grupo `docker`.

1. **Instalar Docker y dependencias del sistema (si aún no los tienes):**
   - Debian / Ubuntu y derivadas: `sudo apt update && sudo apt install -y docker.io python3 iproute2 openssh-client git`
   - Fedora / RHEL: `sudo dnf install -y docker python3 iproute openssh-clients git`
   - Arch / Manjaro: `sudo pacman -Sy --needed docker python iproute2 openssh git`
```bash
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
```
Cierra sesión y vuelve a entrar (o ejecuta `newgrp docker`) para usar Docker sin `sudo`.

2. **Clonar el repositorio y entrar al directorio:**
```bash
git clone https://github.com/Apolo07206/linux-incident-lab.git
cd linux-incident-lab
```

3. **Asignar permisos de ejecución a los scripts:**
```bash
chmod +x lab.sh setup_and_run.sh engine/scenario_generator.sh engine/cleanup.sh
chmod +x engine/catalog/*.sh engine/modules/*/inject.sh engine/modules/g3_filesystem/host/*.sh
chmod +x engine/telemetry/*.py docker/entrypoint.sh docker/shims/*
chmod +x ai/narrator.py
```

4. **Crear la configuración local segura:**
```bash
cp config/lab.conf.example config/lab.conf
nano config/lab.conf
```
Edita obligatoriamente `LAB_AUDITOR_PASS` con una contraseña fuerte propia (no puede quedar vacía ni compuesta solo por espacios; el usuario investigador en G5 es fijo como `auditor`). Si deseas acceso por clave SSH, configura `LAB_AUTHORIZED_KEY_FILE` apuntando a un archivo `.pub` válido y legible (obligatorio si activas `LAB_SSH_KEY_ONLY="true"`).

5. **Construir la imagen Docker:**
```bash
docker build -t linux-incident-lab:g5 -f docker/Dockerfile .
```
*(Si omites este paso, `lab.sh` construirá la imagen automáticamente la primera vez que inicies un escenario).*

6. **Opcional — Restringir el puerto SSH (2222) en el firewall solo a tu estación analista:**
```bash
# Ejemplo con ufw (o regla equivalente en firewalld / nftables):
sudo ufw allow from IP_ESTACION_ANALISTA to any port 2222 proto tcp
```

7. **Iniciar el laboratorio:**
```bash
./lab.sh
```

### B. En la estación de análisis (cliente SSH)

1. **Verificar que tienes cliente SSH instalado (`ssh -V`):**
   Instala `openssh-client` / `openssh-clients` / `openssh` con el gestor de tu distribución si falta.

2. **Opcional — Generar clave SSH para acceso sin contraseña:**
```bash
ssh-keygen -t ed25519 -f ~/.ssh/lab_incident_ed25519
```
Copia el contenido de `~/.ssh/lab_incident_ed25519.pub` al host servidor y apunta `LAB_AUTHORIZED_KEY_FILE` hacia ese archivo en `config/lab.conf`.

3. **Conectarse al laboratorio (cuando el host indique que está activo):**
```bash
ssh auditor@IP_DEL_HOST -p 2222
```

4. **Leer la asignación de trabajo dentro del entorno:**
```bash
cat ~/stock/asignacion_revision.txt
```

---

## 4. Manual de utilización

### Paso a paso desde cero

1. **Iniciar el menú principal en el host:**
   Ejecuta `./lab.sh`. Verás el menú en español:
   - `1. Nuevo laboratorio de investigación.`
   - `2. Consultar información del laboratorio.`
   - `3. Salir.`
2. **Crear un nuevo escenario:** Pulsa `1` y presiona Enter.
3. **Seleccionar la dificultad:** Elige entre `1. Fácil.`, `2. Medio.`, `3. Difícil.` o `4. Experto.` (y opcionalmente un escenario narrativo `A–E` en modo CLI).
4. **Significado de cada dificultad:**
   - **Fácil**: genera 2 anomalías directamente relacionadas, evidencias claras y pistas generales en el reporte.
   - **Medio**: genera 3 anomalías distribuidas entre distintos directorios (`/etc`, `/opt`, `/var`, `/dev/shm`), procesos/servicios menos evidentes y pistas indirectas.
   - **Difícil**: genera 4 anomalías correlacionadas entre procesos, servicios, archivos y registros, **más falsos positivos legítimos** (por ejemplo, una tarea `cron` administrativa aprobada y un *healthcheck* normal en `syslog`) para entrenar discriminación de ruido.
   - **Experto**: encadena escenarios multi-etapa (`A–E`) combinando identidad real (`G9`), persistencia y `/proc` (`G10`), manipulación controlada de logs verificable contra bóveda (`G11`), actividad TCP loopback (`G12`) y ruido legítimo.
5. **Qué ocurre internamente al preparar el escenario:**
   - `lab.sh` detiene cualquier contenedor previo con `engine/cleanup.sh`.
   - `engine/scenario_generator.sh` elige una cadena correlacionada del catálogo cerrado (`engine/catalog/01..12`), parametriza funciones Bash fijas y genera `runtime/staging/apply_scenario.sh`, `runtime/staging/report_context.json` y el manifiesto privado del host `runtime/last_manifest.json`.
   - `ai/narrator.py` redacta `runtime/staging/asignacion_revision.txt` en español e inglés y **termina su ejecución** liberando toda la memoria.
   - `lab.sh` crea el contenedor con `docker create` (sin `--rm` y sin pasar `LAB_AUDITOR_PASS` como variable de entorno ni argumento de proceso), aplica como piso mínimo `768m` RAM / `1024m` swap / `256` PIDs, genera un archivo temporal de credenciales con permisos `600`, copia los artefactos de arranque y autenticación mediante `docker cp`, elimina inmediatamente el temporal del host y ejecuta `docker start`, esperando a que `sshd` y la telemetría inicial queden listos (`/run/lab-ready`).
   - Dentro del contenedor, `docker/entrypoint.sh` lee la contraseña desde `/run/lab-auth/auditor.pass`, la aplica silenciosamente con `chpasswd`, elimina el archivo al instante, instala `authorized_keys` si procede, aplica el escenario, **borra `/run/lab-init` y `/run/lab-auth`**, arranca `syslog_sim.py`, `cron`, `sshd` y crea `/run/lab-ready`.
6. **Conectarse mediante SSH:** Desde la estación de análisis ejecuta `ssh auditor@IP_DEL_HOST -p 2222` (el puerto y la IP exacta aparecen en pantalla).
7. **Encontrar la asignación:** Abre `~/stock/asignacion_revision.txt`.
8. **Comenzar la investigación:** Usa tus herramientas Linux habituales desde la sesión SSH y guarda tus conclusiones en `~/notas_investigacion/`.
9. **Finalizar el laboratorio:** Al elegir `3. Salir.` en el menú, el contenedor **permanece encendido en segundo plano** para que puedas seguir investigando por SSH. Deténlo y elimínalo explícitamente cuando termines con:
   ```bash
   ./lab.sh --stop
   ```
10. **Limpiar recursos manualmente:**
    ```bash
    bash engine/cleanup.sh
    ```
    Esto elimina el contenedor y los archivos temporales de `runtime/staging/`, **conservando `runtime/ssh_keys/`** para evitar alertas de cambio de clave en tu estación cliente. Si deseas regenerar también las claves SSH del servidor:
    ```bash
    bash engine/cleanup.sh --purge-keys
    ```

**Uso sin menú (modo servidor / headless):**
```bash
./lab.sh --start medio           # Prepara e inicia el laboratorio (facil|medio|dificil|experto)
./lab.sh --start experto D       # Inicia dificultad experto con escenario narrativo D (auto|A|B|C|D|E)
./lab.sh --status                # Muestra IP, puerto, estado y consumo real de RAM (funciona sin lab.conf)
./lab.sh --stop                  # Detiene y limpia el contenedor (funciona sin lab.conf)
./lab.sh --help                  # Muestra la ayuda rápida de opciones (funciona sin lab.conf)
```

**Herramienta forense dentro del contenedor (`auditor`):**
```bash
lab-telemetry capabilities       # Capacidades reales del contenedor y modo activo (auditd vs FIM+/proc)
lab-telemetry identity           # Diff de passwd, shadow, group y sudoers (G9)
lab-telemetry fim                # Alertas FIM SHA-256, permisos, inodos y timestomping (G11)
lab-telemetry tampering          # Detección de manipulación de logs contra bóveda sellada (G11)
lab-telemetry processes          # Procesos activos y finalizados con PID/PPID/UID/EUID/exe/cwd (G10)
lab-telemetry network            # Sockets TCP/UDP LISTEN y ESTABLISHED mapeados a PID/UID (G12)
lab-telemetry events --sev high  # Eventos normalizados JSONL filtrables por usuario/PID/IP/severidad/procedencia
lab-telemetry correlate          # Pivotes de correlación cruzada (usuario, IP, PID, archivo)
```

---

## 5. Manual de investigación (Filosofía SOC L1)

Este laboratorio entrena **criterio técnico**, no memorización de comandos ni búsqueda de recompensas artificiales. No existen flags, contadores ni mensajes que te indiquen si "ganaste".

Aborda cada escenario siguiendo el ciclo de análisis de un **SOC L1**:

1. **Lectura del ticket y formulación de hipótesis**: analiza el memo de `~/stock/asignacion_revision.txt` (en español e inglés) para identificar qué síntomas reporta Operaciones.
2. **Inspección de procesos y red local**: comprueba qué procesos corren (`ps`, `pgrep`), desde qué rutas se ejecutan y qué puertos locales escuchan (`ss`, `lsof`). Contrasta lo legítimo (ej. el servicio interno en `127.0.0.1:8080`) con procesos anómalos.
3. **Revisión de servicios y tareas programadas**: usa `systemctl list-units --all`, `systemctl list-unit-files`, `systemctl status <unidad>`, `systemctl cat <unidad>` y revisa `/etc/cron.d/`.
4. **Análisis de registros**: correlaciona `journalctl -u <unidad>`, `journalctl -p warning`, `/var/log/auth.log`, `/var/log/cron.log` y `/var/log/syslog`.
5. **Auditoría de cuentas, privilegios, SUID y permisos**: verifica actividad de cuentas de sistema, drop-ins en `/etc/sudoers.d/`, binarios SUID fuera de catálogo, ACLs (`getfacl`), archivos ocultos y discrepancias temporales (`stat`).
6. **Diferenciación de falsos positivos**: especialmente en dificultad *Difícil*, valida si una tarea o registro corresponde a mantenimiento legítimo antes de clasificarlo como incidente.
7. **Documentación y contención**: redacta en `~/notas_investigacion/` qué ocurrió, las evidencias correlacionadas (IOCs locales), el posible mecanismo de persistencia y qué acciones de contención propondrías en un servidor real.

*(Si el operador en el host necesita verificar posteriormente qué cadena fue generada en la última sesión, puede consultar `runtime/last_manifest.json` en el host; ese archivo nunca existe dentro del contenedor).*

---

## 6. Arquitectura del proyecto

### Flujo general de ejecución

```mermaid
flowchart TD
    A[Operador en host Linux: ./lab.sh] --> B[Elegir dificultad: Fácil / Medio / Difícil / Experto]
    B --> C[engine/cleanup.sh limpia contenedor y staging previo]
    C --> D[engine/scenario_generator.sh selecciona cadena G5-G12 del catálogo]
    D --> E[Genera apply_scenario.sh + report_context.json + last_manifest.json]
    E --> F[ai/narrator.py evalúa RAM libre y CPU]
    F -->|Modo template o fallback seguro| G[ai/backends/template_backend.py]
    F -->|Opcional con RAM/CPU suficientes| H[llamacpp_backend / bitnet_backend]
    G --> I[Escribe asignacion_revision.txt ES/EN y finaliza proceso]
    H -->|Valida sin rutas ni comandos| I
    I --> J[IA apagada: 0 MB residentes]
    J --> K[docker create con --cap-drop=ALL y límites de RAM/CPU]
    K --> L[docker cp inyecta /run/lab-init y docker start]
    L --> M[entrypoint.sh aplica anomalías, borra /run/lab-init e inicia syslog_sim + cron + sshd]
    M --> N[Analista conecta por SSH: auditor@IP -p 2222]
```

### Estructura de directorios

| Ruta | Función |
| :--- | :--- |
| `lab.sh` | Lanzador principal para host Linux con menú interactivo en español y modo CLI (`--start`, `--stop`, `--status`). |
| `config/lab.conf.example` | Plantilla segura de configuración (copiar a `config/lab.conf`). Define red, límites Docker y opciones de redacción. |
| `docker/Dockerfile` | Imagen base `debian:bookworm-slim` con utilidades G5, usuario `auditor`, estructura base del servidor y ajustes PAM. |
| `docker/entrypoint.sh` | Inicializa claves SSH persistentes, lee y elimina el archivo temporal de credenciales (`chpasswd`), inicia el colector `/dev/log` (`syslog_sim.py`), servicios base legítimos, aplica el escenario y elimina `/run/lab-init` y `/run/lab-auth` antes de ejecutar `sshd`. |
| `docker/sshd_config` | Configuración endurecida de OpenSSH (`PermitRootLogin no`, `AllowUsers auditor`, `UseDNS no`, keepalives estables, sin reenvío de puertos ni X11). |
| `docker/shims/` | Implementaciones ligeras de solo lectura sin requerir `systemd` PID 1 ni `--privileged`: `systemctl` (`list-units`, `list-unit-files`, `status`, `is-active`, `is-enabled`, `get-default`, `cat`, `start/stop/restart` como root), `journalctl` (filtros `-u`, `-n`, `-r`, `-p` con prioridad real, `-b`/`-b -1`, `-k`, `--since`/`--until`, `_COMM=`), más `hostnamectl`, `timedatectl`, `last`, `lastb` y `dmesg` marcados como simulación de solo lectura. |
| `engine/scenario_generator.sh` | Correlacionador de incidentes según dificultad y generador del contexto sanitizado. |
| `engine/cleanup.sh` | Limpieza segura de contenedor y temporales sin usar `rm -rf` destructivo. |
| `engine/catalog/` | Catálogo cerrado de 12 categorías G5 (`01_procesos.sh` a `12_configuracion.sh`) con funciones Bash fijas y listas blancas. |
| `engine/modules/` | Módulos de conocimiento **G1–G12** (`g1..g3`, `g6..g8`, más `g9_identidad_auth`, `g10_persistencia_ejecucion`, `g11_telemetria_fim`, `g12_red_correlacion`). |
| `engine/telemetry/` | Pipeline de telemetría real (`capability_probe.py`, `identity_audit.py`, `proc_net_collector.py`, `fim_monitor.py`, `event_normalizer.py`, `correlator.py`, `run_pipeline.py`). |
| `setup_and_run.sh` | Preparación multi-distro del host Linux: detecta gestor de paquetes o herramientas instaladas, arranca docker, agrega al grupo docker, valida requisitos y ejecuta `./lab.sh`. |
| `docs/guia_investigacion_g1_g8.md` | Metodología SOC L1/DFIR para los módulos G1–G8: hipótesis, correlación, MITRE ATT&CK y contención. |
| `docs/guia_investigacion_g9_g12.md` | Guía de investigación G9–G12, uso de `lab-telemetry`, procedencia de eventos y escenarios `A–E`. |
| `tests/test_lab_telemetry.py` | Suite automatizada de pruebas reales de telemetría, FIM, sockets loopback, correlación y regresión. |
| `ai/` | Orquestador `narrator.py` y plantillas `templates_bilingual.json`. |
| `ai/backends/` | Backends desacoplados: `template_backend.py` (por defecto/respaldo), `llamacpp_backend.py` (experimental) y `bitnet_backend.py` (experimental). |
| `docs/arquitectura_y_modulos.md` | Contrato modular y documentación de capacidades/limitaciones G1–G12. |
| `runtime/` | Directorio local excluido de Git (`ssh_keys/`, `staging/`, `last_manifest.json`). |

---

## 7. Inteligencia artificial opcional

- **Función estricta**: redactar la asignación de trabajo (`asignacion_revision.txt`) en español e inglés a partir de un resumen abstracto (`report_context.json`).
- **Cuándo se ejecuta y por qué se apaga**: corre únicamente en el host Linux antes de levantar Docker. Tanto `llamacpp_backend.py` como `bitnet_backend.py` finalizan el subproceso en un bloque `finally` con `kill()` si es necesario antes de abrir SSH, garantizando **0 MB de consumo de IA durante la investigación**.
- **Prohibición de comandos**: ningún modelo recibe permisos ni canal para ejecutar código. Además, `is_safe_report()` en `ai/narrator.py` rechaza cualquier respuesta que contenga rutas (`/etc/`, `/var/`, `/opt/`, `/dev/shm`), comandos (`systemctl`, `journalctl`, `sudo`, `chmod`, `find /`, `ss -`, `rm -`) o formatos CTF.
- **Respaldo automático garantizado**: si `AI_ENGINE="template"`, si no existe binario/modelo local, si `MemAvailable` en `/proc/meminfo` es inferior al umbral, si falta `AVX2`/`NEON` (BitNet) o si vence `AI_TIMEOUT_SEC` (45s por defecto), el sistema cambia automáticamente a `template_backend.py` y el laboratorio arranca sin interrupciones.

---

## 8. Seguridad

- **Contenedor sin `--privileged`**: se ejecuta con `--cap-drop=ALL` y únicamente las capacidades requeridas por `sshd`, `cron`, `su` y gestión de permisos (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`, `SYS_CHROOT`, `AUDIT_WRITE`, `KILL`).
- **Acotación de recursos**: memoria (`768m`), swap (`1024m`), CPU (`1.0`) y procesos (`256` PIDs) limitados por defecto para evitar agotamiento de RAM en equipos con 4 GB sin provocar cierres por OOM.
- **Acceso SSH controlado y protección de credenciales**: enlazado por defecto a la IP LAN detectada (no `0.0.0.0`), restringido a `AllowUsers auditor` (usuario fijo en G5), con `PermitRootLogin no` y túneles/forwarding deshabilitados. La contraseña de `auditor` se transfiere mediante archivo efímero (`0600`) copiado antes de `docker start` y eliminado de inmediato, evitando exponerla en variables de entorno o en `docker inspect`.
- **Anomalías seguras y reversibles**: no se usa `rm -rf`, no se modifican `/etc/passwd`, `/etc/shadow` ni `PATH`, los drop-ins en `/etc/sudoers.d/` se validan con `visudo -cf`, y los listeners locales escuchan únicamente en `127.0.0.1`.
- **Limitación importante**: es una herramienta de entrenamiento local. No expongas el puerto SSH del laboratorio a Internet ni ejecutes el proyecto en servidores de producción.

---

## 9. Solución de problemas

| Problema | Causa probable | Solución real según el proyecto |
| :--- | :--- | :--- |
| **Docker no inicia o `permission denied`** | El servicio `docker` está detenido o tu usuario no pertenece al grupo `docker`. | Ejecuta `sudo systemctl enable --now docker` y `sudo usermod -aG docker "$USER"` (luego reinicia sesión). |
| **Permiso denegado al ejecutar `./lab.sh`** | Falta el bit de ejecución tras clonar el repositorio. | Ejecuta `chmod +x lab.sh setup_and_run.sh engine/*.sh engine/catalog/*.sh engine/modules/*/inject.sh engine/modules/g3_filesystem/host/*.sh docker/entrypoint.sh docker/shims/* ai/narrator.py`. |
| **Error al construir la imagen Docker** | Sin conectividad temporal durante el build de la imagen base. | Verifica acceso a Internet **solo durante el `docker build` inicial** y reintenta con `docker build --no-cache -t linux-incident-lab:g5 -f docker/Dockerfile .`. |
| **No se puede conectar por SSH / `Connection timed out`** | Firewall (`ufw`, `firewalld`, `nftables`) bloqueando el puerto configurado (`2222`) o IP incorrecta. | En el host revisa las reglas del firewall y permite el puerto desde tu estación analista; verifica IP con `./lab.sh --status`. |
| **`Connection refused` en puerto SSH** | El contenedor está detenido o `sshd` falló al arrancar. | Comprueba con `./lab.sh --status` y revisa `docker logs linux-incident-lab`. |
| **Error de autenticación SSH** | Contraseña incorrecta, solo espacios o `LAB_SSH_KEY_ONLY="true"` sin archivo `.pub` válido. | Revisa `LAB_AUDITOR_PASS`, verifica que `LAB_AUTHORIZED_KEY_FILE` apunte a una clave pública `.pub` legible y reinicia el escenario con `./lab.sh --start facil`. |
| **Alerta `REMOTE HOST IDENTIFICATION HAS CHANGED`** | Se regeneraron las claves del contenedor (ej. tras usar `--purge-keys`). | En tu estación cliente ejecuta `ssh-keygen -R "[IP_DEL_HOST]:2222"` y vuelve a conectar. |
| **El puerto ya está ocupado** | Otro servicio o instancia previa usa el puerto `2222`. | Ejecuta `./lab.sh --stop` o cambia `LAB_SSH_PORT` (ej. `"2223"`) en `config/lab.conf`. |
| **No se detecta correctamente la IP LAN** | Equipo sin ruta por defecto (`ip route get 1.1.1.1`) o múltiples interfaces virtuales. | Define manualmente `LAB_SSH_BIND_IP="192.168.X.Y"` en `config/lab.conf` con tu IP LAN real (`ip -4 addr`). |
| **No hay suficiente RAM para IA** | `MemAvailable` en `/proc/meminfo` está por debajo de `AI_MIN_FREE_RAM_MB` (1500 MB) o `AI_BITNET_MIN_FREE_RAM_MB` (2000 MB). | Comportamiento esperado: `ai/narrator.py` pasa automáticamente a `template`. Cierra aplicaciones pesadas o usa `AI_ENGINE="template"`. |
| **Falla el motor de IA (`llamacpp` / `bitnet`)** | Binario o modelo no instalado en la ruta de `config/lab.conf`, falta `AVX2`, timeout (> 45s) o salida rechazada por filtro de seguridad. | El orquestador aplica respaldo automático a `template_backend.py` sin detener el laboratorio. Verifica rutas en `config/lab.conf` si deseas probar un modelo local. |

---

## 10. Verificación y pruebas automatizadas

Para validar sintaxis, colectores de telemetría G9–G12, FIM, detección de log tampering, normalización y regresión de escenarios:

```bash
python3 -B -m py_compile engine/telemetry/*.py ai/*.py ai/backends/*.py
python3 -B tests/test_lab_telemetry.py
```

Consulta [`docs/arquitectura_y_modulos.md`](docs/arquitectura_y_modulos.md) para ver qué comprobaciones dependen de ejecutar el contenedor Docker en un host real (como autenticación OpenSSH real en puerto 22, `useradd`/`chpasswd` dentro del contenedor o `auditd` con `CAP_AUDIT_CONTROL`).

---

## 11. Licencia

Este proyecto se distribuye bajo la **Licencia MIT**. Consulta el archivo [`LICENSE`](LICENSE) para conocer los términos completos.
