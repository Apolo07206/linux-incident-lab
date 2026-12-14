# Arquitectura Modular y Plano de Telemetría (G1–G12)

Este documento describe la arquitectura actual de **linux-incident-lab**, integrando el núcleo original (**G5** y **G1–G8**) con los módulos avanzados de investigación y telemetría (**G9, G10, G11 y G12**), manteniendo intactos los requisitos de aislamiento sin `--privileged` y bajo consumo de RAM.

---

## 1. Estado actual del proyecto

| Componente | Estado | Descripción |
| :--- | :--- | :--- |
| Núcleo Docker + SSH + shims (`docker/`) | **Implementado** | Contenedor `debian:bookworm-slim` sin `--privileged`, OpenSSH restringido a `auditor`, colector `/dev/log` (`syslog_sim.py`), shims (`systemctl`, `journalctl`, `hostnamectl`, `timedatectl`, `last`, `lastb`, `dmesg`) y CLI forense `lab-telemetry`. |
| Catálogo G5 y motor de escenarios (`engine/`) | **Implementado** | 12 categorías seguras y reversibles (`01..12.sh`), 4 dificultades (`facil`, `medio`, `dificil`, `experto`) y 5 historias narrativas (`A..E`), más falsos positivos controlados. |
| Módulos G1–G8 (`engine/modules/g1..g8`) | **Implementado** | Kernel/syscalls (`/proc`), configuración, filesystem/montajes, paquetes (`dpkg -V`), logs (`journal-sim`) y arranque (`journalctl -b -1`). |
| Módulos G9–G12 (`engine/modules/g9..g12`) | **Implementado** | Identidad y OpenSSH real en `127.0.0.1` (G9), persistencia y telemetría `/proc` (G10), capacidades reales, FIM SHA-256 y bóveda anti-tampering (G11), pares TCP loopback y correlación (G12). |
| Pipeline de telemetría (`engine/telemetry/`) | **Implementado** | Sonda de capacidades (`capability_probe.py`), auditoría de identidad (`identity_audit.py`), colector `/proc` + `/proc/net` (`proc_net_collector.py`), FIM + bóveda (`fim_monitor.py`), normalizador JSONL (`event_normalizer.py`) y correlador (`correlator.py`). |
| Consola web opcional (`server.ts` + `src/`) | **Implementado** | Simulador interactivo con selección de dificultad/storyline/módulos, pestaña **Telemetría y correlación**, filtros multi-criterio y terminal simulada con `lab-telemetry`. |
| Pruebas automatizadas (`tests/test_lab_telemetry.py`) | **Implementado** | Validación unitaria e integración de `capability_probe`, `identity_audit`, `/proc` y sockets loopback reales, FIM/tampering, normalización, correlación y regresión de `scenario_generator.sh`. |

---

## 2. Separación de planos

1. **Plano de control (`lab.sh` + `config/lab.conf`)**: se ejecuta exclusivamente en el host. Gestiona IP LAN, límites de recursos, módulos activos (`LAB_ACTIVE_MODULES`), dificultad (`facil..experto`), storyline (`auto|A|B|C|D|E`), compilación de imagen e inyección previa al arranque.
2. **Plano de generación (`engine/`)**: catálogo cerrado de funciones Bash fijas (`engine/catalog/01..12.sh`) más módulos `g1..g12` (`engine/modules/*/inject.sh`) con parámetros validados por lista blanca. Genera `runtime/staging/apply_scenario.sh`, `report_context.json` (sin soluciones) y `runtime/last_manifest.json` (privado en host).
3. **Plano de telemetría real (`engine/telemetry/`)**:
   - **`pre-scenario`** (antes de `apply_scenario.sh`): sondea capacidades reales del kernel/contenedor, intenta cargar `audit_rules.conf` si hay `CAP_AUDIT_CONTROL`, y captura baselines de identidad, FIM SHA-256 y `/proc`.
   - **`post-scenario`** (después de inyectar el escenario y ejecutar la actividad SSH post-boot): compara identidad, FIM, procesos iniciados/finalizados, sockets `/proc/net`, verifica la bóveda sellada anti-tampering (`/var/lib/lab-telemetry/vault`, protegida `0700` para `root`), normaliza todo en `events.jsonl` y construye `correlation_report.json`.
4. **Plano de investigación (`docker/`)**: entorno aislado donde el analista `auditor` accede por SSH sin visibilidad del generador ni del manifiesto (`runtime/last_manifest.json`). Puede inspeccionar logs y usar `lab-telemetry` para consultar hechos observados.
5. **Plano de host (`engine/modules/*/host/`)**: prácticas que requieren el host (montaje de evidencia en G3, inspección de arranque real en G8).

---

## 3. Procedencia de eventos (real vs. sintético)

Cada evento normalizado en `/var/lib/lab-telemetry/events.jsonl` incluye obligatoriamente el campo `provenance`:

- `real_execution`: procesos vivos o finalizados leídos desde `/proc/<PID>` (`PID`, `PPID`, `UID`, `EUID`, `exe`, `cmdline`, `cwd`, `started_at`, `ended_at`) y sockets reales en `/proc/net/{tcp,udp}`.
- `real_telemetry`: eventos generados por demonios o monitores reales (`sshd` en `127.0.0.1`, PAM, `useradd`/`usermod`/`sudo`, diff de identidad G9, alertas FIM SHA-256 y discrepancias contra la bóveda sellada G11).
- `synthetic_event`: eventos inyectados sintéticamente en bitácoras para simular atacantes externos que no pueden conectarse realmente desde fuera de la red aislada (p. ej. ráfagas SSH desde `192.168.56.77` o `10.10.42.88` con huellas `[SYNTH]`/`MockFingerprint`).
- `planted_evidence`: artefactos estáticos de demostración (ej. archivos de muestra en catálogo G5/G6).

---

## 4. Limitaciones honestas y capacidades Docker (G9–G12)

| Capacidad / Herramienta | Comportamiento por defecto (`--cap-drop=ALL`) | Requisito para modo kernel completo | Mitigación real implementada |
| :--- | :--- | :--- | :--- |
| **`auditd` / `auditctl`** | No puede registrar reglas en el kernel sin `CAP_AUDIT_CONTROL` (`Operation not permitted`). | `--cap-add=AUDIT_CONTROL` (host con soporte kernel audit). | `capability_probe.py` reporta `telemetry_mode: container_restricted_fim_proc` y activa FIM SHA-256 + `stat` + diff `/proc` + bóveda sellada. |
| **`tcpdump`** | No puede capturar paquetes crudos sin `CAP_NET_RAW`. | `--cap-add=NET_RAW`. | `proc_net_collector.py` y `ss -tulnap` inspeccionan `/proc/net/{tcp,udp}` y mapean inodos a `PID`/`UID`. |
| **`nftables` (`nft`)** | Sin acceso Netlink a tablas del kernel sin `CAP_NET_ADMIN`. | `--cap-add=NET_ADMIN`. | Reportado explícitamente en `capabilities.json` sin simular reglas inexistentes. |
| **`strace`** | Trazado de procesos ajenos bloqueado sin `CAP_SYS_PTRACE`. | `--cap-add=SYS_PTRACE`. | Inspección de procesos mediante `/proc/<PID>/*` y `proc_diff.json`. |
| **Systemd / Kernel host** | El contenedor no corre `systemd` PID 1 ni posee `/boot` propio. | VM completa. | Shims de solo lectura y scripts auxiliares en `host/`. |

---

## 5. Estructura de módulos G1–G12

```text
linux-incident-lab/
├── engine/
│   ├── catalog/                        # Catálogo cerrado G5 (01..12.sh)
│   ├── modules/
│   │   ├── g1_kernel/                  # G1 · Kernel y /proc
│   │   ├── g2_config_sistema/          # G2 · Configuración y shims
│   │   ├── g3_filesystem/              # G3 · FHS y montaje ro,loop en host
│   │   ├── g6_paquetes/                # G6 · Integridad dpkg -V y APT
│   │   ├── g7_logs/                    # G7 · Logs, journal-sim, last/lastb
│   │   ├── g8_arranque/                # G8 · Arranque previo y failed-svc
│   │   ├── g9_identidad_auth/          # G9 · Cuentas reales, sudoers, OpenSSH 127.0.0.1
│   │   ├── g10_persistencia_ejecucion/ # G10 · Persistencia, claves SSH y workers
│   │   ├── g11_telemetria_fim/         # G11 · Capacidades, FIM y bóveda anti-tampering
│   │   └── g12_red_correlacion/        # G12 · Pares TCP loopback y correlación
│   └── telemetry/
│       ├── audit_rules.conf            # Reglas auditd enfocadas (si CAP_AUDIT_CONTROL)
│       ├── capability_probe.py         # Sonda honesta CapEff / auditd / inotify / red
│       ├── identity_audit.py           # Snapshot + diff passwd/shadow/group/sudoers + auth
│       ├── proc_net_collector.py       # /proc + árbol PPID + /proc/net/{tcp,udp} -> PID
│       ├── fim_monitor.py              # FIM SHA-256/stat + bóveda sellada anti-tampering
│       ├── event_normalizer.py         # Normalización JSONL con procedencia explícita
│       ├── correlator.py               # Pivotes usuario, IP, PID, archivo
│       └── run_pipeline.py             # Orquestador pre-scenario / post-scenario
└── tests/
    └── test_lab_telemetry.py           # Suite de verificación funcional y de regresión
```
