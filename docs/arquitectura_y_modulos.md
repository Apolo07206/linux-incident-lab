# Arquitectura Modular y Progresión Futura (G1–G8 -> G9+)

Este documento describe la separación de planos del núcleo actual (**G5**) y los módulos de conocimiento (**G1, G2, G3, G6, G7, G8**), y el contrato para incorporar módulos futuros sin inflar los requisitos de RAM (4 GB) ni romper el aislamiento.

---

## 1. Estado actual del proyecto

| Componente | Estado | Descripción |
| :--- | :--- | :--- |
| Núcleo Docker + SSH + shims (`docker/`) | **Implementado** | Contenedor `debian:bookworm-slim` sin `--privileged`, OpenSSH restringido a `auditor`, colector `/dev/log` (`syslog_sim.py`) y shims de solo lectura de `systemctl`, `journalctl`, `hostnamectl`, `timedatectl`, `last`, `lastb` y `dmesg`. |
| Catálogo G5 y correlador (`engine/`) | **Implementado** | 12 categorías seguras y reversibles, 3 niveles de dificultad y falsos positivos en nivel Difícil. |
| Módulos de conocimiento (`engine/modules/`) | **Implementado** | Inyecciones de solo lectura / simulación honesta para G1 (kernel/syscalls), G2 (configuración), G3 (filesystem/montajes), G6 (paquetes/repositorios), G7 (logs) y G8 (arranque), con fichas de referencia del analista y auxiliares de host. |
| Guía metodológica (`docs/guia_investigacion_g1_g8.md`) | **Implementado** | Ciclo SOC L1/DFIR, mapeo conceptual MITRE ATT&CK, limitaciones honestas y plantilla de documentación. |
| Redactor determinista (`ai/backends/template_backend.py`) | **Implementado** | Plantillas combinatorias bilingües (ES/EN), < 15 MB RAM, sin conexión. |
| Adaptadores IA locales (`llamacpp_backend.py`, `bitnet_backend.py`) | **Experimental** | Integración de proceso efímero con verificación de RAM y CPU (`AVX2`/`NEON`), pendiente de pruebas con pesos GGUF reales en Lubuntu 4 GB. |
| Módulos G9+ (`modules/`) | **Previsto (futuro)** | Extensiones progresivas aún no implementadas ni instaladas. |

---

## 2. Separación de planos (G5 + módulos G1–G8)

1. **Plano de control (`lab.sh` + `config/lab.conf`)**: se ejecuta exclusivamente en el host Lubuntu. Gestiona IP LAN, límites de recursos, módulos activos (`LAB_ACTIVE_MODULES`), imagen de evidencia (`LAB_EVIDENCE_HOST_DIR`), compilación de imagen e inyección previa al arranque.
2. **Plano de generación (`engine/`)**: catálogo cerrado de funciones Bash fijas con parámetros validados por lista blanca (G5) más módulos de conocimiento (`engine/modules/*/inject.sh`) que añaden inyecciones de solo lectura / simulación honesta.
3. **Plano de redacción (`ai/`)**: consume únicamente metadatos abstractos (`runtime/staging/report_context.json`), genera `asignacion_revision.txt` y libera memoria antes de crear el contenedor.
4. **Plano de investigación (`docker/`)**: entorno aislado donde el analista `auditor` accede por SSH sin visibilidad del generador ni del manifiesto (`runtime/last_manifest.json`).
5. **Plano de host (`engine/modules/*/host/`)**: prácticas que requieren el host Lubuntu (montaje de evidencia en G3, inspección de arranque real en G8). Nunca se ejecutan dentro del contenedor.

---

## 3. Cobertura G1–G8 y limitaciones honestas

| Módulo | Cobertura | Implementación | Limitación honesta |
| :--- | :--- | :--- | :--- |
| G1 kernel/modos/syscalls | Alta | Proceso de referencia + ficha `/proc`; lectura de `/proc/<PID>/{cmdline,status,syscall,fd}` | `strace` no instalado; trazar procesos ajenos exige `CAP_SYS_PTRACE` (no concedido, sin `--privileged`). Kernel compartido con el host. |
| G2 configuración del sistema | Alta | Shims `hostnamectl`/`timedatectl` (solo lectura), `/etc/os-release`, `/etc/timezone`, fuentes APT | Sin systemd como PID 1: shims simulados; sin red ni caché APT completa: `apt list --upgradable` sin candidatos. |
| G3 filesystem/montajes | Alta | `df -hT`, `lsblk -f`, `findmnt`; punto `/mnt/evidencia` de solo lectura | Montaje `ro,loop,noexec,nodev,nosuid` requiere root en el **host** (`host/mount_evidence_image.sh`); `lsblk` mínimo dentro del contenedor. |
| G4 usuarios/grupos/permisos | Alta | Ya cubierto por catálogo G5 (03/07/08/09) + guía MITRE | Sin ejecución ofensiva (GTFOBins solo contrastado conceptualmente). |
| G5 procesos/servicios/systemd | Alta | Ya cubierto por catálogo G5 (01/02/06/11) + shim `systemctl` (añadido `get-default`) | Shim sin systemd real; `list-timers` no implementado (cron revisado por archivos). |
| G6 paquetes/repositorios | Alta | Demo aislada `dpkg -V`/`dpkg --audit` (paquete de laboratorio alterado), fuente `.invalid` sin `Signed-By` | Sin red: `apt policy` limitado; sin `gnupg`/`gpgv` para verificación de firmas reales (solo lectura conceptual). |
| G7 logs | Alta | Shims `last`/`lastb`/`dmesg` (simulados), `journalctl` con `-b`, `-p`, `-u`, `--since/--until`, `_COMM=` | `last`/`lastb`/`dmesg` reconstruidos desde `auth.log`/journal simulado (sin wtmp/btmp reales ni `/dev/kmsg`). |
| G8 arranque | Alta | `journalctl -b`/`-b -1` (arranque previo simulado), `systemctl get-default`, guía host de arranque real | Contenedor sin `/boot`, GRUB ni initrd propios (kernel del host); flujo firmware→bootloader→initramfs solo en host. |

---

## 4. Contrato de extensión hacia G9+

```text
linux-incident-lab/
├── engine/catalog/          # Módulo G5 (01..12) [Implementado]
├── engine/modules/          # Módulos de conocimiento G1–G8 [Implementado]
│   ├── g1_kernel/
│   ├── g2_config_sistema/
│   ├── g3_filesystem/
│   │   └── host/           # Auxiliares de host (montaje de evidencia)
│   ├── g6_paquetes/
│   ├── g7_logs/
│   └── g8_arranque/
│       └── host/           # Guía de arranque real en el host
└── modules/                 # Reservado para extensiones futuras G9+ [Previsto]
    ├── g9_traffic/          # Capturas PCAP simuladas y análisis básico de flujos
    ├── g10_windows_evtx/    # Artefactos EVTX y registros Sysmon offline
    ├── g11_ad_forensics/    # Bitácoras simuladas de autenticación Kerberos/LDAP
    ├── g12_dfir/            # Líneas de tiempo, hashes e integridad de artefactos
    └── g13_soc_automation/  # Playbooks de respuesta y detección basada en reglas
```

### Reglas para futuras etapas
- **Perfil modular en configuración**: `LAB_ACTIVE_MODULES` en `config/lab.conf` selecciona los módulos de conocimiento sin alterar el catálogo G5.
- **Módulos nuevos**: cada módulo bajo `engine/modules/<nombre>/` define `inject.sh` con una función `emit_<nombre>` que emite un chunk Bash de inyección (o de solo lectura) validado por lista blanca; se añade a `LAB_ACTIVE_MODULES` y el generador lo inyecta automáticamente.
- **Auxiliares de host**: si la técnica requiere privilegios que el contenedor no tiene, vive en `<modulo>/host/` y se ejecuta en Lubuntu (documentado como limitación honesta).
- **Imágenes perfiladas**: herramientas de etapas posteriores (como análisis de PCAP o parsing EVTX) vivirán en imágenes derivadas opcionales (`Dockerfile.g9`, etc.) para mantener ligero el entorno.
- **Esquema de reporte estable**: cualquier módulo nuevo emite el mismo formato abstracto en `report_context.json`, reutilizando `ai/narrator.py` sin modificaciones.
