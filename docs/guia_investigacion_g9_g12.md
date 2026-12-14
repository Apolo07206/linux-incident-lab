# Guía de Investigación SOC / DFIR: Módulos G9–G12 y Telemetría Normalizada

Esta guía complementa [`guia_investigacion_g1_g8.md`](guia_investigacion_g1_g8.md) cubriendo las capacidades añadidas en **G9 (Identidad y Autenticación)**, **G10 (Persistencia y Ejecución)**, **G11 (Telemetría del Sistema, FIM y Log Tampering)** y **G12 (Red Aislada y Correlación)**, así como los escenarios narrativos **A–E** y la dificultad **Experto**.

---

## 1. Flujo recomendado de investigación (G9 -> G10 -> G11 -> G12)

1. **Verificar capacidades reales del entorno antes de asumir fuentes:**
   ```bash
   lab-telemetry capabilities
   ```
   Comprueba el campo `telemetry_mode`:
   - `auditd_plus_fim`: el contenedor dispone de `CAP_AUDIT_CONTROL` y reglas `/etc/audit/rules.d/lab-g11.rules`.
   - `container_restricted_fim_proc`: modo estándar aislado (`--cap-drop=ALL`). No hay trazas kernel de `auditd` ni captura `tcpdump`; las fuentes autoritativas son **FIM SHA-256/stat**, **snapshots de `/proc` y `/proc/net`**, **diff de identidad** y **bitácoras en `/var/log/`**.

2. **Revisar la orden de trabajo y el contexto del incidente:**
   ```bash
   cat ~/stock/asignacion_revision.txt
   ```

3. **Inspeccionar correlación inicial y pivotes (sin spoilers):**
   ```bash
   lab-telemetry correlate
   lab-telemetry events --sev high
   lab-telemetry events --sev critical
   ```
   Filtra eventos por usuario, PID, IP, categoría o procedencia:
   ```bash
   lab-telemetry events --user svc_ops
   lab-telemetry events --ip 127.0.0.1
   lab-telemetry events --prov real_execution
   ```

4. **Auditoría de identidad, privilegios y SSH (G9):**
   - Revisar cambios detectados contra baseline: `lab-telemetry identity`
   - Contrastar cuentas y grupos: `cat /etc/passwd`, `cat /etc/group`, `ls -la /etc/sudoers.d/`
   - Analizar autenticaciones reales (`127.0.0.1`) y sintéticas en `/var/log/auth.log`, `last`, `lastb` y `journalctl -u ssh`.
   - Recuerda que `auditor` no puede leer `/etc/shadow` ni `/etc/gshadow` directamente; los cambios de contraseña o bloqueo detectados por el colector privilegiado durante el arranque figuran en `identity_diff.json`.

5. **Persistencia y ejecución de procesos (G10):**
   - Consultar procesos activos y procesos efímeros finalizados: `lab-telemetry processes`
   - Revisar jerarquía y metadatos reales: `ps -ef`, `pstree`
   - Revisar superficies de persistencia: `/etc/cron.d/`, `/etc/systemd/system/`, `~/.ssh/authorized_keys`, `/var/tmp/`, `/dev/shm/`.

6. **Integridad de archivos y detección de manipulación de logs (G11):**
   - Alertas FIM (SHA-256, permisos, propietario, reemplazo de inodo, `mtime << ctime`):
     ```bash
     lab-telemetry fim
     stat /var/log/auth.log
     sha256sum /etc/passwd /etc/sudoers.d/*
     ```
   - Evidencia contra bóveda sellada externa (detecta borrado de líneas, truncamiento de logs o cambio de permisos):
     ```bash
     lab-telemetry tampering
     ```

7. **Red local y correlación cruzada (G12):**
   - Consultar sockets `LISTEN` y `ESTABLISHED` mapeados a `PID`/`UID`:
     ```bash
     lab-telemetry network
     ss -tulnap
     ip addr
     ```
   - Cruza `PID` del socket -> comando en `/proc` (`lab-telemetry processes`) -> cuenta propietaria (`G9`) -> origen de persistencia (`G10`) -> alteraciones FIM/tampering (`G11`).

---

## 2. Escenarios narrativos disponibles (`A–E`)

| Escenario | Temática principal | Módulos protagonistas |
| :--- | :--- | :--- |
| **A** | Compromiso de cuenta: ráfaga SSH real en `127.0.0.1`, creación de cuenta auxiliar `svc_ops`, regla `sudoers`, clave SSH y proceso persistente en `/var/tmp`. | G9 + G10 + G5 |
| **B** | Persistencia por servicio: unidad `systemd` fuera de catálogo, proceso en memoria temporal y par TCP real `LISTEN`/`ESTABLISHED` en loopback. | G10 + G12 + G5 |
| **C** | Abuso de privilegios: alteración de shell/HOME/bloqueo en `maint_sync`, drop-in `sudoers`, ACL permisiva en respaldos y redirección local en `/etc/hosts`. | G9 + G3 + G5 |
| **D** | Manipulación de evidencias (T1070): cuenta `svc_ops` + cron encubierta seguida de eliminación de líneas en `/var/log/auth.log`, truncamiento de `/var/log/cron.log` y/o timestomping verificables contra la bóveda sellada. | G9 + G11 + G5 |
| **E** | Falso positivo administrativo legítimo: mantenimiento documentado (`CHG-2026-041` / `CHG-2026-118`), cuenta bloqueada con `nologin`, cron oficial y healthcheck HTTP `127.0.0.1:8080`. | G9 + G12 + criterio SOC |

---

## 3. Cómo crear o extender escenarios propios

1. Añade o reutiliza helpers en `engine/modules/g9..g12/inject.sh` o `engine/catalog/01..12.sh` manteniendo validación estricta por lista blanca (`case "$var" in ...`).
2. Define una nueva función `emit_storyline_<ID>()` en `engine/scenario_generator.sh` usando `add_anomaly` o `add_raw_stage`.
3. Mantén `report_context.json` libre de rutas y soluciones; registra los hallazgos internos únicamente en `runtime/last_manifest.json`.
4. Ejecuta las pruebas de regresión con:
   ```bash
   python3 -B tests/test_lab_telemetry.py
   ```
