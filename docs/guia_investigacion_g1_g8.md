# Guía de investigación SOC L1 / DFIR - Módulos G1 a G8

Esta guía define el **criterio de análisis** para los módulos de conocimiento del laboratorio (G1 kernel/syscalls, G2 configuración del sistema, G3 filesystem/montajes, G4 usuarios y permisos, G5 procesos/servicios/systemd, G6 paquetes/repositorios, G7 logs, G8 arranque). **No contiene flags, puntuaciones ni comandos-respuesta**: entrena la formulación de hipótesis, la lectura de respuestas/logs, la correlación de evidencias, la diferenciación entre actividad legítima y sospechosa, y la documentación con medidas de contención.

---

## 1. Ciclo de análisis aplicable a todos los módulos

1. **Leer la orden de trabajo** (`~/stock/asignacion_revision.txt`): identificar el síntoma reportado por Operaciones.
2. **Formular hipótesis** antes de ejecutar cualquier comando: qué habría que observar si la hipótesis es verdadera o falsa.
3. **Inspeccionar evidencia** en el módulo correspondiente (registros, procesos, permisos, configuración, paquetes, arranque).
4. **Correlacionar**: cruzar marcas de tiempo, identidades, IPs y artefactos entre fuentes distintas (bitácoras, procesos, archivos).
5. **Diferenciar**: separar ruido legítimo (mantenimiento, healthchecks, cuentas técnicas sin uso interactivo normal) de actividad no autorizada.
6. **Documentar** en `~/notas_investigacion/`: qué ocurrió, evidencias (IOCs locales), mecanismo de persistencia y contención propuesta.
7. **Proponer contención**: aislar, revocar credenciales, retirar persistencia, restaurar desde copias de conocidas; siempre como propuesta, sin ejecutar acciones destructivas en el entorno de entrenamiento.

---

## 2. Mapa conceptual MITRE ATT&CK (defensivo)

| Módulo | Técnicas relevantes | Qué entrenar (enfoque defensivo) |
| :--- | :--- | :--- |
| **G1** kernel/modos/syscalls | T1059.003 (Unix shell), T1059.004 (Unix shell scripting) | Distinguir actividad esperada del kernel/syscalls de procesos de usuario inesperados; inspección por `/proc` sin trazas reales (limitación honesta del entorno). |
| **G2** configuración del sistema | T1114.002 (email collection: menos aplicable), T1562.001 (impair defenses: ajustes de configuración) | Detectar cambios no autorizados en repositorios, husos horarios y configuración de tiempo (impacto en correlación de logs). |
| **G3** filesystem/montajes | T1083 (File and directory discovery), T1006 (Path traversal conceptual) | Revisar montajes, permisos de evidencia y uso de almacenamiento volátil; validar opciones `ro,loop,noexec,nodev,nosuid`. |
| **G4** usuarios/permisos | T1548.001 (Setuid and Setgid), T1136 (Create account) | Auditoría de cuentas UID 0, SUID/SGID, ACL, `sudo`/`NOPASSWD`, contraste conceptual con GTFOBins. |
| **G5** procesos/servicios/systemd | T1543.002 (Create or modify system process: service), T1053.006 (Systemd timers), T1053.003 (Cron) | Detectar unidades/tareas nuevas o anómalas, procesos fuera de rutas estándar, sockets locales no documentados. |
| **G6** paquetes/repositorios | T1195.002 (Supply chain: compromised software), T1562.001 | Revisar fuentes no autorizadas, firmas `Signed-By`, integridad vía `dpkg -V`/`dpkg --audit`, historial APT. |
| **G7** logs | T1110 (Brute force), T1070 (Indicator removal: log manipulation), T1070.001 (Clear Windows event logs — análogo en Unix: borrado/truncado) | Analizar fallos de autenticación, IPs origen, ausencias o saltos temporales en bitácoras; diferenciar `journald` (estructurado) de `syslog` (texto). |
| **G8** arranque | T1542.001 (Pre-OS boot: Systemd/GRUB conceptual) | Revisar arranques previos, unidades fallidas, parámetros de arranque y flujo firmware → bootloader → kernel → init/systemd. |

> **Nota:** el mapeo es conceptual para entrenar criterio; el laboratorio no ejecuta técnicas ofensivas ni malware real.

---

## 3. Limitaciones honestas del entorno (no se simulan capacidades que no existen)

- **`strace` / trazas reales**: no instalado; trazar procesos ajenos requeriría `CAP_SYS_PTRACE`, prohibido por política (sin `--privileged`). Se inspecciona por lectura de `/proc` y registros.
- **`hostnamectl` / `timedatectl`**: son **simulaciones de solo lectura** (no hay systemd como PID 1). Leen `/etc/hostname`, `/etc/os-release`, `/etc/timezone` y `date`.
- **Montaje de evidencia en contenedor**: no posible sin privilegios; se monta en el **host** con `engine/modules/g3_filesystem/host/mount_evidence_image.sh` (ro,loop,noexec,nodev,nosuid) y se expone al contenedor solo lectura.
- **`/boot`, GRUB, initramfs**: el contenedor comparte el kernel del host y no los posee; la práctica real de arranque se hace en el host (guía `engine/modules/g8_arranque/host/guia_arranque_host.md`).
- **`last`/`lastb`/`dmesg`**: **simulaciones de solo lectura** reconstruidas desde `/var/log/auth.log` y el registro de arranque simulado (el contenedor no mantiene wtmp/btmp reales ni acceso a `/dev/kmsg`).
- **Red**: sin conectividad en el contenedor; sin tráfico de ataque real ni malware. Los listeners locales son inofensivos y solo escuchan en `127.0.0.1`.

---

## 4. Medidas de contención a proponer (nunca ejecutar destructivamente aquí)

- Aislar el nodo (corte de acceso de red controlado, no bloquear SSH del analista).
- Revocar credenciales/clave SSH sospechosas y rotar contraseñas.
- Retirar persistencia identificada (unidades, tareas, binarios SUID, reglas `sudo`) verificando antes con `visudo -c` / validación de sintaxis.
- Conservar evidencia (copias de trabajo) antes de restaurar; documentar hashes con `sha256sum`.
- Reportar y escalar según procedimiento del SOC; no ejecutar comandos generados por IA ni herramientas no verificadas.

---

## 5. Documentación del hallazgo (plantilla para `~/notas_investigacion/`)

```text
Módulo:            G__
Escenario:         INC-____-____-______
Hipótesis inicial:
Evidencias correlacionadas:
  - (fuente, marca de tiempo, identidad, conclusión)
Actividad legítima descartada:
Persistencia/mecanismo:
Contención propuesta:
Pendientes de verificación:
```
