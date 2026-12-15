# Política de Seguridad - linux-incident-lab

## Alcance y exención de responsabilidad

**linux-incident-lab** es un entorno educativo de entrenamiento defensivo (Blue Team / SOC L1). **No está diseñado para ejecutarse como servicio expuesto a Internet ni como plataforma de producción.**

- Úsalo únicamente en redes locales aisladas o de laboratorio controlado.
- Todas las anomalías simuladas son benignas, locales y reversibles.

## Controles de seguridad implementados

- **Sin modo privilegiado**: el contenedor se crea con `--cap-drop=ALL` y únicamente las capacidades mínimas necesarias (`CHOWN`, `DAC_OVERRIDE`, `FOWNER`, `SETGID`, `SETUID`, `SYS_CHROOT`, `AUDIT_WRITE`, `KILL`).
- **Límites de recursos**: memoria (`768m`), swap (`1024m`), CPU (`1.0`) y procesos (`256` PIDs) acotados por defecto en `config/lab.conf`.
- **Acceso SSH restringido**: `PermitRootLogin no`, `AllowUsers auditor`, reenvíos de puertos/X11/túneles desactivados en `docker/sshd_config` y publicación en la IP LAN configurada (nunca en `0.0.0.0` por defecto).
- **Aislamiento del generador y credenciales**: los scripts de preparación y el archivo temporal de credenciales (`0600`) se copian antes de iniciar `sshd` (sin pasar `LAB_AUDITOR_PASS` como variable de entorno ni argumento de Docker) y se eliminan de `/run/lab-init` y `/run/lab-auth` dentro de `entrypoint.sh` antes de abrir el acceso remoto. El manifiesto interno (`runtime/last_manifest.json`) permanece solo en el host.
- **Sin ejecución de salida de IA**: `ai/narrator.py` filtra rutas de sistema, comandos y etiquetas CTF antes de escribir el reporte de asignación, y se cierra antes de iniciar la sesión SSH.

## Buenas prácticas para el usuario

1. Define una contraseña local fuerte en `LAB_AUDITOR_PASS` dentro de `config/lab.conf`: usa al menos 12–16 caracteres combinando mayúsculas, minúsculas, números y símbolos, evitando espacios en blanco solos o claves reutilizadas de otros servicios. Opcionalmente, activa autenticación exclusiva por clave SSH (`LAB_AUTHORIZED_KEY_FILE` apuntando a tu `.pub` + `LAB_SSH_KEY_ONLY="true"`).
2. Limita el puerto SSH en el firewall del host Linux (`ufw`, `firewalld` o `nftables`) únicamente a la IP de tu estación de análisis.
3. Nunca subas a un repositorio público tu `config/lab.conf` real ni el contenido de `runtime/ssh_keys/`.
4. El montaje de imágenes de evidencia del módulo G3 (`engine/modules/g3_filesystem/host/mount_evidence_image.sh`) se ejecuta en el host con permisos root y solo en el entorno de laboratorio autorizado (red local). Desmonta la evidencia cuando termines y no expongas montajes a Internet.

## Reporte de vulnerabilidades o fallos de aislamiento

Si detectas una falla que permita romper el aislamiento del contenedor, ejecutar código no controlado o exponer credenciales, abre un reporte privado con el mantenedor del repositorio evitando publicar exploits funcionales antes de contar con corrección.
