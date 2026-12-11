# G8 (HOST Lubuntu) - Inspección del flujo de arranque real

El contenedor del laboratorio **no posee kernel, /boot, GRUB ni initrd propios**: comparte el kernel del host Lubuntu. Por eso, para estudiar el flujo de arranque real (firmware → bootloader → kernel → init/systemd) se practica en el **host**, en modo solo lectura, y el estado del arranque del contenedor se consulta con los shims del entorno (`journalctl -b`, `-b -1`, `systemctl get-default`, `dmesg` simulado).

## Qué inspeccionar en el host (solo lectura)

1. **Kernel instalado** (sin privilegios):
   - `uname -r` y `/proc/version`
   - `/boot/vmlinuz-*`: imagen(es) del kernel instalados
   - `/boot/initrd.img-*`: imagen de arranque inicial
2. **Configuración del bootloader** (requiere permisos de lectura elevados en algunos archivos; únicamente **lectura**):
   - `/boot/grub/grub.cfg`: entradas de GRUB y parámetros de arranque (p. ej. `ro`, `quiet`, `splash`)
   - `/etc/default/grub`: configuración de generación
   - `update-grub` solo se ejecuta en el host para regenerar; en esta guía **no se regenera nada**
3. **Estado del arranque actual** (en el contenedor, con shims de solo lectura):
   - `journalctl -b` → arranque actual (registros del laboratorio)
   - `journalctl -b -1` → arranque previo simulado (módulo G8)
   - `systemctl get-default` → objetivo por defecto
   - `journalctl -p err` → eventos de error del arranque

## Uso defensivo

- Correlacione: parámetros de arranque inesperados (p. ej. desactivar seguridad, modo recuperación) o entradas GRUB no aprobadas pueden indicar manipulación del bootloader (persistencia a nivel de arranque).
- Compare `/boot/vmlinuz-*` con los kernels conocidos del host (versión, fecha).
- Un arranque anterior con unidad fallida en el contenedor es material de diagnóstico, no evidencia de compromiso por sí solo: correlate antes de concluir.

> **Nota honesta:** el flujo firmware → bootloader → initramfs no es reproducible dentro de un contenedor sin `--privileged`; esta guía mantiene la práctica en el host para no simular capacidades que el entorno no tiene.
