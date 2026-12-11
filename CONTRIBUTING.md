# Guía de Contribución - linux-incident-lab

¡Gracias por tu interés en mejorar **linux-incident-lab**! Este proyecto sigue una filosofía estricta de entrenamiento defensivo realista (Blue Team / SOC L1) y bajo consumo de recursos.

## Principios obligatorios

1. **Nada de mecánicas CTF**: no agregues flags (`FLAG{...}`), sistemas de puntuación ni pistas que indiquen qué comando ejecutar.
2. **Seguridad y reversibilidad**:
   - No utilices `rm -rf` en scripts de escenario o limpieza.
   - No modifiques `/etc/passwd`, `/etc/shadow`, `PATH`, `/etc/ssh/sshd_config` ni sobrescribas `/etc/sudoers`.
   - Cualquier regla temporal en `/etc/sudoers.d/` debe validarse previamente con `visudo -cf`.
   - No ejecutes malware real, exploits ni tráfico de ataque de red.
   - El contenedor nunca debe requerir `--privileged`.
3. **Respeto por la progresión por módulos**:
   - El núcleo corresponde a **G5** (sistema Linux local, permisos, ACL, SUID, `sudo`, procesos, servicios, registros, `cron`, sockets locales y configuración).
   - Los módulos de conocimiento **G1–G8** viven en `engine/modules/<nombre>/` con `inject.sh` (función `emit_<nombre>`), fichas de referencia del analista y auxiliares de host documentados como limitación honesta si la técnica requiere privilegios que el contenedor no tiene.
   - Las propuestas para G9+ (tráfico de red, EVTX, Active Directory, DFIR avanzado, automatización SOC) deben implementarse como módulos separados bajo la arquitectura descrita en [`docs/arquitectura_y_modulos.md`](docs/arquitectura_y_modulos.md).
   - **No simules capacidades que el entorno no tiene**: si algo no puede hacerse sin `--privileged`, decláralo como limitación honesta y usa una simulación de solo lectura o una práctica en el host.
4. **IA desacoplada y segura**:
   - Ningún modelo puede generar comandos ejecutables en el laboratorio.
   - El sistema debe funcionar íntegramente con el motor determinista de plantillas.

## Flujo de contribución

1. Haz un *fork* del repositorio y crea una rama descriptiva (`git checkout -b feat/nueva-anomalia-g5`).
2. Asegúrate de no incluir archivos de `runtime/`, claves SSH, modelos GGUF ni tu `config/lab.conf` personal.
3. Valida la sintaxis de todos los scripts antes de enviar el *Pull Request*:

```bash
bash -n lab.sh setup_and_run.sh engine/*.sh engine/catalog/*.sh engine/modules/*/inject.sh engine/modules/g3_filesystem/host/*.sh docker/entrypoint.sh docker/shims/*
python3 -m py_compile ai/narrator.py ai/backends/*.py
python3 -m json.tool ai/templates_bilingual.json >/dev/null
```

4. Describe claramente qué categoría o mejora aporta tu cambio y cómo se correlaciona en escenarios reales.
