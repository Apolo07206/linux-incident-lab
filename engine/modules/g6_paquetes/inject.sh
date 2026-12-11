#!/usr/bin/env bash
# ==============================================================================
# MÓDULO G6 - Paquetes y repositorios (inyección al contenedor)
# ==============================================================================
# Crea una demo aislada de integridad de paquetes: instala un paquete de
# laboratorio (dpkg-deb + dpkg -i) y altera deliberadamente su payload para
# entrenar `dpkg -V` / `dpkg --audit`, más una fuente de repositorio no
# confiable de ejemplo (.invalid, sin firma) para revisar cadena de suministro.
# No toca paquetes reales del sistema ni accede a la red.
# ==============================================================================

emit_g6_paquetes() {
    cat <<'CHUNKEOF'
# --- [MOD-G6] Paquetes y repositorios (demo de integridad aislado) ---
DEMO_DIR="/opt/servicios/inventario/.dpkg_demo"
mkdir -p "${DEMO_DIR}/DEBIAN"
cat <<'CTLEOF' > "${DEMO_DIR}/DEBIAN/control"
Package: lab-integridad-demo
Version: 1.0
Section: misc
Priority: optional
Architecture: all
Maintainer: Laboratorio de Entrenamiento <lab@localhost.local>
Description: Paquete de demostracion aislado para practicar dpkg -V
 Paquete de laboratorio sin utilidad real; usado exclusivamente para
 entrenar la verificacion de integridad de archivos instalados.
CTLEOF
mkdir -p "${DEMO_DIR}/usr/local/share/lab-integridad-demo"
printf 'Contenido original del paquete de demostracion (build 2026-01).\n' > "${DEMO_DIR}/usr/local/share/lab-integridad-demo/mensaje.txt"
if dpkg-deb --build "${DEMO_DIR}" /tmp/lab-integridad-demo_1.0_all.deb >/dev/null 2>&1; then
    dpkg -i /tmp/lab-integridad-demo_1.0_all.deb >/dev/null 2>&1 || true
fi
rm -f /tmp/lab-integridad-demo_1.0_all.deb
# Alteracion controlada del payload instalado (entrena dpkg -V / dpkg --audit)
printf 'CAMBIO NO AUTORIZADO POST-INSTALACION\n' >> /usr/local/share/lab-integridad-demo/mensaje.txt
chmod 644 /usr/local/share/lab-integridad-demo/mensaje.txt

# Fuente de repositorio no confiable de ejemplo (host .invalid, sin Signed-By)
printf 'deb http://repositorio-ejemplo.invalid/bookworm main\n' > /etc/apt/sources.list.d/99-ejemplo-no-confiable.list
chmod 644 /etc/apt/sources.list.d/99-ejemplo-no-confiable.list

cat <<'REFOF' > /opt/servicios/inventario/REFERENCIA_G6_paquetes.md
# Referencia de lectura: paquetes y repositorios (G6)

## Puntos que debe verificar el analista
- `/etc/apt/sources.list` y `/etc/apt/sources.list.d/`: revise orígenes
  autorizados vs. añadidos sin ticket. En este entorno hay una fuente de
  ejemplo no confiable (host `.invalid`, sin `Signed-By`).
- Firmas: los repositorios oficiales usan claves empaquetadas y directivas
  `Signed-By`; una fuente sin verificación de firma es un riesgo de cadena de
  suministro.
- `apt policy`: muestra candidatos y prioridad; en el contenedor no hay red ni
  caché APT completa (purgada en la imagen), por lo que verá pocos candidatos.
- `dpkg --audit`: detecta dependencias incompletas o instalaciones incoherentes.
- `dpkg -V`: compara archivos instalados con sus sumas de comprobación
  registradas en `/var/lib/dpkg/info/`. Existe una demo aislada
  (`lab-integridad-demo`) cuyo payload fue alterado tras la instalación para
  que `dpkg -V lab-integridad-demo` muestre discrepancias reales de laboratorio.
- `/var/log/apt/history.log`: historial de operaciones de paquetes (del build).

## Uso defensivo
Cualquier discrepancia de `dpkg -V` en paquetes del sistema, o fuente no
autorizada, debe reportarse como posible manipulación de configuración o
cadena de suministro; correlate con registros de instalación y cambios
recientes antes de proponer contención.
REFOF
chmod 644 /opt/servicios/inventario/REFERENCIA_G6_paquetes.md
CHUNKEOF
}
