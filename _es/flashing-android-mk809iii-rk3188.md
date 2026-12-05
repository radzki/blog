---
title: "Flasheando Android en el MK809III: una historia de bricks falsos"
description: "Recuperando un stick Android RK3188 con el bootloader corrupto usando el modo Mask ROM, rkflashtool y el upgrade_tool de Rockchip"
date: 2026-03-11
tags: [embedded, android, rockchip, firmware, hardware]
---

## Introducción

Tengo un MK809III — un stick Android diminuto de alrededor de 2013, construido en torno a un SoC Rockchip RK3188. Llevaba un tiempo corriendo una instalación personalizada de Debian Linux, pero quería volver a ponerle el Android de fábrica.

Fácil, ¿no?

Tres intentos después, con el aparato pareciendo completamente muerto, por fin lo logré. Aquí está todo lo que aprendí — incluido el error que parecía un brick, pero no lo era.

**El objetivo**: flashear el Android 4.4 de fábrica en la eMMC del MK809III.

**El aparato**:
- **SoC**: Rockchip RK3188 (quad-core Cortex-A9, 28nm)
- **Almacenamiento**: eMMC de 8GB (accedida como MTD/NAND desde el bootloader)
- **Firmware**: `T010_8723bs_4.4_1080_20140924.img` (paquete RKFW de 519MB)

---

## Parte 1: El paquete de firmware

El firmware de Rockchip viene empaquetado como un archivo RKFW, que es un formato de contenedor anidado. El envoltorio externo se desempaqueta con `afptool`:

```bash
./rkflashtool/afptool -unpack T010_8723bs_4.4_1080_20140924.img partitions/
```

Eso te da las imágenes de las particiones propiamente dichas:

| Archivo | Tamaño | Partición |
|---|---|---|
| `misc.img` | 48K | misc (flags del bootloader) |
| `kernel.img` | 11M | kernel |
| `boot.img` | 12M | boot (ramdisk) |
| `recovery.img` | 15M | recovery |
| `system.img` | 482M | system (el Android en sí) |
| `RK3188Loader(L)_V2.13.bin` | 197K | bootloader |
| `parameter` | 645B | tabla de particiones |

El archivo `parameter` es el más importante — define el layout de las particiones en la eMMC:

```
CMDLINE:...mtdparts=rk29xxnand:0x00002000@0x00002000(misc),
0x00006000@0x00004000(kernel),0x00006000@0x0000a000(boot),
0x00010000@0x00010000(recovery),...0x00180000@0x005e2000(system),...
```

---

## Parte 2: Modo de actualización por tarjeta SD — no funciona

Los aparatos Rockchip tienen un mecanismo de actualización por tarjeta SD: escribes el bootloader, el parameter firmado y el firmware en sectores específicos de una tarjeta SD, la insertas y el aparato se flashea solo a partir de ella.

Escribí los tres componentes en la tarjeta usando `dd`:

```bash
# Bootloader en el sector 64
sudo dd if='RK3188Loader(L)_V2.13.bin' of=/dev/sda seek=64 conv=sync,fsync bs=512

# Parameter firmado en el sector 0x2000
./rkflashtool/rkcrc -p partitions/parameter parameter_android.img
sudo dd if=parameter_android.img of=/dev/sda seek=$((0x2000)) conv=sync,fsync bs=512

# Firmware en el sector 0x4000
sudo dd if=T010_8723bs_4.4_1080_20140924.img of=/dev/sda seek=$((0x4000)) conv=sync,fsync bs=512
```

Inserté la tarjeta y lo encendí. El aparato arrancó directo en el shell del miniroot — ignorando por completo la imagen de actualización de la tarjeta SD. El mecanismo de actualización automática nunca se activó.

---

## Parte 3: Flasheando vía MTD desde el miniroot — un éxito catastrófico

Si la actualización automática no funciona, quizás pueda simplemente flashear las particiones a mano desde el shell del miniroot. Al fin y al cabo, el miniroot tiene un shell.

Desde dentro del miniroot:

```sh
cat /proc/mtd
```

```
dev:   size   erasesize  name
mtd0: 00400000 00000000 "misc"
mtd1: 01000000 00004000 "boot"
mtd2: 01000000 00004000 "kernel"
mtd3: 02000000 00004000 "recovery"
mtd4: 1ca400000 00004000 "system"
```

La eMMC estaba accesible como block devices MTD. Monté la partición ext4 de la tarjeta SD, verifiqué que las imágenes estuvieran ahí y empecé a escribir:

```sh
mount /dev/mmcblk0p1 /mnt
dd if=/mnt/android/misc.img     of=/dev/mtdblock0
dd if=/mnt/android/kernel.img   of=/dev/mtdblock2
dd if=/mnt/android/boot.img     of=/dev/mtdblock1
dd if=/mnt/android/recovery.img of=/dev/mtdblock3
dd if=/mnt/android/system.img   of=/dev/mtdblock4
sync
```

Todo se escribió sin errores. Saqué la tarjeta SD, lo apagué, lo encendí.

Nada. Ni LED, ni salida HDMI, ninguna respuesta de ningún tipo.

El aparato parecía completamente muerto.

---

## Parte 4: El "brick" que no lo era

El primer instinto ante una placa muerta es entrar en pánico. El segundo es conectarla a una PC por USB y revisar `lsusb`.

```bash
lsusb | grep 2207
```

```
Bus 001 Device 013: ID 2207:310b Fuzhou Rockchip Electronics Company RK3188 in Mask ROM mode
```

El aparato estaba vivo. Había caído en **modo Mask ROM** — una ROM grabada en el propio silicio del RK3188 que se activa cuando el bootloader de la eMMC es inválido o no existe. Es una función de hardware que literalmente no se puede desactivar, así que los aparatos con RK3188 de verdad no pueden quedar como brick permanente por software.

Lo que pasó: `mtdblock0` ("misc") no es solo la partición misc de Android. El RK3188 guarda su bootloader **IDB (ID Block)** justo al principio de la NAND — lo que se superpone con la ubicación física de la partición MTD misc. Escribir `misc.img` en `mtdblock0` sobrescribió los bloques del IDB, dejando al aparato sin ningún bootloader válido para ejecutar.

El modo Mask ROM se comunica por USB usando el protocolo rockusb. Con las herramientas correctas, podemos volver a flashear todo desde la PC.

---

## Parte 5: Recuperando por USB

### Herramientas

- `rkflashtool` — cliente rockusb open source, se encarga de flashear las particiones
- `upgrade_tool` de Rockchip — binario propietario, necesario para escribir el bootloader (más abajo explico por qué)

```bash
git clone https://github.com/neo-technologies/rkflashtool.git
cd rkflashtool && make && cd ..

# upgrade_tool vive en el repositorio rkbin
git clone --depth 1 https://github.com/rockchip-linux/rkbin.git
```

### Paso 1 — Inicializar el aparato

En modo Mask ROM, el aparato no tiene la RAM inicializada ni ningún loader USB corriendo. Antes de poder hablarle como corresponde, necesitas subirle dos blobs binarios:

1. **DDR init**: inicializa la RAM LPDDR2
2. **USB plug**: el miniloader que habla el protocolo rockusb completo

Los dos vienen embebidos dentro de `RK3188Loader(L)_V2.13.bin` en un formato empaquetado propio de Rockchip. Extráelos con Python:

```python
d = open('RK3188Loader(L)_V2.13.bin', 'rb').read()
open('rk3188_ddr.bin', 'wb').write(d[0x14a:0x14a+12288])
open('rk3188_usbplug.bin', 'wb').write(d[0x314a:0x314a+59392])
```

Después súbelos:

```bash
sudo ./rkflashtool/rkflashtool l < rk3188_ddr.bin    # Carga el DDR init
sudo ./rkflashtool/rkflashtool L < rk3188_usbplug.bin # Carga el USB plug

# Verifica
sudo ./rkflashtool/rkflashtool v
# chip version: 310B-2013.01.31-V101
```

Ahora el aparato está en modo rockusb y listo para aceptar operaciones de flash.

### Paso 2 — Escribir la tabla de particiones

```bash
sudo ./rkflashtool/rkflashtool P < partitions/parameter
```

### Paso 3 — Escribir las imágenes de las particiones

`rkflashtool w` acepta el nombre de una partición y usa el archivo parameter para encontrar el offset correcto automáticamente:

```bash
sudo ./rkflashtool/rkflashtool w misc     < partitions/Image/misc.img
sudo ./rkflashtool/rkflashtool w kernel   < partitions/Image/kernel.img
sudo ./rkflashtool/rkflashtool w boot     < partitions/Image/boot.img
sudo ./rkflashtool/rkflashtool w recovery < partitions/Image/recovery.img
sudo ./rkflashtool/rkflashtool w system   < partitions/Image/system.img  # 482MB, ~5 min
```

### Paso 4 — Escribir el bootloader (y por qué rkflashtool no puede)

`rkflashtool` tiene un comando `j` para escribir "IDBlocks" (sectores crudos de la NAND). Pero manda bloques crudos de 512 bytes — no tiene idea del formato de IDB que espera la BootROM del RK3188.

El formato del IDB no es nada trivial:
- El magic number del sector 0 está cifrado con RC4 usando una clave fija
- El encabezado contiene los offsets de las etapas de DDR init y del miniloader
- Se escriben varias copias redundantes en los offsets de sector `64 + 1024*n`

El `upgrade_tool` de Rockchip se encarga de todo eso internamente:

```bash
sudo rkbin/tools/upgrade_tool ul 'partitions/RK3188Loader(L)_V2.13.bin'
```

```
Loading loader...
Support Type:RK310B   Loader ver:2.13   Loader Time:2014-03-03 18:08:38
Prepare IDB Start
Prepare IDB Success
Download IDB Start
Download IDB Success
Upgrade loader ok.
```

### Paso 5 — Reiniciar

```bash
sudo ./rkflashtool/rkflashtool b
```

Android arranca. El primer arranque tarda unos 60 segundos mientras inicializa la partición userdata.

---

## En qué me equivoqué

### Escribir misc.img en mtdblock0

La partición MTD "misc" y los bloques IDB del bootloader comparten físicamente la misma zona de la NAND. Desde el punto de vista del miniroot, `mtdblock0` es la partición misc y escribir misc.img ahí debería estar bien. Pero la BootROM del RK3188 lee los bloques IDB a partir del sector físico 64, que está dentro de esa misma zona. Sobrescribirla con el misc.img de Android (un archivito de 48K casi todo lleno de ceros) mató al IDB.

**Lección**: nunca flashees imágenes de particiones directamente por los block devices MTD en aparatos RK3188. Usa siempre el método de flasheo por USB.

### Intentar usar rkflashtool para todo

`rkflashtool` es genial para leer y escribir particiones del flash por USB, pero no puede escribir el bootloader. El formato de IDB cifrado con RC4 y la estrategia de escribir varias copias requieren `upgrade_tool`. No son herramientas intercambiables.

---

## La red de seguridad irrompible

Lo que salvó al aparato fue algo que yo ni sabía que existía: el modo Mask ROM del RK3188. Todo SoC de Rockchip tiene una ROM inmutable que se ejecuta antes que cualquier código externo. Si el bootloader en la NAND/eMMC está corrupto o no existe, el chip cae en esa ROM y expone una interfaz USB para la recuperación.

Mientras:
- El chip en sí esté físicamente intacto
- Tengas un cable USB y una PC con Linux

...el aparato nunca queda realmente como brick. Siempre puedes recuperarlo.

---

## Recursos

Todos los archivos necesarios para el flasheo (binario del bootloader, archivo parameter) están en el [repositorio mk809iii en GitHub](https://github.com/radzki/mk809iii/tree/master/android). El paquete de firmware original de 519MB está adjunto al [release v1.0-android](https://github.com/radzki/mk809iii/releases/tag/v1.0-android).

---

*El procedimiento completo de flasheo, con los comandos exactos, está documentado en el [README](https://github.com/radzki/mk809iii#flashing-stock-android).*
