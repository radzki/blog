---
title: "Ingeniería inversa de la Smart TV Philco PH32B51DSGWVB"
description: "Modificando el firmware de una Smart TV económica para correr SS-IPTV"
date: 2021-01-15
tags: [embedded, firmware, smart-tv]
---

## Introducción

El objetivo: instalar [SS-IPTV](https://ss-iptv.com/) en la vieja smart TV Philco de mi abuelo para que pudiera ver streams IPTV (m3u/m3u8) durante la pandemia. Bastante simple, ¿no?

La tienda de apps de la TV está prácticamente muerta — la mayoría de las apps ya no funcionan. Pero el hardware sigue funcionando. Hora de meterse con el firmware.

---

## Obteniendo el firmware

Philco ofrece descargas de firmware en su sitio web:
[https://www.philco.com.br/site_o/index.php/indexs/drivers/](https://www.philco.com.br/site_o/index.php/indexs/drivers/)

Ingresa tu número de serie y descarga el archivo `.bin`.

---

## Extrayendo el firmware

Corriendo `binwalk` sobre el archivo del firmware:

```console
$ binwalk PH32B51DSGWVB.orig.bin

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             POSIX tar archive, owner user name: "img"
```

Sorprendentemente simple — es solo un archivo tar. Lo extraemos:

```bash
#!/bin/bash
mkdir PH32B51DSGWVB && cd PH32B51DSGWVB && tar -xvf ../$1
```

El contenido del archivo:

```
0.vmlinux.rescue.bin  checksum.exe  customer     font.ttf   mkfs.jffs2     ...
busybox               config.txt    flash_erase  install_a  mkyaffs2image  ...
```

Después de investigar un poco, el archivo interesante es `squashfs1.img`, dentro del directorio `package2`:

```console
$ binwalk package2/squashfs1.img

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 99022797 bytes, 2588 inodes, blocksize: 131072 bytes
```

Extraemos el sistema de archivos SquashFS:

```console
$ unsquashfs package2/squashfs1.img
$ ls squashfs-root/

bin  dev  etc  lib  mnt  proc  sbin  sys  tmp  tmp_orig  usr  var
```

Ahora tenemos acceso al sistema de archivos raíz de la TV.

---

## Entendiendo el framework de la interfaz

Los archivos en `/usr/local/bin/dfbApp/qt/Resource/ui_script/TV036_1_ISDB` son particularmente interesantes. La interfaz de la TV está construida con archivos XML tipo RSS con scripts Lua embebidos.

Por ejemplo, `NetworkPage.rss` define el menú de apps de red:

```xml
<?xml version='1.0' ?>
<rss version="2.0" xmlns:dc="http://purl.org/dc/elements/1.1/">
<onEnter>
    if (Misc_IsYoutubeEnable() == "TRUE") {
        subItemList = pushBackStringArray(subItemList, "$[YOUTUBE]");
        subItemImage = pushBackStringArray(subItemImage, ".../Network/YOUTUBE.png");
        itemSize = itemSize + 1;
    }

    if (Misc_IsPicasaEnable() == "TRUE") {
        subItemList = pushBackStringArray(subItemList, "$[PICASA]");
        subItemImage = pushBackStringArray(subItemImage, ".../Network/PICASA.png");
        itemSize = itemSize + 1;
    }

    <!-- ... más servicios ... -->
</onEnter>

<onUserInput>
    if(select == "$[YOUTUBE]") {
        Misc_SwitchToYoutube();
    }
    else if(select == "$[PICASA]") {
        Misc_SwitchToPicasa();
    }
    <!-- ... más handlers ... -->
</onUserInput>
</rss>
```

Cada servicio tiene una función `Misc_SwitchTo*()` correspondiente. Mi plan inicial: reemplazar `Misc_SwitchToPicasa()` por una llamada que cargara SS-IPTV.

Pero ¿qué binario es el que realmente interpreta estos archivos y llama a estas funciones?

---

## Encontrando el binario principal

Después de hurgar en el sistema de archivos, encontré la aplicación central: **DvdPlayer** (sí, en serio — así le pusieron a la aplicación principal de la TV).

Este binario se encarga de todo: sintonización de canales, apertura de apps, renderizado de la interfaz y más.

Buscando strings relacionados con Picasa:

```console
$ strings DvdPlayer | grep -i PICASA

-------------------- Picasa Slideshow ------------------
Picasa_StartSlideshow
Picasa_EndSliderShow
Picasa_GetSignature
Picasa_SetToken
Picasa_GetToken
Picasa_SetUserID
Picasa_GetUserID
/tmp/www/Picasa
http://localhost/Picasa/picasa_login.html
Misc_IsPicasaEnable
Misc_SwitchToPicasa
```

Correr `binwalk` sobre el binario confirma que es un ejecutable MIPS de 32 bits:

```console
$ binwalk DvdPlayer

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             ELF, 32-bit LSB MIPS64 executable, MIPS, version 1 (SYSV)
...
12542764      0xBF632C        Unix path: /usr/local/etc/dvdplayer/dtv_channel.txt
12576836      0xBFE844        Unix path: /etc/dvdplayer/script
...
```

La salida revela rutas a archivos de configuración, bibliotecas SSL, ajustes de red y más — una mina de oro de información sobre el funcionamiento interno del sistema.

---

## Decompilando con Ghidra

Usando [Ghidra](https://ghidra-sre.org/) para decompilar y analizar el binario, ubiqué las funciones relacionadas con Picasa. La TV usa un navegador llamado `qjyBrowser` (ubicado en `/usr/local/bin/dfbApp/qjyBrowser`) para renderizar las apps web.

Mi plan: reemplazar la URL de login de Picasa en `Misc_SwitchToPicasa()` (que está en el segmento `.data` de DvdPlayer) por la URL de SS-IPTV (`https://app.ss-iptv.com/`).

---

## Reempaquetando el firmware

Después de modificar el binario, reempaqueta la imagen SquashFS:

```bash
#!/bin/bash
# Ejecutar dentro del directorio package2
rm squashfs1.img
sudo chown -R root:root squashfs-root/
mksquashfs squashfs-root/ squashfs1.img
sudo rm -rf squashfs-root
```

Luego reempaqueta el archivo completo del firmware:

```bash
#!/bin/bash
cd PH32B51DSGWVB
pax -wf ../PH32B51DSGWVB.bin *
```

Copia el firmware modificado a una memoria USB y flashéalo desde el menú de recovery de la TV.

---

## Primer intento: fracaso

El firmware se flasheó sin problemas, pero SS-IPTV no funcionó. El `qjyBrowser` es demasiado viejo e incompatible con la web app de SS-IPTV.

Pero un momento — YouTube todavía funciona en esta TV. ¿Cómo?

De vuelta a Ghidra.

---

## Descubriendo el navegador Qt

Investigando más, descubrí que YouTube usa un navegador _diferente_ — uno basado en Qt:

```
SwitchToYoutube()

execQtTestBrowser.sh -useragent %s -no-loading-status -remote-inspector-port 9222 -service-type youtube http://www.youtube.com/tv
```

Flickr también usa este navegador Qt. Así que, en lugar de secuestrar Picasa (que usa el `qjyBrowser`, más antiguo), voy a secuestrar Flickr:

```
SwitchToFlickr()  →  Modified to load SS-IPTV

execQtTestBrowser.sh -useragent %s -no-loading-status -remote-inspector-port 9222 -service-type youtube http://app.ss-iptv.com/
```

Dejé YouTube intacto, ya que mi abuelo realmente lo usa.

---

## Segundo intento: problemas de compatibilidad con JavaScript

Reempaqueté y flasheé. Sigue sin funcionar.

El JavaScript de SS-IPTV necesita:

1. **Acceso a la dirección MAC** — el navegador de la TV no la expone
2. **La API `window.history`** — no soportada por el navegador Qt

La solución: hospedar localmente una versión modificada de SS-IPTV. Convenientemente, la TV corre un servidor HTTP liviano con soporte para CGI — perfecto para servir el JavaScript parcheado.

---

## Parcheando el JavaScript

### Haciendo un stub de la API de historial

```javascript
this._deviceInfoInterface.history = function () {
  return [];
};
```

### Dejando la dirección MAC fija en el código

```javascript
prepareMAC: function (a) {
    if (null == a || "" == a) return "00:00:00:00:00:00";
    // ... lógica de formateo de la MAC ...
},
get_netWiredMAC: function () {
    var a;
    a = null == this._deviceInfoInterface
        ? "00:00:00:00:00:00"
        : this._deviceInfoInterface.get(18);
    "" != f.getArgumentValue("wiredMAC") && (a = f.getArgumentValue("wiredMAC"));
    return this.prepareMAC(a);
},
get_netWirelessMAC: function () {
    return this.prepareMAC(
        null == this._deviceInfoInterface
            ? "00:00:00:00:00:00"
            : this._deviceInfoInterface.get(19)
    );
}
```

El bundle JS modificado va en la raíz del servidor HTTP de la TV:

```console
$ ls tmp_orig/www/

index.html  tv.js
```

---

## Resultado final

Reempaquetar, flashear y...

![SS-IPTV corriendo en la TV Philco](https://i.ibb.co/m4Jxxb1/efece87a-17ba-40e6-89e1-ac80c5fc942f.jpg)

**¡Funciona!**

La interfaz es lenta (es hardware viejo, después de todo), pero la reproducción de video es fluida. Misión cumplida.

---

## Conclusión

Lo que empezó como un simple "instalarle una app al abuelo" terminó siendo una inmersión profunda en:

- Extracción y reempaquetado de firmware (tar + SquashFS)
- Ingeniería inversa de un binario MIPS con Ghidra
- Entender un framework de interfaz propietario basado en RSS/Lua
- Parchear JavaScript para sortear las APIs que le faltaban al navegador

La TV ahora sirve streams IPTV felizmente. Nada mal para un hardware que su fabricante prácticamente abandonó.
