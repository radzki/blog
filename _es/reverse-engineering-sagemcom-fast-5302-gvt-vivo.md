---
title: "Ingeniería inversa del Sagemcom F@ST 5302 (GVT/VIVO)"
description: "Cómo conseguir un shell root en el router Sagemcom F@ST 5302 por UART"
date: 2021-01-14
tags: [router, embedded, uart]
---

## Introducción

Tenía un router [Sagemcom F@ST 5302](https://www.manualslib.com/products/Sagemcom-F-St-5302-9140809.html) viejo juntando polvo — herencia de un amigo. Cuando necesité un router de repuesto para una red de laboratorio y el que suelo usar estaba ocupado en otro proyecto, decidí darle una oportunidad. Lo que iba a ser una configuración rápida terminó convirtiéndose en una sesión de ingeniería inversa bastante interesante.

Mi primer instinto con cualquier sistema embebido: buscar una interfaz UART.

---

## Encontrando la UART

Si abres el router y revisas la PCB, vas a encontrar un header UART de 4 pines. La distribución, de adelante hacia atrás, es más o menos esta:

```
┌─────────────────────────────┐
│  LEDs (frente del router)   │
├─────────────────────────────┤
│  Disipador de la CPU        │
├─────────────────────────────┤
│  Conector UART (4 pines):   │
│    • RX                     │
│    • TX                     │
│    • GND                    │
│    • 3.3V                   │
├─────────────────────────────┤
│  Puertos Ethernet (atrás)   │
└─────────────────────────────┘
```

---

## Conectándose a la UART

Usa un adaptador USB a TTL (o un Arduino con RST en corto a GND) para conectarte a los pines de la UART. Luego abre una sesión serial:

```console
screen -L /dev/ttyUSB0 115200
```

La flag `-L` activa el registro, lo que sirve para capturar los mensajes de arranque y la salida de depuración.

---

## Escapando del shell restringido

Una vez conectado, obtienes una TTY — pero enseguida notas que la mayoría de los comandos estándar están bloqueados. El router corre un shell restringido que filtra o suprime la salida de los binarios más comunes.

El truco es encadenar un comando que _sí_ está permitido (como `ping`) con `bash`. Como el shell ejecuta la línea completa, podemos escaparnos del entorno restringido:

```console
ping 8.8.8.8 -c 1 > /dev/null 2>&1; bash
```

Esto abre un bash de verdad — con privilegios de root.

---

## Desactivando el firewall para acceso remoto

Las reglas por defecto del firewall bloquean las conexiones entrantes. Si quieres habilitar Telnet para tener un acceso remoto más cómodo (en lugar de depender de la conexión serial), limpia las reglas de iptables:

```console
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
iptables -t nat -F
iptables -F
iptables -X
```

---

## Obteniendo las credenciales

Hay dos formas de conseguir la contraseña de admin:

1. **Crackear el hash** de `/etc/passwd` con John the Ripper (lleva tiempo)
2. **Revisar el código fuente de la interfaz web** — la contraseña está expuesta en el HTML (fácil)

Las credenciales:

```
superadmin:1234567gvt
```

---

## Log de arranque como referencia

Aquí está la salida del bootloader CFE como referencia. Confirma que estamos ante un aparato basado en el BCM6328:

```console
CFE version 7.222.1 for BCM96328 (32bit,SP,BE)
Build Date: Wed Apr  3 15:07:05 CST 2013 (cookiechen@SZ01007.DONGGUAN.CN)
Copyright (C) 2005-2012 SAGEMCOM Corporation.

HS Serial flash device: name ID_W25X64, id 0xef17 size 8192KB
Total Flash size: 8192K with 2048 sectors
Chip ID: BCM6328B0, MIPS: 320MHz, DDR: 320MHz, Bus: 160MHz
Main Thread: TP0
Memory Test Passed
Total Memory: 67108864 bytes (64MB)
Boot Address: 0xb8000000

Board IP address                  : 192.168.1.1:ffffff00
Host IP address                   : 192.168.1.100
Gateway IP address                :
Run from flash/host (f/h)         : f
Default host run file name        : vmlinux
Default host flash file name      : bcm963xx_fs_kernel
Boot delay (0-9 seconds)          : 1
Board Id (0-4)                    : F@ST5302V2
Primary AFE ID OVERRIDE           : 0x00000001
Bonding AFE ID OVERRIDE           : 0x00000002
Number of MAC Addresses (1-32)    : 11
Base MAC Address                  : 2c:39:96:f7:ae:14
PSI Size (1-64) KBytes            : 40
Enable Backup PSI [0|1]           : 0
System Log Size (0-256) KBytes    : 64
Main Thread Number [0|1]          : 0
Voice Board Configuration (0-0)   : LE89116

*** Press any key to stop auto run (1 seconds) ***
```

---

## Comandos útiles de la CLI

Una vez que tienes acceso al shell, aquí van algunos comandos prácticos para configurar el router:

### Configuración de la WAN

```console
# Elimina el servicio WAN existente
wan delete service eth3.0

# Agrega un nuevo servicio WAN con IPoE
wan add service eth3 --protocol ipoe --firewall disable --nat enable --igmp enable --dhcpclient enable

# Muestra/define el gateway por defecto
defaultgateway show
defaultgateway config eth3.0

# Define DNS estático
dns config static 8.8.8.8 8.8.4.4
```

### Rutas en el cliente (si hace falta)

Si tu máquina cliente no está enrutando bien el tráfico a través del router:

```console
sudo ip route add 192.168.2.0/24 via 192.168.25.1 dev wlp2s0
```

---

## Quitando el límite de velocidad del Wi-Fi

El firmware del proveedor limita artificialmente el Wi-Fi a 10 Mbps. Para quitar esa restricción y fijar el canal que prefieras:

```console
wlctl down
wlctl rate -1
wlctl rateset default
wlctl channel 11
wlctl up
```

---

## Limitaciones actuales

Logré que el router funcionara como access point Wi-Fi, recibiendo internet por la WAN (IPoE) y haciendo bridge hacia los clientes inalámbricos. Nada mal para un aparato que iba camino a la basura.

Sin embargo, hay una limitación importante: **toda la configuración se pierde al reiniciar**. No tenemos acceso de escritura persistente al firmware. Posibles próximos pasos:

- Extraer el firmware por JTAG
- Buscar una forma de modificar la flash directamente
- Investigar el bootloader CFE para ver si permite volcar el firmware

---

## Edit (2025)

Revisando mis posts viejos, con lo que sé ahora, puedo decir con tranquilidad que podríamos haber extraído el firmware fácilmente, ya sea por UART (usando los comandos de volcado integrados en el CFE) o leyendo el chip de flash directamente con un programador CH341A, por ejemplo.

---

## Referencias

- [Ingeniería inversa del F@ST 2704](https://github.com/Mixbo-zz/FaST2704)
- [Referencia de la CLI de ZyXEL (comandos wan)](<ftp://ftp.zyxel.fr/ftp_download/P-660HN-51/firmware/P-660HN-51_1.12(AADW.7)C0_2.pdf>)
- [Referencia de la CLI de BCM (en chino)](http://bbs.mydigit.cn/simple/?t1478045.html)
- [Código fuente de los comandos de la CLI](https://github.com/ad7843/hi/blob/master/cli_cmd.c)
- [Referencia del comando wlctl](http://ahmedfarazch.blogspot.com/2013/11/ptcltenda-w150d-and-micronet-sp3367nl.html)
- [Herramienta de volcado de firmware por CFE](https://github.com/openwrt-es/cfe-backup/blob/master/cfetool.py)
- [Foro de OpenWrt: volcado de imágenes de routers](https://forum.archive.openwrt.org/viewtopic.php?id=55648)
- [Técnicas para escapar de shells restringidos](https://fireshellsecurity.team/restricted-linux-shell-escaping-techniques/)
