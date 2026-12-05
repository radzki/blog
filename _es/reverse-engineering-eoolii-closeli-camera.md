---
title: "Ingeniería inversa de la cámara inteligente Eoolii: de depender de la nube a ser totalmente local"
description: "Un análisis a fondo de la ingeniería inversa de una cámara IoT china, evitando la dependencia de la nube y construyendo una solución de streaming local con soporte para varias cámaras"
date: 2025-12-15
tags: [embedded, firmware, iot, reverse-engineering, frida, security]
---

## Introducción

Cuando compré un par de cámaras inteligentes Eoolii (también vendidas bajo las marcas Closeli/Taismart), no esperaba pasar meses haciendo ingeniería inversa de toda su pila de comunicación. Pero cuando descubrí que las cámaras no eran compatibles con ONVIF, y los servidores chinos en la nube empezaron a tener caídas que convertían las cámaras en pisapapeles, decidí tomar el asunto en mis propias manos.

Este post documenta el recorrido completo de ingeniería inversa de estas cámaras — desde el reconocimiento inicial de la red hasta la extracción del firmware, el análisis de la app móvil, el descifrado del protocolo y, finalmente, la construcción de una solución de streaming totalmente local que funciona sin ninguna dependencia de la nube.

**El objetivo**: transformar cámaras dependientes de la nube en dispositivos controlados localmente, que hagan streaming directo a mi NVR Frigate.

**El resultado**: una infraestructura local completa que reemplaza todos los servicios chinos en la nube, soporta varias cámaras al mismo tiempo y se puede desplegar con Docker.

---

## Parte 1: Reconocimiento inicial

### El objetivo

- **Cámara**: [Cámara IP Eoolii/Closeli](https://device.report/manual/16921413)
- **SoC**: Allwinner XR872 (RTOS en ARM Cortex-M)
- **App móvil**: com.taismart.global (Eoolii) v6.1107.0.9824
- **Infraestructura en la nube**: varios servidores chinos (closeli.com, icloseli.com)

### Armando el laboratorio de red

El primer paso fue tener visibilidad de todo el tráfico de red. Armé un laboratorio de red dedicado en mi máquina con Kali Linux:

```
Camera (WiFi) ──┐
                ├──> WiFi Router (eth1) ──> Kali Linux (MITM/Analysis)
Smartphone ─────┘
```

Componentes principales:
- **dnsmasq**: servidor DHCP y reenviador de DNS
- **Wireshark/tcpdump**: captura de paquetes
- **mitmproxy/Burp Suite**: intercepción de HTTPS

### Escaneo de puertos

Antes de lanzarme a la captura de paquetes, intenté escanear los puertos de la cámara directamente con nmap, para identificar algún servicio abierto:

```bash
nmap -p- -sV <camera_ip>
```

**Resultado**: no había ningún puerto abierto en la cámara. Esto coincidía con la arquitectura dependiente de la nube — la cámara no expone ningún servicio local y depende por completo de conexiones salientes hacia los servidores en la nube para toda la comunicación.

Este hallazgo confirmó que la cámara fue diseñada como un dispositivo solo-nube, sin ninguna capacidad de streaming local, lo que se convirtió en una de las principales motivaciones del esfuerzo de ingeniería inversa.

### Descubriendo la arquitectura

Las primeras capturas de paquetes revelaron que la cámara usa una **arquitectura de tres canales**:

```
┌─────────────────────────────────────────────────────────────────┐
│                    CAMERA COMMUNICATION                         │
├─────────────────────────────────────────────────────────────────┤
│  1. XMPP/WebSocket (Control/Signaling)                         │
│     └─ Servers: 119.8.85.245:50021, :50031                     │
│     └─ Purpose: App ↔ Camera coordination                      │
│                                                                 │
│  2. TCP Relay Server (Video Stream)                            │
│     └─ Server: Dynamically assigned (101.44.202.119:50721)     │
│     └─ Protocol: TLS + AES-GCM encrypted MJPEG                 │
│                                                                 │
│  3. HTTPS API (Management)                                     │
│     └─ Servers: auto-link.closeli.com, esd.icloseli.com        │
│     └─ Purpose: Service discovery, config, updates             │
└─────────────────────────────────────────────────────────────────┘
```

Esa fue la primera gran revelación: la cámara no hace streaming directo. En cambio, se conecta a un servidor de relay, la app se conecta al mismo relay, y el relay hace de puente entre las dos. El servidor XMPP coordina qué app se conecta a qué cámara en qué relay.

---

## Parte 2: Análisis de hardware - Extracción del firmware

### Acceso por UART

La placa de la cámara tenía puntos de prueba de UART expuestos. Usando un adaptador USB-TTL y `picocom`:

```bash
picocom -b 115200 --omap crlf --imap lfcrlf /dev/ttyUSB0
```

Esto dio acceso a la CLI de la cámara, revelando información valiosa:
- Comandos de configuración de WiFi (`net sta config`)
- Operaciones sobre la flash (`flash read`, `flash write`)
- Información del sistema (`sysinfo`)
- Modo de prueba de fábrica (`etf`)

### Extrayendo el dump de la flash

Con un programador CH341A, extraje la flash SPI NOR de 8MB:

**Chip de flash**: Puya P25AQ64SH (SPI NOR de 8MB)

```bash
# Verifica la integridad de la extracción
md5sum camera_flash_dump.bin  # Extraído 3 veces, todos coinciden
```

### Análisis del layout de la flash

La flash usa el formato de bootloader AWIH (Allwinner/XRadio Image Header):

```
┌─────────────────────────────────────────────────────────────┐
│ 0x000000 - 0x010000 (64KB)   │ Bootloader (AWIH)           │
├─────────────────────────────────────────────────────────────┤
│ 0x010000 - 0x080000 (448KB)  │ Firmware Partition 1        │
├─────────────────────────────────────────────────────────────┤
│ 0x080000 - 0x100000 (512KB)  │ Firmware Partition 2        │
├─────────────────────────────────────────────────────────────┤
│ 0x100000 - 0x200000 (1MB)    │ Firmware Partition 3        │
├─────────────────────────────────────────────────────────────┤
│ 0x200000 - 0x400000 (2MB)    │ Data Partition              │
├─────────────────────────────────────────────────────────────┤
│ 0x400000 - 0x600000 (2MB)    │ Erased/Empty Region         │
├─────────────────────────────────────────────────────────────┤
│ 0x600000 - 0x800000 (2MB)    │ Configuration/Data Storage  │
└─────────────────────────────────────────────────────────────┘
```

### La trampa del falso positivo de YAFFS

De entrada, binwalk detectó más de 245 entradas de "YAFFS filesystem":

```bash
$ binwalk camera_flash_dump.bin
# ... 245+ YAFFS entries ...
```

Pasé bastante tiempo probando varias herramientas de extracción de YAFFS:
- `unyaffs` / `unyaffs2` - Falló
- `yaffshiv` - Falló
- Parser propio en Python - Falló

**La lección aprendida**: ¡eran falsos positivos! El RTOS del XR872 usa estructuras de datos propias que casualmente coinciden con el patrón de cabecera de objeto de YAFFS, pero no son sistemas de archivos reales. Esto es común en plataformas RTOS embebidas que acceden a la flash directamente en lugar de usar sistemas de archivos tradicionales.

### Recolectando información con strings

El enfoque más productivo fue la simple extracción de strings:

```bash
# Infraestructura de red
strings camera_flash_dump.bin | grep -E "http://|https://"
strings camera_flash_dump.bin | grep -E "\.(com|net|org|cn)"

# Endpoints de API descubiertos:
# https://%s/sentry/dns/camera/services
# https://%s/lookup/v6/assignRelayIp
# https://%s/ntp

# Dominios descubiertos:
# auto-link.closeli.cn
# auto-link.closeli.com
# esd.icloseli.com
```

También extraje 63 certificados PEM embebidos en el firmware, que revelaron las CA de confianza de la cámara y su configuración de TLS. Aunque no los usé para nada. Jeje.

---

## Parte 3: Ingeniería inversa de la app móvil

### Análisis estático con JADX

Decompilar el APK reveló la estructura de la app:

```bash
jadx -d output_dir com.taismart.global.apk
```

Hallazgos principales en el código Java:
- **XmppDef.java**: lista completa de los códigos de comando XMPP
- **EncryptUtils.java**: utilidades de cifrado (aunque no se usan para el video)
- Bibliotecas nativas: `libtcpbuffer.so`, `libmv3_sourceparser.so`

### El descubrimiento del doble cifrado

Los primeros intentos de descifrar el tráfico capturado fallaron. Incluso después de descifrar el TLS con las claves de sesión capturadas, los datos de video seguían cifrados. Eso llevó al descubrimiento clave:

**La cámara usa doble cifrado:**

1. **Capa 1 - TLS**: cifrado de transporte estándar, TLS 1.2/1.3
2. **Capa 2 - AES-GCM**: cifrado en la capa de aplicación usando WolfSSL

### Análisis dinámico con Frida

Para entender el cifrado, usé Frida para poner hooks en la app en ejecución:

```javascript
// Hook a la función de descifrado de WolfSSL
Interceptor.attach(Module.findExportByName("libtcpbuffer.so", "wc_AesGcmDecrypt"), {
    onEnter: function(args) {
        console.log("[*] wc_AesGcmDecrypt called");
        console.log("    Key: " + hexdump(args[1], {length: 16}));
        console.log("    IV: " + hexdump(args[4], {length: 12}));
    },
    onLeave: function(retval) {
        console.log("    Decrypted data available");
    }
});
```

### Detalles del cifrado capturados

- **Algoritmo**: AES-GCM (Galois/Counter Mode)
- **Tamaño de clave**: 128 bits (16 bytes)
- **Biblioteca**: WolfSSL (wolfCrypt)
- **Estructura del IV**: 12 bytes - [timestamp de 4 bytes][contador incremental de 8 bytes]

Ejemplos de claves de sesión capturadas:
```
3c5b990f746d947b5d8b1ed818d0f9b2
5a8615f93c7e0db375a2033be1aea24e
211f593eec4a542fc3cfeebaabf96a7a
```

### Descubriendo el formato del video

Después de descifrar, la estructura del stream de video quedó clara:

```
[35-byte protobuf header][JPEG data starting with FFD8]
```

El formato del video es **Motion JPEG (MJPEG)** — cada frame es una imagen JPEG completa, lo que hace que la extracción sea trivial una vez descifrado.

---

## Parte 4: Ingeniería inversa del protocolo

### Referencia de comandos XMPP

Analizando `XmppDef.java`, documenté el conjunto completo de comandos:

| Código | Nombre | Propósito |
|------|------|---------|
| 1792 | Request_Get | Obtiene configuración/estado de la cámara |
| 1793 | Request_Set | Cambia la configuración de la cámara |
| 1829 | Request_DoRebootDevice | Reinicia la cámara |
| 222 | Subrequest_GETSDCARDSTATUSINFO | Inicia la vista en vivo |

### El protocolo de medios CCAM

El stream de video usa un protocolo propio llamado "CCAM" (versión 4):

```
┌─────────────────────────────────────────────────────┐
│ Offset │ Length │ Description                       │
├─────────────────────────────────────────────────────┤
│ 0      │ 4      │ Packet Length (Big Endian)        │
│ 4      │ 4      │ Magic: 'CCAM'                     │
│ 8      │ 1      │ Version: 0x04                     │
│ 9      │ 1      │ Type: 0x02=Video, 0x01=Audio      │
│ 10     │ 4      │ Reserved                          │
│ 14     │ 1      │ Total Fragments                   │
│ 15     │ 1      │ Fragment Number (1-based)         │
│ 16     │ 2      │ Frame ID                          │
│ 28     │ N      │ Payload (Media Data)              │
└─────────────────────────────────────────────────────┘
```

**Video**: MJPEG, sin cifrar después de desencapsular el CCAM
**Audio**: G.711 A-law, 8000 Hz, mono, paquetes de 320 bytes (40ms cada uno)

### El protocolo del relay

Al conectarse al relay, la cámara envía mensajes protobuf envueltos en JSON:

**GDL (Get Device List)** - La cámara pregunta periódicamente: "¿Hay alguien intentando conectarse?"
```json
{
  "action": "GDL",
  "data": {
    "deviceId": "xxxxS_AABBCCDDEEFF",
    "useremail": "user@example.com",
    "apiVersion": "1.0",
    "accessKey": "xxxxxxxx-xxx",
    "signature": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4"
  }
}
```

**UDI (Update Device Info)** - Actualizaciones de estado:
```json
{
  "action": "UDI",
  "data": {
    "deviceId": "xxxxS_AABBCCDDEEFF",
    "modelId": "IH_IPC_XR872_01",
    "productKey": "xxxxxxxx-xxx",
    "services": "{\"1\":\"1.6.3.9035\",\"2\":\"1.6.3.9035\"}"
  }
}
```

---

## Parte 5: Construyendo la infraestructura local

### Redirección de DNS

El primer paso fue redirigir todo el tráfico de la cámara a mi servidor local usando dnsmasq:

```conf
# /etc/dnsmasq.conf
address=/auto-link.closeli.com/192.168.1.100
address=/auto-link.closeli.cn/192.168.1.100
address=/esd.icloseli.com/192.168.1.100
address=/closeli.com/192.168.1.100
address=/icloseli.com/192.168.1.100
```

### Servidor de API falso

Construí un servidor HTTPS en Python para reemplazar todos los endpoints de las APIs chinas:

```python
# mock_api_server.py - Endpoints principales

# Descubrimiento de servicios
@route('/sentry/dns/camera/services')
def service_discovery():
    return {
        "code": "200",
        "data": {
            "addresses": [
                {"service_name": "doorbell_server_ip", "url": f"{LOCAL_IP}:50721"},
                {"service_name": "lecam_purchase_server_ip", "url": LOCAL_IP}
            ]
        }
    }

# Asignación de relay
@route('/lookup/v6/assignRelayIp')
def relay_assignment():
    return {
        "failflag": "0",
        "relayhost": LOCAL_IP,
        "relayport": "50721"
    }
```

### Servidor de relay local

El corazón del sistema es el servidor de relay, que hace de puente entre las conexiones de la cámara y del cliente:

```python
# local_relay_server.py - Arquitectura principal

SESSIONS = {}  # Indexado por device_id

class Session:
    camera_conn = None      # Conexión de control de la cámara
    camera_stream = None    # Stream de video de la cámara
    app_conn = None         # Conexión de la app/cliente
    app_stream = None       # Stream que recibe la app
```

Características principales:
- Cifrado TLS (la cámara lo exige)
- Parsing y respuesta de mensajes XMPP
- Puente del stream de video CCAM
- Soporte para varias cámaras mediante un registro de sesiones

### Servidor de stream

El servidor de stream se conecta al relay como si fuera una "app" y expone endpoints HTTP:

```python
# stream_server.py

# Conecta al relay, autentica, dispara el stream
def connect_to_camera(device_id):
    # 1. Handshake TLS
    # 2. Envía el login CCAM con el device_id
    # 3. Envía el TIMELINE_QUERY por XMPP para disparar el stream
    # 4. Recibe y decodifica los paquetes CCAM

# Endpoints HTTP
# GET /camera/video - stream MJPEG
# GET /camera/audio - stream de audio WAV (G.711 A-law)
```

---

## Parte 6: Soporte para varias cámaras

### El desafío

Al principio, la solución solo soportaba una cámara. Con dos cámaras en mi red, necesitaba un aislamiento de sesiones como corresponde.

### Registro de sesiones

En lugar de variables globales de conexión, implementé un registro de sesiones:

```python
SESSIONS = {
    "xxxxS_AABBCCDDEEFF": {
        "camera_control": <socket>,
        "camera_stream": <socket>,
        "app_conn": <socket>,
        "app_stream": <socket>,
        "app_login_info": {...}
    },
    "xxxxS_112233445566": {
        # ... segunda cámara
    }
}
```

### Interfaz de administración

Agregué una interfaz de administración por TCP para monitoreo y control:

```bash
# Lista las cámaras conectadas
$ python relay_cli.py list
Connected Sessions:
  [1] xxxxS_AABBCCDDEEFF
      Camera Control: Yes
      Camera Stream: Yes
      App Connected: No

# Dispara el stream de una cámara específica
$ python relay_cli.py trigger xxxxS_AABBCCDDEEFF

# Reinicia la cámara
$ python relay_cli.py reboot xxxxS_AABBCCDDEEFF
```

---

## Parte 7: Despliegue con Docker

### Contenedorización

Para facilitar el despliegue, creé una configuración de Docker:

```yaml
# docker-compose.yml
version: '3.8'

services:
  relay:
    build: .
    ports:
      - "50721:50721"  # Relay
      - "50722:50722"  # Administración
    volumes:
      - ./server.crt:/app/server.crt
      - ./server.key:/app/server.key
      - ./.env:/app/.env

  api:
    build: .
    command: python3 mock_api_server.py
    ports:
      - "443:443"

  stream-camera1:
    build: .
    command: python3 stream_server.py --device_id ${CAMERA1_DEVICE_ID} --port 8081
    ports:
      - "8081:8081"
    profiles:
      - camera1
```

### Uso

```bash
# Levanta los servicios principales
docker-compose up -d relay api

# Levanta los servidores de stream de las cámaras
docker-compose --profile camera1 --profile camera2 up -d

# Accede a los streams
# Cámara 1: http://localhost:8081/camera/video
# Cámara 2: http://localhost:8082/camera/video
```

---

## Parte 8: Integración con el NVR Frigate

El último paso fue integrar con Frigate para detección de objetos y grabación:

```yaml
# frigate.yml
cameras:
  front_door:
    ffmpeg:
      inputs:
        - path: http://stream-server:8081/camera/video
          roles:
            - detect
            - record
    detect:
      width: 1280
      height: 720
      fps: 5
```

---

## Análisis de seguridad

### Puntos fuertes de la implementación original

- Doble cifrado (TLS + AES-GCM)
- Claves por sesión (cambian en cada conexión)
- Cifrado autenticado como corresponde (modo GCM con AEAD)
- IVs incrementales (evitan la reutilización de IV)

### Debilidades descubiertas

- **Sin certificate pinning**: acepta certificados autofirmados, lo que permite MITM
- **Claves extraíbles**: inspeccionar la memoria en tiempo de ejecución con Frida expone las claves de sesión
- **Arquitectura de relay**: todo el video pasa por servidores chinos de terceros
- **Sin opción local**: el firmware original no tiene ninguna capacidad de streaming local

---

## Resumen de herramientas

### Herramientas que funcionaron

| Herramienta | Propósito | Resultado |
|------|---------|--------|
| Wireshark/tcpdump | Captura de red | Reveló la arquitectura de tres canales |
| Frida | Hooks en tiempo de ejecución | Capturó las claves AES-GCM, rastreó el descifrado |
| friTap | Extracción de claves TLS | Permitió descifrar el TLS en Wireshark |
| JADX | Decompilación del APK | Reveló los códigos de comando XMPP |
| binwalk | Análisis de firmware | Extrajo los certificados PEM |
| strings | Recolección de información | Encontró endpoints de API y dominios |
| picocom | Acceso por UART | Depuración del sistema en vivo |
| CH341A | Extracción de la flash | Dump de 8MB del firmware |

### Enfoques que fallaron

| Herramienta | Qué intenté | Por qué falló |
|------|-----------|---------------|
| unyaffs/yaffshiv | Extracción de YAFFS | El XR872 no usa YAFFS |
| mount/losetup | Montar el sistema de archivos | No hay sistema de archivos montable |
| Análisis criptográfico estándar | Descifrar el video | No detectó la segunda capa de AES-GCM |

---

## Lecciones aprendidas

### 1. Los dispositivos IoT suelen usar varias capas de cifrado

Descifrar el TLS no fue suficiente. Siempre verifica que los datos descifrados tengan sentido antes de dar por hecho que funcionó.

### 2. RTOS embebido != Linux

Las herramientas forenses estándar para sistemas de archivos Linux no aplican. Enfócate en el acceso por UART y en el análisis del sistema en vivo en lugar de la extracción offline.

### 3. Analizar la app móvil suele rendir más

El APK contenía la especificación completa del protocolo en el código Java decompilado. Poner hooks en las bibliotecas nativas con Frida reveló claves de cifrado y flujos de datos que habría tomado semanas descubrir solo con el análisis del firmware.

### 4. Documenta todo

La arquitectura de tres canales no era obvia con ningún método de análisis por separado. Solo al cruzar los logs de UART, las capturas de red y la decompilación de la app apareció el panorama completo.

### 5. Las caídas de la nube son una feature, no un bug

La caída de los servidores chinos que rompió mis cámaras terminó obligándome a construir una solución local superior, con más privacidad, menos latencia y ninguna dependencia de la nube.

---

## Conclusión

Lo que empezó como frustración con servidores en la nube poco confiables se convirtió en un proyecto completo de ingeniería inversa. El resultado es un sistema de cámaras totalmente local que:

- Funciona sin conexión a internet
- Soporta varias cámaras al mismo tiempo
- Se integra con el NVR Frigate para detección con IA
- Se puede desplegar con Docker para una configuración sencilla
- Da control total sobre todas las funciones de la cámara

Las cámaras que antes dependían de servidores chinos en la nube ahora funcionan por completo en mi red local, con todo el tráfico bajo mi control.

---

## Archivos y recursos

Puedes encontrar archivos útiles, sobre todo para configurar el stream localmente, y también el dump del firmware de la cámara aquí: [https://github.com/radzki/CloseliStreamServer](https://github.com/radzki/CloseliStreamServer)


## Trabajo futuro
 
Investigando el firmware, vi algunas strings interesantes como las de abajo, que sugieren que la cámara podría tener soporte para RTSP, después de todo. Pero tendría que averiguar cómo parchear la función para habilitarlo y volver a grabar el firmware.
```
└─$ strings 21cc00_app_xip_execute-in-place.bin | grep rtsp
rtsp_thread_create[%s].
rtsp_thread_create
%x: will release rtsp2mp4mgr...
%x: release rtsp2mp4mgr end
```


---

*Este proyecto se realizó para uso personal y con fines educativos. Asegúrate siempre de contar con la autorización correspondiente antes de hacer ingeniería inversa de productos comerciales.*
