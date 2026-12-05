---
title: "Cámara Closeli Parte 2: descifrando el relay remoto (o: cómo un string vacío que faltaba me costó semanas)"
description: "Haciendo ingeniería inversa de libtcpbuffer.so con Ghidra MCP para descubrir por qué el relay chino descartaba en silencio nuestra autenticación protobuf — y encontrando la causa raíz, vergonzosamente simple"
date: 2026-04-03
tags: [embedded, iot, reverse-engineering, ghidra, frida, security, protobuf]
---

## Introducción

En el [post anterior](/es/posts/reverse-engineering-eoolii-closeli-camera/), armé un reemplazo totalmente local para la infraestructura en la nube china de la cámara Closeli. Las cámaras ahora hacen stream directo a mi NVR Frigate a través de un servidor de relay local, sin depender de ninguna nube.

Pero había algo que me molestaba: el relay local requiere que la cámara y el cliente estén en la misma LAN. ¿Y el acceso remoto?

La app china usa un sistema de relay en el que tanto la cámara como el celular se conectan a un servidor en China, y el servidor hace de puente entre los dos. La cámara siempre está conectada al relay que tiene asignado. Si lograba conectar *mi* cliente a ese mismo relay — sin sacar a la app del celular — tendría acceso remoto al video y seguiría controlando la cámara desde la app oficial.

**El objetivo**: recibir el video de la cámara directamente desde el servidor de relay chino, sin interrumpir el canal de control de la app.

**El recorrido**: semanas depurando lo que parecía un problema de framing de WebSocket, hasta que Ghidra demostró que nunca fue un problema de WebSocket — y después encontrar un bug de encoding de una línea que venía corrompiendo, en silencio, cada uno de los intentos.

---

## Contexto: lo que ya se sabía

Del post anterior, el protocolo del relay ya estaba prácticamente mapeado:

```
┌──────────────────────────────────────────────────────────┐
│              RELAY PROTOCOL (from MITM + Frida)          │
├──────────────────────────────────────────────────────────┤
│  Connection 1 — Control Auth (type=6)                    │
│    Raw TLS → 4-byte length + protobuf Request            │
│    Sets up session, carries XMPP messages                │
│                                                          │
│  Connection 2 — Data (type=2)                            │
│    Raw TLS → 4-byte length + protobuf Request            │
│    Carries MediaPackage video/audio frames                │
└──────────────────────────────────────────────────────────┘
```

Frida ya había capturado el protobuf exacto que la app envía para la autenticación type=6 (haciendo hook a `wolfSSL_write` dentro de `libtcpbuffer.so`). El relay le respondía a la app con un protobuf de 63 bytes, que contenía `result=0` y un token de sesión.

Pero cuando yo enviaba los mismos bytes desde Python, el relay cerraba la conexión cada vez. En silencio. Sin error. Solo EOF.

La hipótesis de trabajo: el relay debía estar esperando un framing de WebSocket alrededor del protobuf. Al fin y al cabo, el endpoint wsrelay es `esd.icloseli.com:443` — un servidor HTTPS. Seguro espera frames binarios de WebSocket, ¿no?

---

## Parte 1: la pista falsa del WebSocket

Pasé bastante tiempo probando variantes de framing de WebSocket:

| Intento | Resultado |
|---------|--------|
| Biblioteca `websockets` de Python, frame binario | Timeout (servidor en silencio) |
| Frame binario enmascarado a mano (0x82 + máscara) | Timeout |
| Frame binario sin máscara a mano | Error "not masked" |
| Frame TEXT con el protobuf adentro | Error de parseo de JSON |
| Distintos valores de SNI en TLS | Ningún cambio |

El login en JSON por WebSocket sí funcionaba: envías `{"type":1, "token":"...", "deviceid":"ANDRC_xxx"}` como frame TEXT y recibes `{"result":0,"xmppSupport":true}` de vuelta. Pero los frames binarios con protobuf se ignoraban siempre.

En algún momento tuve suerte y vi una respuesta de 63 bytes del servidor — exactamente el tamaño de la respuesta de autenticación que Frida había capturado de la app real. ¿Pero solo con el framing WS binario enmascarado correcto? ¿O solo a veces? Los logs no eran lo suficientemente buenos como para estar seguro.

Aquí es donde la investigación se estancó.

---

## Parte 2: Ghidra MCP — análisis estático a escala

Con el enfoque dinámico trabado, cambié a análisis estático. La biblioteca nativa `libtcpbuffer.so` contiene toda la lógica del relay, y ya la tenía cargada en Ghidra. Lo que no había intentado era rastrear metódicamente el camino del código desde "la app quiere conectarse" hasta "se envía el protobuf".

Configuré **GhidraMCP** — un puente que expone el decompilador de Ghidra vía MCP (Model Context Protocol), y que le permite a un asistente de IA consultar funciones, decompilar código y hacer referencias cruzadas de strings directamente desde la conversación. Con Ghidra corriendo y el proyecto de `libtcpbuffer.so` abierto, pedidos como "decompila `TCPBufferCBWebSocketCommonProc`" o "lista todos los strings que contengan 'websocket'" devolvían pseudocódigo C decompilado en segundos.

Esto cambió el ritmo de forma drástica. En vez de pasar minutos navegando la interfaz de Ghidra, podía rastrear cadenas de llamadas en lote.

---

## Parte 3: siguiendo el rastro

La pregunta clave era: **¿dónde se envía realmente el protobuf?**

Empezando por el loop principal:

```
LoopReadProc → NonBlockingReadWriteProc → InteractWithServer
```

`InteractWithServer` era la función crítica. Adentro hay una bifurcación según `this + 0x8c` — una flag booleana. Cuando vale 1, estamos en "modo relay WebSocket". Cuando vale 0, estamos en "modo relay raw".

Y aquí viene la sorpresa: **las dos ramas llaman a `NonBlockingSSLWrite` → `wolfSSL_write`**.

No se arma ningún frame de WebSocket ahí. El protobuf va directo al socket TLS en ambos casos.

La confirmación vino de `SetRelayMessageRequestCmd` — la función que construye el protobuf type=6. Arma el mensaje y se lo pasa a `NonBlockingSSLWrite`. Sin framing WS. Sin capa intermedia. TLS puro.

Y después `GetConnectedIP` reveló el resto: cuando `this + 0x8c = 1` (modo WebSocket), la IP del relay viene de `HandleAssignRelayIp`, que parsea un campo JSON en la respuesta de la sesión WebSocket que contiene `relayhost` y `relayport`. La conexión WebSocket con wsrelay sirve para *negociar* a qué relay conectarse, y luego la autenticación protobuf de verdad va a esa IP de relay por una conexión TLS raw *separada*.

```
App flow (real architecture):
  1. WebSocket JSON login to wsrelay
       → {"result":0, "xmppSupport":true}
       → JSON response: {"relayhost":"<relay_ip>","relayport":"50321",...}
  2. Raw TLS to relayhost:relayport
       → 4-byte-length + protobuf Request(type=6, ...)
       → protobuf Response(result=0, session_token, ...)
  3. Raw TLS to same relay (type=2)
       → protobuf Request(type=2, ipcam_id, ...)
       → MediaPackage video frames
```

El WebSocket es solo para el login en JSON y para el relay de mensajes XMPP. La autenticación real en el relay — tanto type=6 como type=2 — va por TLS raw a una IP de relay a la que la cámara ya está conectada.

Estaba enviando el protobuf al endpoint equivocado.

---

## Parte 4: el problema real (y no era el endpoint)

Con esto claro, escribí `test_type6_auth.py`: saltarse el WebSocket por completo, llamar a `getRelayIPList` para averiguar a qué IP de relay está conectada la cámara en ese momento y enviar ahí el protobuf type=6 por TLS raw.

Resultado: la conexión se seguía cerrando al instante.

Bueno. El relay espera pacientemente si no le mandamos nada (probado: conectar, esperar 10 segundos, el servidor mantiene la conexión abierta). Pero en el momento en que mandamos nuestro protobuf, la cierra. El encoding tenía que estar mal.

Imprimamos exactamente lo que estamos enviando, campo por campo:

```
field  1 (string, 24B): "user@example.com"
field  3 (string, 18B): "ANDRC_xxxxxxxxxxxx"
field  4 (string, 18B): "ANDRC_xxxxxxxxxxxx"
field  5 (string, 31B): "{timestamp}_{camera_id}.raw"
field  6 (string, 12B): "ipcamcodec01"
field  7 (varint):       6
field  8 (varint):       1
field  9 (string, 4B):  "13.1"
field 11 (string, 9B):  "websocket"
field 13 (string, 32B): <token>
field 15 (string, 32B): <unified_id>
field 16 (varint):       4
field 20 (string, 12B): "xxxxxxxx-xxx"
field 25 (string, 8B):  "<uid>"
field 27 (varint):       0
```

Falta el campo 2.

El campo 2 es la contraseña. Debería ser un string vacío (`""`). La función auxiliar `pb_string` tenía una guarda:

```python
def pb_string(field_num, value):
    if not value:
        return b''   # <-- el bug
    ...
```

Un string vacío es falsy en Python. Así que `pb_string(2, "")` devolvía `b''`. El campo 2 nunca se incluyó en ningún protobuf que enviamos. Nunca. En ninguna sesión. En ninguno de los intentos anteriores.

El relay — que implementa validación al estilo proto2 — esperaba que TODOS los campos declarados estuvieran presentes. Cuando faltaba el campo 2, rechazaba el mensaje cerrando la conexión. Sin mensaje de error. Solo EOF.

La solución: dos bytes. `\x12\x00` — el tag del campo 2 (string) seguido de longitud cero.

```python
def pb_string(field_num, value):
    encoded = value.encode('utf-8') if isinstance(value, str) else value
    tag = (field_num << 3) | 2  # wire type 2 = length-delimited
    return encode_varint(tag) + encode_varint(len(encoded)) + encoded
    # Ahora emite correctamente \x12\x00 para strings vacíos en vez de nada
```

---

## Parte 5: funciona

```
[20:35:12] Connecting raw TLS to <relay_ip>:50321...
[20:35:12] TLS connected. Cipher: TLS_CHACHA20_POLY1305_SHA256, Version: TLSv1.3
[20:35:12] Sent type=6 auth (238B)
[20:35:12] Received: 63B

=== PARSING TYPE-6 RESPONSE ===
field 1 (varint): 2           ← message_type = RESPONSE
field 3 (varint): 2           ← ...
Response.result = 0           ← SUCCESS
Response.server_time = "<timestamp>"
Response.cloud_token = "<session_token>"
Response.field7 = 4           ← head_len
Response.field12 = 2

*** RESULT = 0: AUTH ACCEPTED ***
[20:35:17] Server PING → sending PONG
[20:35:22] Server PING → sending PONG
```

El relay aceptó la autenticación. La conexión se mantiene viva. El servidor manda pings cada 5 segundos, exactamente como en una sesión real.

La autenticación type=2 contra el mismo relay también funcionó de inmediato una vez corregido el encoding. Las dos conexiones estables, con ping/pong corriendo.

---

## Parte 6: el cliente de doble conexión

Con los dos caminos de autenticación funcionando, construí `relay_remote_client.py` — un cliente que:

1. Inicia sesión en la API de Closeli para obtener un token
2. Consulta `getRelayIPList` para encontrar el servidor de relay actual de la cámara
3. Abre una conexión de control type=6 (TLS raw) y se autentica
4. Abre una conexión de datos type=2 (TLS raw) y se autentica
5. Corre loops de ping/pong en ambas conexiones en hilos en segundo plano
6. Guarda en disco los frames MediaPackage que llegan y los sirve por HTTP (MJPEG)

```
Client                     Chinese Relay               Camera
  │                              │                        │
  │──── raw TLS type=6 auth ────>│                        │
  │<─── result=0, session ───────│                        │
  │                              │                        │
  │──── raw TLS type=2 auth ────>│                        │
  │<─── result=0 ────────────────│                        │
  │                              │                        │
  │──── LIVE_VIEW (xmpp) ───────>│───── relay ───────────>│
  │                              │<──── MediaPackage ─────│
  │<──── video frames ───────────│                        │
```

Las llamadas a la API:

```python
# Login
POST https://api.icloseli.com/core/v1/auth/login
Content-Type: application/x-www-form-urlencoded
Params: client_id, device_id, device_name, email, login_type=0, password, sig

# Encontrar el relay de la cámara
POST https://esd.icloseli.com/lookup/v6/getRelayIPList
Params: device_list=[{"device_id":"xxxxS_xxxxxxxxxxxx"}], productKey, sig
→ returns: { "data": { "xxxxS_...": [{"public_ip":"<relay_ip>","download_port":"50321",...}] } }
```

El algoritmo de firma (MD5V3) ya lo había descifrado en la sesión anterior, así que esto fue sencillo.

---

## Lo que todavía falta

Las dos conexiones con el relay se autentican sin problema y se mantienen vivas. Pero la cámara no empieza a mandar video hasta que recibe un mensaje XMPP LIVE_VIEW. Ese mensaje tiene que enrutarse a través del relay hasta la cámara.

Enviar mensajes protobuf `MessageCmd` o `ServerCmd` por la conexión type=6 hace que el relay la cierre al instante — ninguno de los dos formatos se acepta ahí. La conexión type=6 parece manejar solo autenticación + ping/pong, no el reenvío de XMPP.

La teoría principal es que LIVE_VIEW tiene que ir por el canal JSON del WebSocket (por donde lo envía la app real), y no por la conexión TLS raw type=6. Esa es la próxima pieza por resolver — ya sea capturando el mensaje WebSocket exacto con Frida, o sniffeándolo mientras la app real se conecta.

Otra opción: simplemente robar la sesión cuando la app del celular ya esté haciendo stream. Si el celular ya envió LIVE_VIEW y la cámara ya está mandando video al relay, una conexión type=2 con la autenticación correcta podría empezar a recibir frames de video de inmediato, sin necesidad de que nosotros enviemos LIVE_VIEW. Todavía no lo probé.

---

## Lecciones aprendidas

### 1. "WebSocket" fue la hipótesis equivocada desde el principio

Toda la evidencia apuntaba al framing de WebSocket como culpable. Pero Ghidra mostró el camino del código con claridad: `InteractWithServer` → `NonBlockingSSLWrite` → `wolfSSL_write`. Bytes crudos a un socket TLS. El WebSocket es solo para el JSON. Contrastar la hipótesis con el binario me habría ahorrado semanas.

### 2. Una falla silenciosa es la más peligrosa

El relay cerraba la conexión sin enviar ningún error. Ningún "400 Bad Request". Ningún "missing field". Solo EOF. Eso hacía imposible distinguir entre "endpoint equivocado", "versión de TLS equivocada", "encoding de protobuf equivocado" y "parámetros de autenticación equivocados". Todo se veía igual. La solución fue eliminar variables de a una — y, al final, imprimir los bytes exactos que se estaban enviando.

### 3. Los strings vacíos falsy de Python te van a arruinar el día

`if not value: return b''` es razonable para la mayoría de los casos. Para un protocolo binario que exige que cada campo opcional esté presente de forma explícita (semántica de proto2), es catastrófico. La guarda correcta es `if value is None`.

### 4. GhidraMCP cambia las reglas del juego del análisis

Poder correr 20 consultas a Ghidra en una conversación — decompila esta función, busca las xrefs a ese string, busca funciones que coincidan con este patrón — sin cambiar de ventana ni esperar a que la interfaz se ponga al día, hizo posible rastrear la cadena de llamadas completa en una sola sesión. La combinación de análisis estático (Ghidra) y dinámico (Frida) es poderosa; sumarle herramientas conversacionales al lado estático lo hizo drásticamente más rápido.

---

## Referencia del protocolo

Para que quede completo, los campos protobuf que el relay realmente exige:

**Type=6 (sesión de control)**:
```
user_name(1)=email, password(2)="" (MUST be present!),
device_name(3)=ANDRC_xxx, device_id(4)=ANDRC_xxx,
file_name(5)="{timestamp}_.raw", key(6)="ipcamcodec01",
type(7)=6, use_zlib(8)=1, version(9)="13.1",
channel_name(11)="websocket", cloud_token(13)=api_token,
unified_id(15)=email+timestamp, head_len(16)=4,
product_key(20)="xxxxxxxx-xxx", room_id(25)=uid, channel_no(27)=0
```

**Type=2 (sesión de datos)**:
```
user_name(1)=email, password(2)="" (MUST be present!),
device_name(3)=ANDRC_xxx, device_id(4)=ANDRC_xxx,
file_name(5)="{timestamp}_{camera_id}.raw", key(6)="ipcamcodec01",
type(7)=2, use_zlib(8)=1, version(9)="13.1",
channel_name(11)="720p", ipcam_id(12)=camera_device_id,
cloud_token(13)=api_token, unified_id(15)=email+timestamp,
head_len(16)=4, video_width(18)=960, video_height(19)=540,
product_key(20)="xxxxxxxx-xxx", product_secret(21)=secret,
is_manage_event(22)=0, channel_no(27)=0,
flow_info(28)="tId=ANDRC_xxx;nt=1;tt=1;nst=1;ver=13.1;did=ANDRC_xxx"
```

**Respuesta de autenticación** (63 bytes):
```
RelayMessage { message_type=2 (RESPONSE) }
Response { result=0, server_time="<ms timestamp>", session_id=0,
           cloud_token=<echoed back>, field7=4, field12=2 }
```

---

## Código

El código de este proyecto está en [https://github.com/radzki/CloseliStreamServerRemote](https://github.com/radzki/CloseliStreamServerRemote).

---

*Este proyecto se realiza para uso personal y con fines educativos, en hardware de mi propiedad. El objetivo es tener control local de mis propias cámaras, no acceder a la infraestructura de nadie más.*
