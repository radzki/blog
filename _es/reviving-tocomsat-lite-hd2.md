---
title: "Dándole manos y ojos a Claude: reviviendo un receptor satelital Tocomsat muerto"
description: "Cómo preparé un receptor satelital Tocomsat Duplo Lite HD2 (Sunplus SPHE1506) muerto para que una IA pudiera encenderlo, verlo, hablarle y presionar sus botones — y lo que hicimos los dos con eso: IPTV de cualquier proveedor Xtream Codes, actualizaciones directo desde GitHub con un cliente TLS de 50 KiB y la corrección de un bug del firmware que borraba la configuración"
date: 2026-12-05
tags: [embedded, firmware, reverse-engineering, mips, ecos, iptv, e-waste, ai]
---

## Introducción


Tengo un Tocomsat Duplo Lite HD2 que me regaló alguien hace un tiempo. Es uno de esos receptores satelitales que se vendieron por montones en Brasil y que dejaron de servir el día en que el servicio detrás de ellos desapareció. Enchúfalo hoy sin la tarjeta SIM (yo perdí la mía) y te recibe con esto:

```
Security Error (4)
```

No hay nada roto. La CPU funciona, la salida HDMI funciona, el puerto de red funciona. Un servidor desapareció, el fabricante desapareció con él, y un hardware en perfecto estado se convirtió en basura.

Estoy HARTO de la basura electrónica (para ser honesto, nunca tiro aparatos electrónicos. No llega a ser acumulación compulsiva, pero sí podría decir que tengo más cosas de las que me gustaría...). En fin, decidí que este no iba a terminar en la basura.

**El objetivo**: hacer que el aparato vuelva a ser útil como cliente IPTV para un proveedor que *yo* elija (bueno, y ahora *tú*), sin nada en el medio, y publicarlo para que los aparatos de otras personas también puedan volver a la vida.

**El resultado**: [LiteHD2-revival](https://github.com/radzki/LiteHD2-revival) — un firmware modificado que se instala desde una memoria USB. TV en vivo, películas y series de cualquier suscripción Xtream Codes, la configuración del proveedor escrita en el propio aparato y actualizaciones descargadas directamente desde la página de releases de GitHub.

**La parte honesta**: no lo hice solo. Lo hice con Claude (el modelo de Anthropic, corriendo como Claude Code en mi PC), y no lo habría logrado sin él. Quizás sí, pero me habría tomado *años*, y esto tomó días. Bueno, ya había explorado esta placa hace unos 2 años, pero me topé con una pared al hacer binwalk del firmware y lo dejé de lado. Esta vez quería probar el modelo más reciente de Claude, y la mayor parte de la lectura del desensamblado, del diseño de los parches y del C en el repositorio es trabajo de Claude.

Lo que hice yo fue otra cosa, y para mí es la parte más interesante del proyecto: armé el banco de trabajo que le permitió a una IA explorar un hardware *por sí misma*. Podía cortar la corriente, mirar la pantalla, leer la consola, escribir en la RAM y presionar las teclas del control remoto, ver qué pasaba e intentarlo de nuevo. Yo sostuve el cautín, el osciloscopio y el multímetro, tomé las decisiones y desconecté las cosas cuando todo se apagaba (tal vez debería construir un brazo robótico para automatizar eso también).

Así que este post trata de las dos cosas: el banco de trabajo y lo que salió de él.

![Menú principal](https://raw.githubusercontent.com/radzki/LiteHD2-revival/main/docs/menu.jpg)

**El aparato**:
- **SoC**: Sunplus SPHE1506 (MIPS32, little-endian)
- **SO**: eCos, un único blob grande enlazado estáticamente, dividido en módulos comprimidos con LZMA
- **Almacenamiento**: flash SPI NOR de 16 MiB
- **Firmware**: `LITE_HD2_1.80`

---

## Parte 1: El ciclo de retroalimentación

Este es el sistema de retroalimentación que armé para que Claude explorara el hardware.

La idea detrás de él: una IA que solo puede leer un volcado del firmware puede decirte lo que el código *probablemente* hace. Para descubrir lo que *realmente* hace, necesita ejecutar cosas en el aparato y observar el resultado. Cada pieza de abajo cierra un hueco en ese ciclo.

```
                                   ┌──────────────────────────┐
  red ──[ enchufe smart ]─────────►│ energía                  │
                                   │                          │
  PC ──[ cable RS232 ]──► Q7 ─────►│ UART RX     Tocomsat     │
  PC ◄──[ Arduino Nano ]◄── R146 ──│ UART TX     Lite HD2     │
                                   │                          │
  PC ──[ HTTP: WebRemote ]────────►│ teclas del control       │
  PC ◄──[ captura HDMI ]◄──────────│ imagen                   │
                                   └──────────────────────────┘
```

### El volcado (el camino de vuelta)

Antes que nada: la flash SPI (una GD25Q128C, de 16 MiB), leída en el circuito con un CH341A y una pinza, dos veces, con ambas lecturas idénticas. Cada imagen construida después es un parche sobre este archivo, y también es el botón de deshacer.

### Energía: un enchufe inteligente

Un enchufe Wi-Fi Tuya en la alimentación del aparato, controlado por la red local con un pequeño script (`boxpower.sh on | off | cycle 3`). Parece trivial. Es la pieza que permite que el ciclo funcione sin que yo esté en la habitación: un aparato colgado está a un comando de volver a empezar desde cero, y los logs de arranque se pueden capturar desde el primer byte.

### Oídos: un Arduino Nano en el pin TX del SoC

El aparato tiene un conector RS232 atrás, y sí imprime un log de arranque a 115200. Los cuatro pads vacíos en la placa parecían el header UART obvio y no lo eran: llevan al footprint de un chip de 28 pines que nunca se montó.

El conector RS232 tiene su propio problema. Su convertidor de nivel está hecho con dos transistores, y con un cable normal de tres hilos la salida del propio aparato vuelve a su entrada. En cuanto se desbloquea el monitor de depuración, hace eco de un salto de línea, escucha su propio eco, hace eco de eso y se ahoga en una tormenta sin fin.

La solución fue dejar de usar el conector para leer. Nada sofisticado: con el multímetro en modo continuidad seguí la salida RS232 hacia atrás, desde el conector, pasando por la etapa de transistores, hasta el SoC, y encontré el punto *antes* del transistor donde la señal todavía es la lógica de 3,3 V del propio chip. Ese punto es el pad de una resistencia (R146). Soldé un cable ahí y lo conecté a un Arduino Nano con su pin de reset conectado a tierra. Un Nano mantenido en reset es solo un adaptador USB-serial, que era todo lo que necesitaba: una derivación limpia, a nivel lógico, de lo que dice el chip, antes de la parte que causaba problemas.

Una noche entera de "el aparato está mudo" resultó ser un cable de tierra defectuoso. El hardware te mantiene humilde.

### Voz: el cable RS232, en un solo sentido

La escritura sigue pasando por el conector RS232, con solo dos cables: el pin de transmisión del PC y tierra. El pin de recepción del cable queda desconectado, así que no hay nada que vuelva. El transistor de recepción del aparato (Q7) se encarga de convertir el nivel.

Lectura por un adaptador, escritura por el otro. Con eso, el monitor oculto del firmware se vuelve usable: escribe `mon` para desbloquearlo, limpia una bandera para habilitar la consola, y luego

```
MN> ew 0x80c4392c        # leer memoria
MN> rw 0x80601310 0      # escribir memoria
```

Escribir en memoria es lo más importante. Significa que un parche se puede probar con el aparato funcionando, en la RAM, **sin grabar nada en la flash**. Cada cambio de este proyecto se aplicó primero así, se observó, y solo después se incorporó a una imagen.

### Dedos: el control remoto web del propio firmware

El firmware original trae un pequeño servidor HTTP llamado "WebRemote" con un endpoint `/api/ir/<key>`. Así que presionar una tecla del control es un `curl`:

```bash
curl -b "$COOKIE" -d '' http://box/api/ir/enter
```

Hay incluso un script que escribe texto en el teclado en pantalla moviendo el cursor por una cuadrícula de 10x4: 131 pulsaciones para una dirección de servidor.

### Ojos: una capturadora HDMI barata

Una captura de fotograma con `ffmpeg` desde una capturadora USB después de cada tanda de teclas. Claude lee imágenes, así que "presiona OK, mira la pantalla, decide qué hacer después" se volvió un paso normal. Es lento y es maravilloso: más de una vez detectó una pulsación perdida solo con mirar.

### El ciclo y sus reglas

Todo junto:

1. leer el código en el volcado y formar una teoría
2. aplicar un parche en la RAM a través del monitor
3. presionar teclas, capturar la pantalla, leer la consola
4. si funciona, incorporarlo a una imagen; si el aparato se cuelga, apagar y encender el enchufe

Y las reglas que puse, porque un ciclo que puede grabar la flash merece algunas:

- **Cualquier cosa que grabe la flash necesita mi aprobación explícita**, cada una de las veces. Claude llevaba el aparato hasta la confirmación "Sim / Não" y se detenía ahí hasta que yo respondiera.
- **Primero la RAM**, la flash al final.
- **Publicar me toca a mí**: los commits y releases salen con mi nombre, bajo mi palabra.
- El proveedor es sensible a la cantidad de solicitudes, así que solo solicitudes sueltas, nunca polling.

Ese último tipo de regla importa más de lo que parece. El ciclo es rápido e incansable; no todo lo que toca es tuyo para romperlo.

---

## Parte 2: Security Error (4)

El mensaje viene de una función por la que pasan todas las ventanas emergentes. Le pide un código a una rutina de "estado de seguridad" y, si el código no es cero, lo que fuera que la ventana quería decir se reemplaza por `Security Error (n)`:

| Código | Significado |
|---|---|
| 1 | falló el desafío/respuesta con un chip en el bus I2C |
| 3 | algunos bits de registros del SoC no son los que deberían |
| 4 | la tarjeta SIM no respondió |

Es el código 4: el aparato quiere su tarjeta SIM, y la única función de la tarjeta era identificar el aparato ante un servicio que ya no existe. Un `jal` reemplazado por `move v0, zero` y los íconos del menú principal vuelven a abrirse.

El firmware también tenía más cosas corriendo en segundo plano de lo que esperaba. Clientes de card sharing, hilos consultando media docena de hosts de DNS dinámico, un hilo del sintonizador reconfigurando el LNB cada pocos segundos, y un hilo que periódicamente le pide a un servidor remoto una dirección de destino, un rango de puertos y una cantidad de paquetes, y luego envía UDP hacia allá durante hasta diez minutos. Te dejo a ti decidir para qué sirve eso... Todo eso queda desactivado en la imagen modificada.

---

## Parte 3: Un traductor que vive dentro del aparato

El firmware tiene una interfaz de IPTV decente: una vista de TV en vivo con categorías y cuadrículas de películas y series con portadas, temporadas y episodios. Espera una API privada muy específica del otro lado.

Nuestra primera versión ponía un pequeño proxy en un servidor mío, que hablaba esa API privada con el aparato y Xtream Codes con el proveedor. Funcionaba, pero significaba que cada aparato del mundo dependería de mi servidor. Es exactamente el tipo de dependencia que mató a estos aparatos en primer lugar.

Así que la traducción tenía que mudarse *dentro* del aparato.

El plan: escribir C, compilarlo para MIPS, ponerlo en un rincón libre del firmware y redirigir los cinco lugares donde el código de IPTV llama a su función auxiliar de peticiones HTTP. El aparato pide "la lista de canales", nuestro código le pide `get_live_streams` al proveedor, reescribe el JSON en la forma que espera la interfaz y se lo devuelve.

La primera ejecución tumbó el aparato feo:

```
Exception num [4], cause: Address error Load
EPC 0x8333CADC   BADADDR 0xFFFF8002   s6 = 2
```

Mira `s6`. El firmware mantiene una dirección base de registros de hardware (`0xBFFE8000`) en el registro `$s6` **todo el tiempo**, y los manejadores de interrupciones la usan sin cargarla. El C compilado usaba `s6` como un registro callee-saved común, llegó una interrupción, y hasta ahí llegamos.

clang no tiene `-ffixed-s6` para MIPS. La solución es fea y efectiva: compilar a ensamblador, renombrar cada `$22` a `$30` y hacer fallar el build si alguna instrucción del binario final todavía toca `s6`, `gp`, `k0` o `k1`.

Algunas otras cosas con las que tuvo que lidiar el traductor:

- **Memoria**. El catálogo completo de películas de un proveedor son decenas de megabytes de JSON. El aparato no puede guardar eso, mucho menos convertirlo en un árbol. El traductor recorre el JSON como un stream y se queda solo con las 500 películas o 300 series más recientes de una categoría a la vez.
- **Temporadas**. La interfaz acepta como máximo 30 episodios por entrada de temporada, así que las temporadas largas se ofrecen por partes: "2 (1-30)", "2 (31-60)".
- **Configuración**. Había un submenú de configuración de proxy que nadie necesita. Sus cuatro filas de texto ahora son *Servidor IPTV*, *Usuario*, *Senha* y *Formato*, guardadas por el propio código de configuración del firmware.

Todo esto ocupa unos 17 KiB.

---

## Parte 4: "¿Seguro que no hay forma de descargar por HTTPS?"

El aparato tiene un menú de actualización que descarga un archivo de descripción y luego una imagen completa. Quería que apuntara a la página de releases de GitHub, para que ningún servidor mío participara tampoco en las actualizaciones.

El firmware sí tiene TLS: OpenSSL 0.9.8l, que llega como máximo a TLS 1.0. GitHub corta la conexión de inmediato.

Claude había descartado esa posibilidad ("el aparato solo habla HTTP") y ya estaba diseñando una forma de rodearla. Le hice la pregunta del título de esta sección, y la respuesta honesta resultó ser: hay una forma, solo que da trabajo. El aparato necesita su propio cliente TLS 1.2. Esta es la parte en la que el humano en el ciclo se gana su lugar: no por saber la respuesta, sino por no aceptar la primera.

**Buscando espacio.** La imagen prácticamente no tiene espacio libre. Pero el firmware carga con un montón de aplicaciones multimedia muertas, y una de ellas (Kartina TV) es un bloque de código autocontenido de 90 KiB. Claude la quitó de la tabla de aplicaciones y llenó el bloque con instrucciones `break`, y usamos el aparato así durante un tiempo, como canario. Nunca se ejecutó nada ahí. 90 KiB de terreno libre.

**Construyéndolo.** [BearSSL](https://bearssl.org/) está hecho para esto. Con exactamente una cipher suite (ECDHE sobre P-256, ChaCha20-Poly1305, SHA-256) y verificación de firmas RSA/ECDSA, el cliente, incluyendo nuestro código HTTP, ocupa unos 50 KiB. Esta vez necesita GCC (que *sí* puede reservar un registro), nada de `.bss` (el espacio después del binario no se pone a cero) y su propio `memcpy`, porque GCC, muy servicial, convierte un bucle de `memcpy` escrito a mano en una llamada a `memcpy`.

Antes de acercarse al aparato, Claude ejecutó exactamente el mismo binario bajo `qemu-mipsel`, con el `socket`/`connect`/`read`/`write` del firmware mapeados a la libc. Eso atrapó la mayoría de los bugs tontos en el PC, y no en un aparato que hay que apagar y encender después de cada uno.

**La primera descarga real tumbó el aparato.** La verificación funcionó, la descarga de 16 MiB funcionó y, justo después: excepción de CPU. La página de actualización hace su trabajo desde un temporizador de la interfaz, y nuestro código bloqueó ese temporizador durante 84 segundos; la cola de mensajes del hilo principal se desbordó y todo se fue cuesta abajo desde ahí. La solución fue hacer lo que hace el código original: un trozo de 64 KiB por cada tick del temporizador. Misma velocidad, la barra de progreso avanza, nada se queda sin atender.

Una limitación que quiero dejar clara: el cliente **no** valida el certificado del servidor. No hay un almacén de certificados de confianza en el aparato, y no quisimos fingir lo contrario con una solución a medias. La conexión está cifrada, lo que protege contra una red curiosa, pero no contra un atacante activo. Está escrito en el README.

Con HTTPS funcionando, otra función salió barata: un hilo en segundo plano le pregunta a GitHub cada seis horas si hay una versión más nueva y, si la hay, el texto en el centro del menú principal cambia a "Nova versão 3.02 em Utilitários". Nunca instala nada por su cuenta.

---

## Parte 5: El bug que se comía la configuración

Dos veces durante el proyecto, la configuración del proveedor escrita en el aparato simplemente desapareció después de reiniciar. Teníamos teorías. Durante un tiempo, la hipótesis de trabajo de Claude fue "se pierde cuando sube el número de versión", lo que coincidía con cuatro de cuatro observaciones y era completamente falso.

La causa real es un bug en el firmware original:

1. La configuración se guarda en grupos. Junto a ellos se guarda un checksum de tres de los grupos.
2. Al arrancar, si el checksum guardado no coincide, el firmware carga los valores de fábrica para **todo** y los graba de inmediato en la flash.
3. Guardar *un* grupo recalcula el checksum desde la RAM, incluyendo bytes de *otro* grupo que se cambiaron en la RAM pero nunca se guardaron.

Entonces: algo cambia un byte del grupo A sin guardarlo, tocas el ajuste de contraste (se guarda el grupo B y se reescribe el checksum) y el aparato se reinicia antes de que el grupo A se guarde. En el siguiente arranque el checksum no coincide, y toda la configuración que hayas hecho desaparece. Una actualización solo aporta el reinicio; un corte de luz funciona igual de bien.

Una vez entendido eso, reproducirlo tomó un byte modificado en la RAM, una pulsación en la página de AV y un corte de corriente. Configuración borrada, a pedido.

La corrección es una sola instrucción. La rutina del checksum termina así:

```
xor   v0, v1, v0      ; guardado ^ calculado
sltiu v1, v1, 1       ; guardado == 0 ?
movz  a0, v1, v0      ; coincide -> "nunca escrito", si no 1
```

Cambia el `movz` por un simple `move a0, v1` y la rutina solo informa "esta área nunca se escribió", que sigue cargando los valores de fábrica, mientras que un área cuyo checksum no coincide se carga tal como está. El siguiente guardado vuelve a escribir un checksum correcto. La misma reproducción en el firmware modificado: el aparato vuelve directo a la TV en vivo.

Este bug probablemente ha estado borrando contraseñas de Wi-Fi y listas de canales de la gente durante toda la vida del producto.

---

## Parte 6: El ensayo general

Publicar una imagen que solo corrió en un aparato lleno de nuestros experimentos sería hacer trampa. Así que la última prueba fue la que haría un desconocido:

1. Grabar de vuelta el volcado **original** con la memoria USB. El aparato muestra `Security Error (4)` otra vez. Bien, así es como se ve el aparato de todos los demás.
2. Descargar `rom.bin` de la página de releases de GitHub, verificar el SHA-256 y ponerlo solo en una memoria USB FAT32 como `recovery/rom.bin`.
3. Encender. El bootloader muestra un porcentaje durante unos cinco minutos y termina con "Upgrade Success".
4. Sacar la memoria USB y encender: menú principal, en portugués, sin error de seguridad.
5. Escribir servidor, usuario y contraseña con el teclado en pantalla. La TV en vivo se reproduce. Las películas y series cargan.

Pasó. La imagen del release tiene las áreas donde mi aparato guardaba sus propios datos rellenas con `FF`, y esta fue la primera vez que esas áreas en blanco corrieron en hardware real.

---

## Lo que salió mal

Sería deshonesto presentar esto como un camino limpio. Algunos de estos errores son míos, otros son de Claude, y creo que la lista es más útil con los nombres.

### Un patrón muy prolijo que era pura coincidencia (Claude)

"La configuración se pierde cuando sube la versión" estaba respaldado por todas las observaciones que teníamos. Lo que resolvió la cuestión fue leer el código que carga la configuración y luego reproducir la pérdida a propósito. Hay que reconocer que Claude marcó el patrón como no comprobado cada vez que lo mencionó, y lo abandonó en cuanto llegó la evidencia.

### Bloquear un temporizador de la interfaz durante un minuto y medio (Claude)

La primera descarga por HTTPS funcionó, en el sentido de que el archivo llegó. Después el aparato se cayó. Un firmware construido alrededor de un bucle de mensajes no te perdona que no retornes.

### Un one-liner de shell que se saltó la pulsación (Claude)

`n=$(grep -c ...) && press_key` no presiona la tecla cuando la cuenta es cero, porque `grep` sale con código 1. Dos confirmaciones de grabación en la flash nunca se enviaron, y durante un tiempo la culpa recayó en la imagen.

### Apagar el aparato durante el arranque (Claude)

Una verificación defectuosa de "¿se colgó?" cortó la corriente tres veces mientras el aparato todavía estaba arrancando. Nada murió, pero enturbió la investigación de la pérdida de configuración durante un día.

### Volcar memoria a través del monitor (Claude)

Unas cincuenta lecturas seguidas y el firmware imprime `ISR/DSR code ... will lock the system`, y luego hace exactamente eso. Sin imagen, sin red, sin consola hasta el siguiente apagado y encendido. Un puñado de lecturas por arranque está bien. Cientos, no.

### Confiar en que el aparato iba a encender (yo)

El bootloader original a veces se queda trabado justo al encender, antes de leer nada: sin imagen, nada. Desconecté todo y esperé treinta segundos, dos veces, convencido de que lo habíamos brickeado. Es el loader original, pasa más cuando el aparato estuvo apagado un tiempo, y tres segundos apagado y volver a encender lo resuelve. Ahora está en las instrucciones de instalación, porque alguien que recién empieza *se va* a topar con eso.

### El cable de tierra defectuoso (yo)

Ver la Parte 1. Una noche de silencio.

---

## Lo que pienso de trabajar así

Bueno. El uso de IA todavía puede ser polémico, y el tema da para varios posts, que pienso escribir en algún momento, si a alguien le interesa. Por ahora, mis dos centavos, desde el punto de vista de la ingeniería de software: los LLMs le quitaron la gracia a chocar contra una pared durante horas, no poder resolver el problema, cerrar la computadora, comer algo, cortar el pasto, darte una ducha y MILAGROSAMENTE, de la nada, que la solución aparezca en tu cabeza. Eso era divertido. No chocar contra la pared, sino la sensación de satisfacción cuando resuelves el problema. Eso ya no pasa. Tenemos un compa de Stack Overflow que te da la respuesta (bueno, más precisamente, escribe la respuesta directamente en el código).

Así que, mientras esa parte se fue, otra ocupó su lugar (al menos en mi caso, porque tengo muchos hobbies): prototipado rápido, derribar viejas "paredes imposibles" (como la exploración del firmware de este proyecto, por ejemplo) y, lo más importante, *aprender cosas nuevas*. El mayor obstáculo para mí, al explorar hobbies, siempre fue la curva de aprendizaje de algunos de ellos. Ya tenía que usar la mayoría de mis neuronas para resolver cosas en el trabajo, así que, cuando empezaba un proyecto personal, no siempre quería aprender por completo un área de conocimiento muy específica. Quería relajarme creando. Eso es lo que la IA me está dando en este momento. La alegría de aprender *fácilmente* lo que necesito aprender y, para lo que no es tan importante absorber, tener la idea general mientras ella hace el trabajo.

Hago ingeniería inversa de cosas desde hace un tiempo. Es la primera vez que se sintió como tener un colega en el banco de trabajo que nunca se cansa de apagar y encender el aparato.

En fin, dejo esta charla acá, quizás vuelva a hablar de esto.

---

## Limitaciones

- Probado en exactamente un aparato: el mío.
- Sin validación de certificado en la conexión de actualización (ver la Parte 4).
- El Wi-Fi pasa por el driver Realtek original, que puede caerse durante películas largas. Usa cable para películas y series.
- Cada categoría muestra las 500 películas o 300 series más recientes. Los títulos pierden los acentos.
- La recepción satelital desapareció de los menús. Ahora esto es un aparato de IPTV.
- El proyecto no proporciona canales, listas ni cuentas. Tú pones tu propia suscripción.

---

## Enlaces

- Código, instrucciones de compilación y guía de instalación: [github.com/radzki/LiteHD2-revival](https://github.com/radzki/LiteHD2-revival)
- Imagen lista para usar: [Releases](https://github.com/radzki/LiteHD2-revival/releases) (`rom.bin`, con `SHA256SUMS`)

---

*Si tienes uno de estos en un cajón: no está roto. Úsalo bajo tu propio riesgo: grabar un firmware puede matar un aparato, y eres responsable de lo que ves y de que tu equipo cumpla con las normas de tu país. El proyecto no tiene relación con Tocomsat ni con ningún proveedor de IPTV.*
