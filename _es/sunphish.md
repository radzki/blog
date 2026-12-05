---
title: "Construyendo un sistema de concientización sobre phishing alimentado con energía solar con NodeMCU"
description: "Cómo construí un dispositivo IoT barato y autosuficiente en energía para enseñarle a la gente sobre ataques de phishing usando captive portals, ingeniería inversa y energía solar"
date: 2022-02-15
tags:
  [
    reverse-engineering,
    ghidra,
    hardware,
    iot,
    security,
    esp8266,
    phishing,
    solar-power,
  ]
---

## Introducción

La democratización de Internet conectó a la mayor parte de la población mundial a la red. Solo en Brasil, se estima que el 96% de los usuarios de internet accedieron al ciberespacio desde el celular en 2017. Sin embargo, las condiciones socioeconómicas muchas veces obligan a la gente a depender de puntos de acceso fijos y redes Wi-Fi públicas, lo que los convierte en blancos perfectos para los cibercriminales.

Este proyecto fue mi trabajo de fin de carrera (TCC) en la PUCRS, donde construí un **sistema open-source de concientización sobre phishing** que es:

- **Barato** (la mayoría de los componentes son reutilizados)
- **Portátil** y resistente a la intemperie
- **Autosuficiente en energía** (alimentado con energía solar)
- **Educativo**, no malicioso

¿El objetivo? Enseñarle a la gente lo fácil que es caer en un ataque de phishing mostrándoselo en carne propia, y justo después explicarle cómo protegerse.

Proyecto en GitHub: [https://github.com/radzki/SunPhish](https://github.com/radzki/SunPhish)

## Arquitectura del proyecto

El sistema usa una placa de desarrollo NodeMCU (chip ESP-12E, de la familia ESP8266), paneles solares, divisores de tensión y un multiplexor. Esta es la arquitectura a alto nivel:

```
┌─────────────────┐     ┌──────────────────┐
│ Paneles solares │────▶│  Circ. de carga  │
│    (6V/1W x4)   │     │ (basura electr.) │
└─────────────────┘     └────────┬─────────┘
                                 │
                                 ▼
┌─────────────────┐     ┌──────────────────┐
│ Batería Li-ion  │◀───▶│     NodeMCU      │
│   (10000mAh)    │     │    (ESP-12E)     │
└─────────────────┘     └────────┬─────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        │                        │                        │
        ▼                        ▼                        ▼
┌───────────────┐    ┌───────────────────┐    ┌──────────────────┐
│ Div. tensión  │    │  Async Web Server │    │  Servidor DNS    │
│ (Panel/Bat.)  │    │  (Captive Portal) │    │ (Todo → Gateway) │
└───────────────┘    └───────────────────┘    └──────────────────┘
```

### ¿Por qué NodeMCU?

El NodeMCU es perfecto para este proyecto:

- Soporte completo de la pila TCP/IP
- Wi-Fi integrado (2.4GHz)
- Pines GPIO, PWM, I²C y ADC
- Extremadamente popular en las comunidades maker y de seguridad ofensiva
- Barato (~US$ 5)

La principal limitación: cuando funciona como Access Point, solo admite 4 usuarios simultáneos (ampliable a 8), así que hay que desconectar a los usuarios después de que completan el flujo.

## El flujo del ataque

Esto es lo que pasa cuando alguien se conecta a la red maliciosa:

1. **El usuario se conecta** a la red Wi-Fi (por ejemplo, "#NET-ESCURO-WIFI")
2. **El captive portal se abre solo** (imitando portales legítimos)
3. **El usuario elige una red social** para la "autenticación" (Facebook, Instagram, Twitter, Gmail)
4. **Aparece una página de login clonada**, visualmente idéntica a la real
5. **El usuario ingresa sus credenciales** y hace clic en iniciar sesión
6. **Se muestra la página de concientización**, que explica lo que acaba de pasar y cómo protegerse
7. **El usuario se desconecta** de la red automáticamente

**Importante:** el sistema cuenta cuántos usuarios completaron el ciclo de autenticación, pero **nunca almacena las credenciales reales**.

## El software a fondo

### Servidor web asíncrono

Un requisito clave era manejar varias conexiones simultáneas. La biblioteca `ESPAsyncWebServer` lo resolvió:

```cpp
#include <ESPAsyncWebServer.h>
#include <ESPAsyncTCP.h>

AsyncWebServer server(80);

void setup() {
    // Sirve archivos estáticos desde LittleFS
    server.serveStatic("/", LittleFS, "/");

    // Maneja el POST de autenticación
    server.on("/login", HTTP_POST, [](AsyncWebServerRequest *request){
        // Incrementa el contador de víctimas (¡no almacena credenciales!)
        victimCount++;

        // Agrega la MAC a la cola de desconexión
        addToDisconnectQueue(request->client()->remoteIP());

        // Redirige a la página de concientización
        request->redirect("/awareness.html");
    });

    server.begin();
}
```

### Detección de captive portal

Cada dispositivo verifica la conexión a internet de una forma distinta. Para asegurarme de que el portal se abriera solo en todos, agregué rutas para las verificaciones de conectividad más comunes:

```cpp
// Android
server.on("/generate_204", HTTP_GET, redirectToCaptivePortal);
server.on("/gen_204", HTTP_GET, redirectToCaptivePortal);

// iOS/macOS
server.on("/hotspot-detect.html", HTTP_GET, redirectToCaptivePortal);
server.on("/library/test/success.html", HTTP_GET, redirectToCaptivePortal);

// Windows
server.on("/ncsi.txt", HTTP_GET, redirectToCaptivePortal);
server.on("/connecttest.txt", HTTP_GET, redirectToCaptivePortal);

// Firefox
server.on("/success.txt", HTTP_GET, redirectToCaptivePortal);
```

**Tip:** algunos celulares Samsung tienen el DNS de Google (8.8.8.8) fijo en el código. Configurar la IP del gateway como 8.8.8.8 resolvió ese caso puntual.

### Ingeniería inversa con Ghidra

Aquí la cosa se puso interesante. El SDK del ESP8266 tenía una función llamada `wifi_send_pkt_freedom()` que permitía enviar frames 802.11 en crudo, perfecta para ataques de deauthentication. Espressif la eliminó cuando descubrió que se estaba usando para abusos.

Necesitaba poder desconectar usuarios sin usar un SDK desactualizado. Dos opciones:

1. Usar una versión vieja del SDK (llena de bugs, con menos funciones)
2. Hacerle ingeniería inversa al firmware para entender qué había cambiado

Elegí la opción 2.

#### La investigación

Usando **Ghidra** (la herramienta open-source de ingeniería inversa de la NSA), analicé el `firmware.elf` compilado:

![Análisis en Ghidra de la función ieee80211_freedom_output](/assets/images/ghidra-analysis.png)

La función `ieee80211_freedom_output` tenía nuevas validaciones sobre los primeros bytes del frame de deauth. Podía parchear el binario directamente, pero eso me obligaba a volver a parchearlo después de cada compilación, lo cual es un fastidio.

Escarbando más en los símbolos exportados del ELF, encontré `wifi_softap_deauth()`:

```c
undefined4 wifi_softap_deauth(int param_1) {
    int iVar1;
    int iVar2;
    undefined4 uVar3;
    int iVar4;
    uint uVar5;
    uint uVar6;

    iVar1 = g_ic_20_4;
    iVar2 = wifi_get_opmode();
    if (((iVar2 == 1) || (iVar2 == 0)) || (g_ic[46])) {
        uVar3 = 0;
    }
    // ... deauthentication logic
}
```

Esta función no estaba documentada en las APIs de C/C++, pero buscando en el firmware Lua del NodeMCU encontré `wifi.ap.deauth()`, que llama exactamente a esta función. ¡Problema resuelto, sin necesidad de parchear el binario!

#### Implementación

```cpp
// Declaración externa de la función no documentada
extern "C" {
    int wifi_softap_deauth(uint8_t mac[6]);
}

// Ticker que se ejecuta cada 5 segundos
Ticker disconnectTicker;

void checkDisconnectQueue() {
    for (auto& client : disconnectQueue) {
        if (millis() - client.timestamp > DISCONNECT_DELAY) {
            wifi_softap_deauth(client.mac);
            removeFromQueue(client);
        }
    }
}

void setup() {
    disconnectTicker.attach(5, checkDisconnectQueue);
}
```

**Limitación:** los dispositivos modernos usan aleatorización de la dirección MAC. No podemos bloquear a alguien de forma permanente, pero sí podemos desconectarlo después de que completa el flujo.

### Gestión de energía y deep sleep

El ESP8266 puede entrar en modo deep sleep para ahorrar energía. Mi implementación:

```cpp
void checkEnergyLevels() {
    float batteryVoltage = readBatteryVoltage();
    float panelVoltage = readPanelVoltage();

    // Si la batería está en nivel crítico
    if (batteryVoltage < CUTOFF_VOLTAGE) {
        enterDeepSleep(SLEEP_DURATION);
    }

    // Si es de noche (sin sol) y la batería se está agotando
    if (panelVoltage < 1.0 && batteryVoltage < WARNING_VOLTAGE) {
        enterDeepSleep(UNTIL_MORNING);
    }

    // Sleep programado (por defecto: de 20:00 a 8:00)
    if (currentHour >= SLEEP_MAX_HOUR || currentHour < SLEEP_MIN_HOUR) {
        enterDeepSleep(ONE_HOUR);
    }
}
```

## Diseño del hardware

### La filosofía del upcycling

Siguiendo el principio del **upcycling** (reutilización), casi todos los componentes salieron de basura electrónica:

- MOSFETs de un proyector desechado
- Optoacopladores de equipos viejos
- Circuito de carga de batería de un power bank roto
- Diodos y resistencias de distintos desechos electrónicos

Solo el NodeMCU y la placa de prototipado se compraron nuevos.

### Divisores de tensión

El ADC del ESP8266 acepta de 0 a 1V (con el divisor que ya trae el NodeMCU, hasta 3.3V). Para medir el panel solar de 6.4V y la batería de 4.2V, diseñé divisores de tensión a medida:

| Fuente      | V máx. | R1/R2     | Vin máx. | Razón |
| ----------- | ------ | --------- | -------- | ----- |
| Panel solar | 6.4V   | 15kΩ/10kΩ | 8.3V     | 0.4   |
| Batería     | 4.2V   | 10kΩ/10kΩ | 6.6V     | 0.5   |

Los divisores se conmutan con transistores para evitar un consumo de corriente constante:

```
       Vin
        │
       ┌┴┐
       │ │ R1
       └┬┘
        ├──────────► ADC
       ┌┴┐
       │ │ R2
       └┬┘
        │
      ──┴── MOSFET (controlado por GPIO)
        │
       GND
```

### Compensación de temperatura

Los diodos, las resistencias y los MOSFETs son sensibles a la temperatura. Agregué un sensor de temperatura LM35 con un truco ingenioso: dos diodos en el pin GND crean una tierra virtual, que suma un offset de ~1.2V para que el ADC pueda leer temperaturas por debajo de 70°C:

```
            LM35
         ┌───┴───┐
    Vcc ─┤       ├─ Vout ──► ADC
         │       │
         └───┬───┘
             │
            ─┴─ D1 (1N4148)
             │
            ─┴─ D2 (1N4148)
             │
            GND
```

### Reduciendo el consumo del NodeMCU

El datasheet promete 10µA en deep sleep. Mis mediciones mostraron **15mA**: ¡un 150.000% más!

El culpable: el **chip conversor USB-UART CH340G** consume 12mA todo el tiempo. Como el USB no hace falta durante el funcionamiento normal, desoldé el pin 16 (VCC) y agregué un jumper para cuando haya que programarlo.

Después de esta modificación: **<5mA** en deep sleep.

El consumo restante viene del regulador lineal AMS1117, famoso por lo ineficiente. Reemplazarlo por un convertidor DC-DC ayudaría, pero la falta de tiempo impidió esa optimización.

### Dimensionamiento de los paneles solares

Probé empíricamente distintas configuraciones de paneles:

| N.º de paneles | Tensión del panel | Corriente en la batería |
| -------------- | ----------------- | ----------------------- |
| 1              | 4.73V             | -20mA (¡descargando!)   |
| 2              | 4.96V             | +80mA                   |
| 3              | 5.10V             | +180mA                  |
| 4              | 5.74V             | +280mA                  |
| 5              | 5.93V             | +380mA                  |

**Cuatro paneles** dan suficiente corriente para cargar y a la vez reducen el estrés térmico sobre el controlador de carga.

#### Cálculo del balance energético

Consumo diario:

```
C(t) = Im × t + Imds × (24 - t)
```

Donde:

- `Im` = corriente promedio durante la operación (~85mA)
- `Imds` = corriente promedio en deep sleep (~5mA)
- `t` = horas de operación (12h por defecto: de 8:00 a 20:00)

Superávit/déficit diario:

```
S(t, ts) = Ipv × ts - C(t)
```

Donde:

- `Ipv` = corriente de los paneles hacia la batería (~200mA)
- `ts` = horas de sol útil (~6h, siendo pesimista)

**Resultado:** superávit diario de +108mA. La batería de 10000mAh puede mantener el sistema durante ~70 días en deep sleep sin ningún aporte solar.

## Ingeniería inversa del controlador de carga

El controlador de carga salió de un power bank desechado. Para entenderlo, seguí cada pista de la PCB con el multímetro en modo continuidad:

```
┌─────────────────────────────────────────────────────────┐
│                                                         │
│  GND ─┬─ IC1 (DW01) ─┬─ R1 ──┬── R4 ──┬── D1 ──┬─ Vout │
│       │              │  27k  │   10k  │  DIODO │  (5V) │
│       └── Q1 ────────┘       │        │        │       │
│           (8205S)            │        │        │       │
│                              │        │        │       │
│  BAT+ ───────────────────────┼────────┴────────┘       │
│                              │                          │
│  BAT- ─── R3 ────────────────┤                          │
│           100Ω               │                          │
│                              │                          │
│           TD8208 ────────────┴─── L1 ─── D8            │
│          (CI boost)              2.2µH                  │
└─────────────────────────────────────────────────────────┘
```

Hallazgo clave: el DW01 se encarga de la protección de la batería, el MOSFET doble 8205S hace la conmutación y el TD8208 es un convertidor boost para la salida de 5V. El circuito acepta todo el rango de tensión de mis paneles solares.

## Desarrollo web

### Clonando las páginas de login

Las páginas de login falsas tenían que ser convincentes. Cloné a mano el CSS esencial y quité lo que no hacía falta (creación de cuenta, recuperación de contraseña).

El desafío: meter todo en el sistema de archivos de 1MB del NodeMCU, reservando 2MB para actualizaciones OTA.

### La página de concientización

Después de la "autenticación", los usuarios ven esta página, que explica:

- Lo que acaba de pasar
- Que sus credenciales NO fueron almacenadas
- Consejos para identificar ataques de phishing
- Enlaces a recursos de seguridad
- Un PDF descargable con más información

El usuario se desconecta automáticamente después de 60 segundos.

## Resultados de las pruebas de campo

### Validación

| Prueba                          | Esperado                        | Resultado      |
| ------------------------------- | ------------------------------- | -------------- |
| Preparación del entorno         | IDE configurado                 | ✅             |
| POC del captive portal          | El portal se abre solo          | ✅             |
| Consumo de energía              | 140mA TX, 10µA en sleep         | ⚠️ Parcial\*   |
| Validación de paneles solares   | 170mA @ 6V                      | ⚠️ Parcial\*\* |
| Páginas de login                | 4+ redes sociales               | ✅             |
| Desconexión de usuarios         | Deauth después del flujo        | ✅             |
| Prueba de burn-in               | 1 semana a la intemperie        | ✅             |
| Despliegue en campo             | Los usuarios completan el flujo | ✅             |

\*El deep sleep quedó en 15mA por culpa del CH340G; se corrigió con una modificación de hardware  
\*\*La salida real fue menor que la del datasheet; se compensó con más paneles

### Prueba en el mundo real

El sistema se instaló en un evento privado. De ~10 personas expuestas a la red, **3 completaron todo el flujo de autenticación**: una tasa de "éxito" del 30% en un solo día.

Extrapolando a una población más grande, con más tiempo de exposición, esto demuestra el peligro muy real de las redes Wi-Fi públicas.

## Conclusión

Este proyecto cumplió sus objetivos:

- Construí un sistema de concientización sobre phishing que funciona
- Alimentado completamente con energía solar
- Armado principalmente con componentes reutilizados
- Concientizó con éxito a los usuarios sobre los riesgos del phishing

La "tasa de víctimas" del 30% en una muestra pequeña demuestra que esta amenaza es real y que educar a los usuarios es fundamental.

### Mejoras futuras

- Reemplazar el regulador lineal por un convertidor DC-DC
- Agregar medición de corriente para una mejor gestión de energía
- Integrar LoRaWAN o Sigfox para monitoreo remoto
- Diseñar una PCB propia para reducir el tamaño
- Agregar más plantillas de páginas de login

## Recursos

- [Documentación del ESP8266 Arduino Core](https://arduino-esp8266.readthedocs.io/)
- [Biblioteca ESPAsyncWebServer](https://github.com/me-no-dev/ESPAsyncWebServer)
- [Firmware del NodeMCU (Lua)](https://github.com/nodemcu/nodemcu-firmware)
- [Ghidra - la herramienta de ingeniería inversa de la NSA](https://ghidra-sre.org/)
- [PlatformIO IDE](https://platformio.org/)

---

_Este proyecto se desarrolló con fines educativos como parte de mi carrera de Ingeniería en Computación en la PUCRS (Pontifícia Universidade Católica do Rio Grande do Sul), Brasil, en 2025. Siempre obtén la autorización correspondiente antes de hacer pruebas de seguridad._

Proyecto en GitHub: [https://github.com/radzki/SunPhish](https://github.com/radzki/SunPhish)
