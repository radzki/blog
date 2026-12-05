---
title: "Construindo um sistema de conscientização sobre phishing movido a energia solar com NodeMCU"
description: "Como construí um dispositivo IoT barato e autossuficiente em energia para ensinar as pessoas sobre ataques de phishing usando captive portals, engenharia reversa e energia solar"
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

## Introdução

A democratização da Internet conectou a maior parte da população mundial à rede. Só no Brasil, estima-se que 96% dos usuários de internet acessaram o ciberespaço pelo celular em 2017. Só que as condições socioeconômicas muitas vezes obrigam as pessoas a depender de pontos de acesso fixos e redes Wi-Fi públicas, o que as transforma em alvos perfeitos para cibercriminosos.

Este projeto foi meu TCC na PUCRS, em que construí um **sistema open-source de conscientização sobre phishing** que é:

- **Barato** (a maior parte dos componentes reaproveitada)
- **Portátil** e resistente ao tempo
- **Autossuficiente em energia** (movido a energia solar)
- **Educativo**, e não malicioso

O objetivo? Ensinar às pessoas como é fácil cair num ataque de phishing mostrando isso na prática, e logo em seguida explicar como elas podem se proteger.

Projeto no GitHub: [https://github.com/radzki/SunPhish](https://github.com/radzki/SunPhish)

## Arquitetura do projeto

O sistema usa uma placa de desenvolvimento NodeMCU (chip ESP-12E, da família ESP8266), painéis solares, divisores de tensão e um multiplexador. Esta é a arquitetura em alto nível:

```
┌─────────────────┐     ┌──────────────────┐
│ Painéis solares │────▶│  Circ. de carga  │
│    (6V/1W x4)   │     │ (lixo eletrônico)│
└─────────────────┘     └────────┬─────────┘
                                 │
                                 ▼
┌─────────────────┐     ┌──────────────────┐
│ Bateria Li-ion  │◀───▶│     NodeMCU      │
│   (10000mAh)    │     │    (ESP-12E)     │
└─────────────────┘     └────────┬─────────┘
                                 │
        ┌────────────────────────┼────────────────────────┐
        │                        │                        │
        ▼                        ▼                        ▼
┌───────────────┐    ┌───────────────────┐    ┌──────────────────┐
│ Div. tensão   │    │  Async Web Server │    │  Servidor DNS    │
│ (Painel/Bat.) │    │  (Captive Portal) │    │ (Tudo → Gateway) │
└───────────────┘    └───────────────────┘    └──────────────────┘
```

### Por que NodeMCU?

O NodeMCU é perfeito para este projeto:

- Suporte completo à pilha TCP/IP
- Wi-Fi embutido (2.4GHz)
- Pinos GPIO, PWM, I²C e ADC
- Extremamente popular nas comunidades maker e de segurança ofensiva
- Barato (~US$ 5)

A principal limitação: operando como Access Point, ele aceita só 4 usuários simultâneos (dá para expandir para 8), então precisamos desconectar os usuários depois que eles completam o fluxo.

## O fluxo do ataque

Isto é o que acontece quando alguém se conecta à rede maliciosa:

1. **O usuário se conecta** à rede Wi-Fi (por exemplo, "#NET-ESCURO-WIFI")
2. **O captive portal abre sozinho** (imitando portais legítimos)
3. **O usuário escolhe uma rede social** para a "autenticação" (Facebook, Instagram, Twitter, Gmail)
4. **Aparece uma página de login clonada**, visualmente idêntica à de verdade
5. **O usuário digita as credenciais** e clica em entrar
6. **Aparece a página de conscientização**, explicando o que acabou de acontecer e como se proteger
7. **O usuário é desconectado** da rede automaticamente

**Importante:** o sistema conta quantos usuários completaram o ciclo de autenticação, mas **nunca armazena as credenciais de verdade**.

## Mergulhando no software

### Servidor web assíncrono

Um requisito fundamental era lidar com várias conexões simultâneas. A biblioteca `ESPAsyncWebServer` resolveu isso:

```cpp
#include <ESPAsyncWebServer.h>
#include <ESPAsyncTCP.h>

AsyncWebServer server(80);

void setup() {
    // Serve arquivos estáticos do LittleFS
    server.serveStatic("/", LittleFS, "/");

    // Trata o POST de autenticação
    server.on("/login", HTTP_POST, [](AsyncWebServerRequest *request){
        // Incrementa o contador de vítimas (não armazena credenciais!)
        victimCount++;

        // Adiciona o MAC à fila de desconexão
        addToDisconnectQueue(request->client()->remoteIP());

        // Redireciona para a página de conscientização
        request->redirect("/awareness.html");
    });

    server.begin();
}
```

### Detecção de captive portal

Cada dispositivo verifica a conexão com a internet de um jeito diferente. Para garantir que o portal abrisse sozinho em todos eles, adicionei rotas para as verificações de conectividade mais comuns:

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

**Dica:** alguns celulares Samsung têm o DNS do Google (8.8.8.8) fixo no código. Configurar o IP do gateway como 8.8.8.8 resolveu esse caso específico.

### Engenharia reversa com o Ghidra

Aqui a coisa ficou interessante. O SDK do ESP8266 tinha uma função chamada `wifi_send_pkt_freedom()` que permitia enviar frames 802.11 crus, perfeita para ataques de deauthentication. A Espressif removeu a função depois de descobrir que ela estava sendo usada para abuso.

Eu precisava da funcionalidade de desconectar usuários sem usar um SDK desatualizado. Duas opções:

1. Usar uma versão antiga do SDK (cheia de bugs, menos recursos)
2. Fazer engenharia reversa do firmware para entender o que mudou

Escolhi a opção 2.

#### A investigação

Usando o **Ghidra** (a ferramenta open-source de engenharia reversa da NSA), analisei o `firmware.elf` compilado:

![Análise no Ghidra da função ieee80211_freedom_output](/assets/images/ghidra-analysis.png)

A função `ieee80211_freedom_output` tinha novas verificações nos primeiros bytes do frame de deauth. Eu poderia fazer o patch direto no binário, mas aí teria que repetir o patch a cada compilação, o que é um saco.

Cavando mais fundo nos símbolos exportados do ELF, encontrei a `wifi_softap_deauth()`:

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

Essa função não estava documentada nas APIs de C/C++, mas procurando no firmware Lua do NodeMCU achei a `wifi.ap.deauth()`, que chama exatamente essa função. Problema resolvido, sem precisar de patch no binário!

#### Implementação

```cpp
// Declaração externa da função não documentada
extern "C" {
    int wifi_softap_deauth(uint8_t mac[6]);
}

// Ticker que roda a cada 5 segundos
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

**Limitação:** dispositivos modernos usam randomização de endereço MAC. Não dá para bloquear alguém permanentemente, mas ainda dá para desconectar a pessoa depois que ela completa o fluxo.

### Gerenciamento de energia e deep sleep

O ESP8266 pode entrar em modo deep sleep para economizar energia. Minha implementação:

```cpp
void checkEnergyLevels() {
    float batteryVoltage = readBatteryVoltage();
    float panelVoltage = readPanelVoltage();

    // Se a bateria estiver criticamente baixa
    if (batteryVoltage < CUTOFF_VOLTAGE) {
        enterDeepSleep(SLEEP_DURATION);
    }

    // Se for noite (sem sol) e a bateria estiver ficando baixa
    if (panelVoltage < 1.0 && batteryVoltage < WARNING_VOLTAGE) {
        enterDeepSleep(UNTIL_MORNING);
    }

    // Sleep agendado (padrão: das 20h às 8h)
    if (currentHour >= SLEEP_MAX_HOUR || currentHour < SLEEP_MIN_HOUR) {
        enterDeepSleep(ONE_HOUR);
    }
}
```

## Projeto do hardware

### A filosofia do upcycling

Seguindo o princípio do **upcycling** (reutilização), quase todos os componentes vieram de lixo eletrônico:

- MOSFETs de um projetor descartado
- Optoacopladores de equipamentos velhos
- Circuito de carga da bateria de um power bank quebrado
- Diodos e resistores de vários outros lixos eletrônicos

Só o NodeMCU e a placa de prototipagem foram comprados novos.

### Divisores de tensão

O ADC do ESP8266 aceita de 0 a 1V (com o divisor que já vem no NodeMCU, até 3.3V). Para medir o painel solar de 6.4V e a bateria de 4.2V, projetei divisores de tensão sob medida:

| Fonte        | V máx. | R1/R2     | Vin máx. | Razão |
| ------------ | ------ | --------- | -------- | ----- |
| Painel solar | 6.4V   | 15kΩ/10kΩ | 8.3V     | 0.4   |
| Bateria      | 4.2V   | 10kΩ/10kΩ | 6.6V     | 0.5   |

Os divisores são chaveados por transistor para evitar um consumo de corrente constante:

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

### Compensação de temperatura

Diodos, resistores e MOSFETs são sensíveis à temperatura. Adicionei um sensor de temperatura LM35 com um truque esperto: dois diodos no pino GND criam um terra virtual, somando um offset de ~1.2V para que o ADC consiga ler temperaturas abaixo de 70°C:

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

### Reduzindo o consumo do NodeMCU

O datasheet promete 10µA em deep sleep. Minhas medições mostraram **15mA**, 150.000% a mais!

O culpado: o **chip conversor USB-UART CH340G** consome 12mA o tempo todo. Como o USB não é necessário na operação normal, dessoldei o pino 16 (VCC) e coloquei um jumper para quando for preciso programar.

Depois dessa modificação: **<5mA** em deep sleep.

O consumo que sobra vem do regulador linear AMS1117, famoso por ser ineficiente. Trocar por um conversor DC-DC ajudaria, mas a falta de tempo impediu essa otimização.

### Dimensionamento dos painéis solares

Testei empiricamente diferentes configurações de painéis:

| Nº de painéis | Tensão do painel | Corrente na bateria    |
| ------------- | ---------------- | ---------------------- |
| 1             | 4.73V            | -20mA (descarregando!) |
| 2             | 4.96V            | +80mA                  |
| 3             | 5.10V            | +180mA                 |
| 4             | 5.74V            | +280mA                 |
| 5             | 5.93V            | +380mA                 |

**Quatro painéis** fornecem corrente suficiente para a carga e ainda reduzem o estresse térmico no controlador de carga.

#### Cálculo do balanço energético

Consumo diário:

```
C(t) = Im × t + Imds × (24 - t)
```

Onde:

- `Im` = corrente média durante a operação (~85mA)
- `Imds` = corrente média em deep sleep (~5mA)
- `t` = horas de operação (12h por padrão: das 8h às 20h)

Superávit/déficit diário:

```
S(t, ts) = Ipv × ts - C(t)
```

Onde:

- `Ipv` = corrente dos painéis para a bateria (~200mA)
- `ts` = horas de sol útil (~6h, sendo pessimista)

**Resultado:** superávit diário de +108mA. A bateria de 10000mAh consegue manter o sistema por ~70 dias em deep sleep sem nenhuma entrada solar.

## Engenharia reversa do controlador de carga

O controlador de carga veio de um power bank descartado. Para entender como ele funcionava, segui cada trilha da PCB com o multímetro no modo continuidade:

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

Principal descoberta: o DW01 faz a proteção da bateria, o MOSFET duplo 8205S cuida do chaveamento e o TD8208 é um conversor boost para a saída de 5V. O circuito aceita toda a faixa de tensão dos meus painéis solares.

## Desenvolvimento web

### Clonando as páginas de login

As páginas de login falsas precisavam ser convincentes. Clonei na mão o CSS essencial e removi o que não era necessário (criação de conta, recuperação de senha).

O desafio: fazer tudo caber no sistema de arquivos de 1MB do NodeMCU, reservando 2MB para atualizações OTA.

### A página de conscientização

Depois da "autenticação", os usuários veem esta página, que explica:

- O que acabou de acontecer
- Que as credenciais deles NÃO foram armazenadas
- Dicas para identificar ataques de phishing
- Links para materiais sobre segurança
- Um PDF para download com mais informações

O usuário é desconectado automaticamente depois de 60 segundos.

## Resultados dos testes em campo

### Validação

| Teste                         | Esperado                   | Resultado      |
| ----------------------------- | -------------------------- | -------------- |
| Preparação do ambiente        | IDE configurada            | ✅             |
| POC do captive portal         | Portal abre sozinho        | ✅             |
| Consumo de energia            | 140mA TX, 10µA em sleep    | ⚠️ Parcial\*   |
| Validação dos painéis solares | 170mA @ 6V                 | ⚠️ Parcial\*\* |
| Páginas de login              | 4+ redes sociais           | ✅             |
| Desconexão de usuários        | Deauth após o fluxo        | ✅             |
| Teste de burn-in              | 1 semana ao ar livre       | ✅             |
| Implantação em campo          | Usuários completam o fluxo | ✅             |

\*O deep sleep ficou em 15mA por causa do CH340G; corrigido com uma modificação no hardware  
\*\*A saída real foi menor que a do datasheet; compensado com mais painéis

### Teste no mundo real

O sistema foi instalado num evento privado. De ~10 pessoas expostas à rede, **3 completaram o fluxo de autenticação inteiro**: uma taxa de "sucesso" de 30% em apenas um dia.

Extrapolando para uma população maior, com mais tempo de exposição, isso mostra o perigo bem real das redes Wi-Fi públicas.

## Conclusão

Este projeto atingiu seus objetivos:

- Construí um sistema de conscientização sobre phishing que funciona
- Alimentado inteiramente por energia solar
- Montado principalmente com componentes reaproveitados
- Conscientizou usuários sobre os riscos de phishing com sucesso

A "taxa de vítimas" de 30% numa amostra pequena prova que essa ameaça é real e que educar os usuários é fundamental.

### Melhorias futuras

- Trocar o regulador linear por um conversor DC-DC
- Adicionar medição de corrente para um gerenciamento de energia melhor
- Integrar LoRaWAN ou Sigfox para monitoramento remoto
- Projetar uma PCB própria para reduzir o tamanho
- Adicionar mais modelos de página de login

## Recursos

- [Documentação do ESP8266 Arduino Core](https://arduino-esp8266.readthedocs.io/)
- [Biblioteca ESPAsyncWebServer](https://github.com/me-no-dev/ESPAsyncWebServer)
- [Firmware do NodeMCU (Lua)](https://github.com/nodemcu/nodemcu-firmware)
- [Ghidra - a ferramenta de engenharia reversa da NSA](https://ghidra-sre.org/)
- [PlatformIO IDE](https://platformio.org/)

---

_Este projeto foi desenvolvido para fins educacionais como parte da minha graduação em Engenharia de Computação na PUCRS (Pontifícia Universidade Católica do Rio Grande do Sul), Brasil, em 2025. Sempre obtenha a devida autorização antes de fazer testes de segurança._

Projeto no GitHub: [https://github.com/radzki/SunPhish](https://github.com/radzki/SunPhish)
