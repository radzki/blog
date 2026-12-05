---
title: "Engenharia reversa da câmera inteligente Eoolii: de dependente da nuvem a totalmente local"
description: "Um mergulho na engenharia reversa de uma câmera IoT chinesa, contornando a dependência da nuvem e construindo uma solução de streaming local com suporte a várias câmeras"
date: 2025-12-15
tags: [embedded, firmware, iot, reverse-engineering, frida, security]
---

## Introdução

Quando comprei um par de câmeras inteligentes Eoolii (também vendidas com as marcas Closeli/Taismart), eu não esperava passar meses fazendo engenharia reversa de toda a pilha de comunicação delas. Mas quando descobri que as câmeras não eram compatíveis com ONVIF, e os servidores chineses na nuvem começaram a ter quedas que transformavam as câmeras em peso de papel, decidi resolver a coisa com as próprias mãos.

Este post documenta a jornada completa de engenharia reversa dessas câmeras — do reconhecimento inicial da rede até a extração do firmware, análise do app mobile, descriptografia do protocolo e, por fim, a construção de uma solução de streaming totalmente local que funciona sem nenhuma dependência da nuvem.

**O objetivo**: transformar câmeras dependentes da nuvem em dispositivos controlados localmente, que fazem streaming direto para o meu NVR Frigate.

**O resultado**: uma infraestrutura local completa que substitui todos os serviços chineses na nuvem, suporta várias câmeras ao mesmo tempo e pode ser implantada via Docker.

---

## Parte 1: Reconhecimento inicial

### O alvo

- **Câmera**: [Câmera IP Eoolii/Closeli](https://device.report/manual/16921413)
- **SoC**: Allwinner XR872 (RTOS em ARM Cortex-M)
- **App mobile**: com.taismart.global (Eoolii) v6.1107.0.9824
- **Infraestrutura na nuvem**: vários servidores chineses (closeli.com, icloseli.com)

### Montando o laboratório de rede

O primeiro passo foi ganhar visibilidade de todo o tráfego de rede. Montei um laboratório de rede dedicado na minha máquina com Kali Linux:

```
Camera (WiFi) ──┐
                ├──> WiFi Router (eth1) ──> Kali Linux (MITM/Analysis)
Smartphone ─────┘
```

Componentes principais:
- **dnsmasq**: servidor DHCP e encaminhador de DNS
- **Wireshark/tcpdump**: captura de pacotes
- **mitmproxy/Burp Suite**: interceptação de HTTPS

### Varredura de portas

Antes de partir para a captura de pacotes, tentei fazer uma varredura de portas direto na câmera usando o nmap, para identificar algum serviço aberto:

```bash
nmap -p- -sV <camera_ip>
```

**Resultado**: nenhuma porta aberta na câmera. Isso batia com a arquitetura dependente da nuvem — a câmera não expõe nenhum serviço local e depende inteiramente de conexões de saída para os servidores na nuvem para toda a comunicação.

Essa descoberta reforçou que a câmera foi projetada como um dispositivo só-nuvem, sem nenhuma capacidade de streaming local, o que virou uma das principais motivações para o esforço de engenharia reversa.

### Descobrindo a arquitetura

As primeiras capturas de pacotes revelaram que a câmera usa uma **arquitetura de três canais**:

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

Esse foi o primeiro grande insight: a câmera não faz streaming direto. Em vez disso, ela se conecta a um servidor de relay, o app se conecta ao mesmo relay, e o relay faz a ponte entre os dois. O servidor XMPP coordena qual app se conecta a qual câmera em qual relay.

---

## Parte 2: Análise de hardware - Extração do firmware

### Acesso via UART

A placa da câmera tinha pontos de teste de UART expostos. Usando um adaptador USB-TTL e o `picocom`:

```bash
picocom -b 115200 --omap crlf --imap lfcrlf /dev/ttyUSB0
```

Isso deu acesso à CLI da câmera, revelando informações valiosas:
- Comandos de configuração de WiFi (`net sta config`)
- Operações na flash (`flash read`, `flash write`)
- Informações do sistema (`sysinfo`)
- Modo de teste de fábrica (`etf`)

### Extraindo o dump da flash

Usando um programador CH341A, extraí a flash SPI NOR de 8MB:

**Chip de flash**: Puya P25AQ64SH (SPI NOR de 8MB)

```bash
# Verifica a integridade da extração
md5sum camera_flash_dump.bin  # Extraído 3 vezes, todos iguais
```

### Análise do layout da flash

A flash usa o formato de bootloader AWIH (Allwinner/XRadio Image Header):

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

### A armadilha do falso positivo de YAFFS

De cara, o binwalk detectou mais de 245 entradas de "YAFFS filesystem":

```bash
$ binwalk camera_flash_dump.bin
# ... 245+ YAFFS entries ...
```

Passei um bom tempo tentando várias ferramentas de extração de YAFFS:
- `unyaffs` / `unyaffs2` - Falhou
- `yaffshiv` - Falhou
- Parser customizado em Python - Falhou

**A lição aprendida**: eram falsos positivos! O RTOS do XR872 usa estruturas de dados próprias que por acaso batem com o padrão de cabeçalho de objeto do YAFFS, mas não são sistemas de arquivos de verdade. Isso é comum em plataformas RTOS embarcadas que acessam a flash diretamente em vez de usar sistemas de arquivos tradicionais.

### Coletando informações com strings

A abordagem mais produtiva foi a boa e velha extração de strings:

```bash
# Infraestrutura de rede
strings camera_flash_dump.bin | grep -E "http://|https://"
strings camera_flash_dump.bin | grep -E "\.(com|net|org|cn)"

# Endpoints de API descobertos:
# https://%s/sentry/dns/camera/services
# https://%s/lookup/v6/assignRelayIp
# https://%s/ntp

# Domínios descobertos:
# auto-link.closeli.cn
# auto-link.closeli.com
# esd.icloseli.com
```

Também extraí 63 certificados PEM embutidos no firmware, revelando as CAs confiáveis da câmera e a configuração de TLS. Mas não usei eles pra nada. Hehe.

---

## Parte 3: Engenharia reversa do app mobile

### Análise estática com JADX

Descompilar o APK revelou a estrutura do app:

```bash
jadx -d output_dir com.taismart.global.apk
```

Principais descobertas no código Java:
- **XmppDef.java**: lista completa dos códigos de comando XMPP
- **EncryptUtils.java**: utilitários de criptografia (embora não sejam usados para o vídeo)
- Bibliotecas nativas: `libtcpbuffer.so`, `libmv3_sourceparser.so`

### A descoberta da criptografia dupla

As primeiras tentativas de descriptografar o tráfego capturado falharam. Mesmo depois de descriptografar o TLS usando as chaves de sessão capturadas, os dados de vídeo continuavam criptografados. Isso levou à descoberta crucial:

**A câmera usa criptografia dupla:**

1. **Camada 1 - TLS**: criptografia de transporte padrão, TLS 1.2/1.3
2. **Camada 2 - AES-GCM**: criptografia na camada de aplicação usando WolfSSL

### Análise dinâmica com Frida

Para entender a criptografia, usei o Frida para colocar hooks no app em execução:

```javascript
// Hook na função de descriptografia do WolfSSL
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

### Detalhes da criptografia capturados

- **Algoritmo**: AES-GCM (Galois/Counter Mode)
- **Tamanho da chave**: 128 bits (16 bytes)
- **Biblioteca**: WolfSSL (wolfCrypt)
- **Estrutura do IV**: 12 bytes - [timestamp de 4 bytes][contador incremental de 8 bytes]

Exemplos de chaves de sessão capturadas:
```
3c5b990f746d947b5d8b1ed818d0f9b2
5a8615f93c7e0db375a2033be1aea24e
211f593eec4a542fc3cfeebaabf96a7a
```

### Descobrindo o formato do vídeo

Depois da descriptografia, a estrutura do stream de vídeo ficou clara:

```
[35-byte protobuf header][JPEG data starting with FFD8]
```

O formato do vídeo é **Motion JPEG (MJPEG)** — cada frame é uma imagem JPEG completa, o que torna a extração trivial depois de descriptografar.

---

## Parte 4: Engenharia reversa do protocolo

### Referência de comandos XMPP

Analisando o `XmppDef.java`, documentei o conjunto completo de comandos:

| Código | Nome | Finalidade |
|------|------|---------|
| 1792 | Request_Get | Lê configurações/status da câmera |
| 1793 | Request_Set | Altera configurações da câmera |
| 1829 | Request_DoRebootDevice | Reinicia a câmera |
| 222 | Subrequest_GETSDCARDSTATUSINFO | Inicia a visualização ao vivo |

### O protocolo de mídia CCAM

O stream de vídeo usa um protocolo próprio chamado "CCAM" (versão 4):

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

**Vídeo**: MJPEG, sem criptografia depois de desencapsular o CCAM
**Áudio**: G.711 A-law, 8000 Hz, mono, pacotes de 320 bytes (40ms cada)

### O protocolo do relay

Ao se conectar ao relay, a câmera envia mensagens protobuf embrulhadas em JSON:

**GDL (Get Device List)** - A câmera pergunta periodicamente: "Tem alguém tentando se conectar?"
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

**UDI (Update Device Info)** - Atualizações de status:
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

## Parte 5: Construindo a infraestrutura local

### Redirecionamento de DNS

O primeiro passo foi redirecionar todo o tráfego da câmera para o meu servidor local usando o dnsmasq:

```conf
# /etc/dnsmasq.conf
address=/auto-link.closeli.com/192.168.1.100
address=/auto-link.closeli.cn/192.168.1.100
address=/esd.icloseli.com/192.168.1.100
address=/closeli.com/192.168.1.100
address=/icloseli.com/192.168.1.100
```

### Servidor de API falso

Construí um servidor HTTPS em Python para substituir todos os endpoints das APIs chinesas:

```python
# mock_api_server.py - Endpoints principais

# Descoberta de serviços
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

# Atribuição de relay
@route('/lookup/v6/assignRelayIp')
def relay_assignment():
    return {
        "failflag": "0",
        "relayhost": LOCAL_IP,
        "relayport": "50721"
    }
```

### Servidor de relay local

O coração do sistema é o servidor de relay, que faz a ponte entre as conexões da câmera e do cliente:

```python
# local_relay_server.py - Arquitetura principal

SESSIONS = {}  # Indexado por device_id

class Session:
    camera_conn = None      # Conexão de controle da câmera
    camera_stream = None    # Stream de vídeo da câmera
    app_conn = None         # Conexão do app/cliente
    app_stream = None       # Stream que o app recebe
```

Principais recursos:
- Criptografia TLS (a câmera exige)
- Parsing e resposta de mensagens XMPP
- Ponte do stream de vídeo CCAM
- Suporte a várias câmeras via registro de sessões

### Servidor de stream

O servidor de stream se conecta ao relay como se fosse um "app" e expõe endpoints HTTP:

```python
# stream_server.py

# Conecta ao relay, autentica, dispara o stream
def connect_to_camera(device_id):
    # 1. Handshake TLS
    # 2. Envia o login CCAM com o device_id
    # 3. Envia o TIMELINE_QUERY via XMPP para disparar o stream
    # 4. Recebe e decodifica os pacotes CCAM

# Endpoints HTTP
# GET /camera/video - stream MJPEG
# GET /camera/audio - stream de áudio WAV (G.711 A-law)
```

---

## Parte 6: Suporte a várias câmeras

### O desafio

No começo, a solução só suportava uma câmera. Com duas câmeras na minha rede, eu precisava de um isolamento de sessão decente.

### Registro de sessões

Em vez de variáveis globais de conexão, implementei um registro de sessões:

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
        # ... segunda câmera
    }
}
```

### Interface de gerenciamento

Adicionei uma interface de gerenciamento via TCP para monitoramento e controle:

```bash
# Lista as câmeras conectadas
$ python relay_cli.py list
Connected Sessions:
  [1] xxxxS_AABBCCDDEEFF
      Camera Control: Yes
      Camera Stream: Yes
      App Connected: No

# Dispara o stream de uma câmera específica
$ python relay_cli.py trigger xxxxS_AABBCCDDEEFF

# Reinicia a câmera
$ python relay_cli.py reboot xxxxS_AABBCCDDEEFF
```

---

## Parte 7: Deploy com Docker

### Containerização

Para facilitar o deploy, criei uma configuração Docker:

```yaml
# docker-compose.yml
version: '3.8'

services:
  relay:
    build: .
    ports:
      - "50721:50721"  # Relay
      - "50722:50722"  # Gerenciamento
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
# Sobe os serviços principais
docker-compose up -d relay api

# Sobe os servidores de stream das câmeras
docker-compose --profile camera1 --profile camera2 up -d

# Acesse os streams
# Câmera 1: http://localhost:8081/camera/video
# Câmera 2: http://localhost:8082/camera/video
```

---

## Parte 8: Integração com o NVR Frigate

O último passo foi integrar com o Frigate para detecção de objetos e gravação:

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

## Análise de segurança

### Pontos fortes da implementação original

- Criptografia dupla (TLS + AES-GCM)
- Chaves por sessão (mudam a cada conexão)
- Criptografia autenticada de verdade (modo GCM com AEAD)
- IVs incrementais (evitam reuso de IV)

### Fraquezas descobertas

- **Sem certificate pinning**: aceita certificados autoassinados, o que permite MITM
- **Chaves extraíveis**: inspecionar a memória em tempo de execução com Frida expõe as chaves de sessão
- **Arquitetura de relay**: todo o vídeo passa por servidores chineses de terceiros
- **Sem opção local**: o firmware original não tem nenhuma capacidade de streaming local

---

## Resumo das ferramentas

### Ferramentas que funcionaram

| Ferramenta | Finalidade | Resultado |
|------|---------|--------|
| Wireshark/tcpdump | Captura de rede | Revelou a arquitetura de três canais |
| Frida | Hooks em tempo de execução | Capturou as chaves AES-GCM, rastreou a descriptografia |
| friTap | Extração de chaves TLS | Permitiu descriptografar o TLS no Wireshark |
| JADX | Descompilação do APK | Revelou os códigos de comando XMPP |
| binwalk | Análise de firmware | Extraiu os certificados PEM |
| strings | Coleta de informações | Encontrou endpoints de API e domínios |
| picocom | Acesso via UART | Debug do sistema ao vivo |
| CH341A | Extração da flash | Dump de 8MB do firmware |

### Abordagens que falharam

| Ferramenta | O que tentei | Por que falhou |
|------|-----------|---------------|
| unyaffs/yaffshiv | Extração de YAFFS | O XR872 não usa YAFFS |
| mount/losetup | Montar sistema de arquivos | Não existe sistema de arquivos montável |
| Análise de criptografia padrão | Descriptografar o vídeo | Não pegou a segunda camada de AES-GCM |

---

## Lições aprendidas

### 1. Dispositivos IoT costumam usar várias camadas de criptografia

Descriptografar o TLS não foi suficiente. Sempre confira se os dados descriptografados fazem sentido antes de assumir que deu certo.

### 2. RTOS embarcado != Linux

As ferramentas forenses padrão para sistemas de arquivos Linux não se aplicam. Foque no acesso via UART e na análise do sistema ao vivo em vez de extração offline.

### 3. Analisar o app mobile costuma render mais

O APK continha a especificação completa do protocolo no código Java descompilado. Colocar hooks nas bibliotecas nativas com o Frida revelou chaves de criptografia e fluxos de dados que levariam semanas para descobrir só com análise de firmware.

### 4. Documente tudo

A arquitetura de três canais não era óbvia por nenhum método de análise isolado. Só cruzando os logs da UART, as capturas de rede e a descompilação do app é que o quadro completo apareceu.

### 5. Quedas da nuvem são uma feature, não um bug

A queda dos servidores chineses que quebrou minhas câmeras acabou me forçando a construir uma solução local superior, com mais privacidade, menos latência e nenhuma dependência da nuvem.

---

## Conclusão

O que começou como frustração com servidores na nuvem pouco confiáveis virou um projeto completo de engenharia reversa. O resultado é um sistema de câmeras totalmente local que:

- Funciona sem conexão com a internet
- Suporta várias câmeras ao mesmo tempo
- Se integra ao NVR Frigate para detecção com IA
- Pode ser implantado via Docker para facilitar a configuração
- Dá controle total sobre todas as funcionalidades da câmera

As câmeras que antes dependiam de servidores chineses na nuvem agora rodam inteiramente na minha rede local, com todo o tráfego sob o meu controle.

---

## Arquivos e recursos

Você encontra arquivos úteis, principalmente para configurar o stream localmente, e também o dump do firmware da câmera aqui: [https://github.com/radzki/CloseliStreamServer](https://github.com/radzki/CloseliStreamServer)


## Trabalhos futuros
 
Investigando o firmware, vi algumas strings interessantes como as de baixo, que sugerem que a câmera pode ter suporte a RTSP, no fim das contas. Mas eu precisaria descobrir como fazer um patch na função para habilitar isso e regravar o firmware.
```
└─$ strings 21cc00_app_xip_execute-in-place.bin | grep rtsp
rtsp_thread_create[%s].
rtsp_thread_create
%x: will release rtsp2mp4mgr...
%x: release rtsp2mp4mgr end
```


---

*Este projeto foi feito para uso pessoal e com fins educacionais. Sempre garanta que você tem a devida autorização antes de fazer engenharia reversa de produtos comerciais.*
