---
title: "Câmera Closeli Parte 2: quebrando o relay remoto (ou: como uma string vazia faltando me custou semanas)"
description: "Fazendo engenharia reversa da libtcpbuffer.so com o Ghidra MCP para descobrir por que o relay chinês estava descartando em silêncio a nossa autenticação protobuf — e descobrindo a causa raiz, vergonhosamente simples"
date: 2026-04-03
tags: [embedded, iot, reverse-engineering, ghidra, frida, security, protobuf]
---

## Introdução

No [post anterior](/pt/posts/reverse-engineering-eoolii-closeli-camera/), eu montei um substituto totalmente local para a infraestrutura de nuvem chinesa da câmera Closeli. As câmeras agora fazem stream direto para o meu NVR Frigate por meio de um servidor de relay local, sem depender de nuvem nenhuma.

Mas tinha uma coisa me incomodando: o relay local exige que a câmera e o cliente estejam na mesma LAN. E o acesso remoto?

O app chinês usa um sistema de relay em que tanto a câmera quanto o celular se conectam a um servidor na China, e o servidor faz a ponte entre os dois. A câmera está sempre conectada ao relay que foi atribuído a ela. Se eu conseguisse conectar o *meu* cliente a esse mesmo relay — sem derrubar o app do celular — eu teria acesso remoto ao vídeo e ainda continuaria controlando a câmera pelo app oficial.

**O objetivo**: receber o vídeo da câmera direto do servidor de relay chinês, sem atrapalhar o canal de controle do app.

**A jornada**: semanas depurando o que parecia um problema de framing de WebSocket, até o Ghidra provar que nunca foi um problema de WebSocket — e depois encontrar um bug de encoding de uma linha que vinha corrompendo, em silêncio, cada uma das tentativas.

---

## Contexto: o que já se sabia

Do post anterior, o protocolo do relay já estava praticamente mapeado:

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

O Frida já tinha capturado o protobuf exato que o app envia na autenticação type=6 (fazendo hook no `wolfSSL_write` dentro da `libtcpbuffer.so`). O relay respondia ao app com um protobuf de 63 bytes, contendo `result=0` e um token de sessão.

Mas quando eu mandava os mesmos bytes pelo Python, o relay fechava a conexão toda vez. Em silêncio. Sem erro. Só EOF.

A hipótese de trabalho: o relay devia estar esperando um framing de WebSocket em volta do protobuf. Afinal, o endpoint wsrelay é `esd.icloseli.com:443` — um servidor HTTPS. Com certeza ele espera frames binários de WebSocket, né?

---

## Parte 1: a pista falsa do WebSocket

Passei um bom tempo testando variações de framing de WebSocket:

| Tentativa | Resultado |
|---------|--------|
| Biblioteca `websockets` do Python, frame binário | Timeout (servidor em silêncio) |
| Frame binário mascarado na mão (0x82 + máscara) | Timeout |
| Frame binário sem máscara na mão | Erro "not masked" |
| Frame TEXT contendo o protobuf | Erro de parse de JSON |
| Valores diferentes de SNI no TLS | Nada mudou |

O login em JSON pelo WebSocket funcionava: manda `{"type":1, "token":"...", "deviceid":"ANDRC_xxx"}` como frame TEXT e recebe `{"result":0,"xmppSupport":true}` de volta. Mas os frames binários com protobuf eram sempre ignorados.

Em algum momento eu dei sorte e vi uma resposta de 63 bytes do servidor — exatamente o tamanho da resposta de autenticação que o Frida tinha capturado do app de verdade. Mas só com o framing WS binário mascarado correto? Ou só às vezes? Os logs não eram bons o bastante para ter certeza.

Foi aqui que a investigação empacou.

---

## Parte 2: Ghidra MCP — análise estática em escala

Com a abordagem dinâmica travada, mudei para análise estática. A biblioteca nativa `libtcpbuffer.so` contém toda a lógica do relay, e eu já tinha ela carregada no Ghidra. O que eu ainda não tinha feito era rastrear metodicamente o caminho do código desde "o app quer conectar" até "o protobuf é enviado".

Configurei o **GhidraMCP** — uma ponte que expõe o decompilador do Ghidra via MCP (Model Context Protocol), permitindo que um assistente de IA consulte funções, decompile código e faça referência cruzada de strings direto da conversa. Com o Ghidra rodando e o projeto da `libtcpbuffer.so` aberto, pedidos como "decompile `TCPBufferCBWebSocketCommonProc`" ou "liste todas as strings que contêm 'websocket'" devolviam pseudocódigo C decompilado em segundos.

Isso mudou o ritmo drasticamente. Em vez de passar minutos navegando pela interface do Ghidra, eu conseguia rastrear cadeias de chamadas em lote.

---

## Parte 3: seguindo a trilha

A pergunta-chave era: **onde o protobuf é realmente enviado?**

Começando pelo loop principal:

```
LoopReadProc → NonBlockingReadWriteProc → InteractWithServer
```

`InteractWithServer` era a função crítica. Dentro dela, tem um desvio baseado em `this + 0x8c` — uma flag booleana. Quando é 1, estamos no "modo relay WebSocket". Quando é 0, estamos no "modo relay raw".

E aqui vem a surpresa: **os dois caminhos chamam `NonBlockingSSLWrite` → `wolfSSL_write`**.

Não tem nenhuma montagem de frame WebSocket acontecendo ali. O protobuf vai direto para o socket TLS nos dois casos.

A confirmação veio da `SetRelayMessageRequestCmd` — a função que monta o protobuf type=6. Ela monta a mensagem e passa para a `NonBlockingSSLWrite`. Sem framing WS. Sem camada intermediária. TLS puro.

E aí a `GetConnectedIP` revelou o resto: quando `this + 0x8c = 1` (modo WebSocket), o IP do relay vem da `HandleAssignRelayIp`, que faz o parse de um campo JSON na resposta da sessão WebSocket contendo `relayhost` e `relayport`. A conexão WebSocket com o wsrelay serve para *negociar* a qual relay se conectar, e aí a autenticação protobuf de verdade vai para esse IP de relay por uma conexão TLS raw *separada*.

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

O WebSocket serve só para o login em JSON e para o relay das mensagens XMPP. A autenticação de verdade no relay — tanto type=6 quanto type=2 — vai por TLS raw para um IP de relay ao qual a câmera já está conectada.

Eu estava mandando o protobuf para o endpoint errado.

---

## Parte 4: o problema de verdade (e não era o endpoint)

Munido desse entendimento, escrevi o `test_type6_auth.py`: pular o WebSocket completamente, chamar `getRelayIPList` para descobrir a qual IP de relay a câmera está conectada no momento e mandar o protobuf type=6 para lá por TLS raw.

Resultado: a conexão continuava sendo fechada na hora.

Beleza. O relay espera pacientemente se a gente não manda nada (testado: conecta, espera 10 segundos, o servidor continua com a conexão aberta). Mas no momento em que a gente manda o protobuf, ele fecha. O encoding tinha que estar errado.

Vamos imprimir exatamente o que estamos enviando, campo por campo:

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

O campo 2 não está lá.

O campo 2 é a senha. Ele deveria ser uma string vazia (`""`). A função auxiliar `pb_string` tinha uma guarda:

```python
def pb_string(field_num, value):
    if not value:
        return b''   # <-- o bug
    ...
```

Uma string vazia é falsy em Python. Então `pb_string(2, "")` retornava `b''`. O campo 2 nunca foi incluído em nenhum protobuf que a gente mandou. Nunca. Em nenhuma sessão. Em nenhuma das tentativas anteriores.

O relay — que implementa validação no estilo proto2 — esperava que TODOS os campos declarados estivessem presentes. Quando o campo 2 faltava, ele rejeitava a mensagem fechando a conexão. Sem mensagem de erro. Só EOF.

A correção: dois bytes. `\x12\x00` — a tag do campo 2 (string) seguida de tamanho zero.

```python
def pb_string(field_num, value):
    encoded = value.encode('utf-8') if isinstance(value, str) else value
    tag = (field_num << 3) | 2  # wire type 2 = length-delimited
    return encode_varint(tag) + encode_varint(len(encoded)) + encoded
    # Agora emite corretamente \x12\x00 para strings vazias em vez de nada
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

O relay aceitou a autenticação. A conexão continua viva. O servidor manda pings a cada 5 segundos, exatamente como numa sessão de verdade.

A autenticação type=2 no mesmo relay também funcionou de primeira depois que o encoding foi corrigido. As duas conexões estáveis, ping/pong rodando.

---

## Parte 6: o cliente com duas conexões

Com os dois caminhos de autenticação funcionando, construí o `relay_remote_client.py` — um cliente que:

1. Faz login na API da Closeli para pegar um token
2. Consulta o `getRelayIPList` para descobrir o servidor de relay atual da câmera
3. Abre uma conexão de controle type=6 (TLS raw) e se autentica
4. Abre uma conexão de dados type=2 (TLS raw) e se autentica
5. Roda loops de ping/pong nas duas conexões em threads de background
6. Salva no disco os frames MediaPackage que chegam e serve eles via HTTP (MJPEG)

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

As chamadas de API:

```python
# Login
POST https://api.icloseli.com/core/v1/auth/login
Content-Type: application/x-www-form-urlencoded
Params: client_id, device_id, device_name, email, login_type=0, password, sig

# Descobre o relay da câmera
POST https://esd.icloseli.com/lookup/v6/getRelayIPList
Params: device_list=[{"device_id":"xxxxS_xxxxxxxxxxxx"}], productKey, sig
→ returns: { "data": { "xxxxS_...": [{"public_ip":"<relay_ip>","download_port":"50321",...}] } }
```

O algoritmo de assinatura (MD5V3) já tinha sido quebrado na sessão anterior, então essa parte foi tranquila.

---

## O que ainda falta

As duas conexões com o relay autenticam numa boa e continuam vivas. Mas a câmera não começa a mandar vídeo até receber uma mensagem XMPP LIVE_VIEW. Essa mensagem precisa ser roteada pelo relay até a câmera.

Mandar mensagens protobuf `MessageCmd` ou `ServerCmd` na conexão type=6 faz o relay fechar a conexão na hora — nenhum dos dois formatos é aceito ali. A conexão type=6 parece lidar só com autenticação + ping/pong, e não com o encaminhamento de XMPP.

A teoria mais forte é que o LIVE_VIEW precisa passar pelo canal JSON do WebSocket (por onde o app de verdade manda), e não pela conexão TLS raw type=6. Essa é a próxima peça a desvendar — seja capturando a mensagem WebSocket exata com o Frida, seja farejando o tráfego enquanto o app de verdade se conecta.

Ou então: simplesmente roubar a sessão quando o app do celular já estiver fazendo stream. Se o celular já mandou o LIVE_VIEW e a câmera já está enviando vídeo para o relay, uma conexão type=2 com a autenticação certa talvez comece a receber frames de vídeo na hora, sem a gente precisar mandar o LIVE_VIEW. Ainda não testei.

---

## Lições aprendidas

### 1. "WebSocket" era a hipótese errada desde o começo

Todas as evidências apontavam para o framing de WebSocket como culpado. Mas o Ghidra mostrou o caminho do código com clareza: `InteractWithServer` → `NonBlockingSSLWrite` → `wolfSSL_write`. Bytes crus num socket TLS. O WebSocket é só para o JSON. Testar a hipótese contra o binário teria me poupado semanas.

### 2. Uma falha silenciosa é o tipo mais perigoso

O relay fechava a conexão sem mandar erro nenhum. Nada de "400 Bad Request". Nada de "missing field". Só EOF. Isso tornava impossível diferenciar "endpoint errado", "versão de TLS errada", "encoding de protobuf errado" e "parâmetros de autenticação errados". Tudo parecia igual. A solução foi eliminar uma variável de cada vez — e, no fim, imprimir os bytes exatos que estavam sendo enviados.

### 3. Strings vazias falsy em Python vão estragar o seu dia

`if not value: return b''` é razoável na maioria dos casos. Para um protocolo binário que exige que todo campo opcional esteja explicitamente presente (semântica do proto2), é catastrófico. A guarda correta é `if value is None`.

### 4. O GhidraMCP muda o jogo da análise

Poder rodar 20 consultas no Ghidra numa conversa — decompila essa função, acha as xrefs para aquela string, procura funções que batem com esse padrão — sem trocar de janela nem esperar a interface acompanhar, tornou possível rastrear a cadeia de chamadas inteira numa única sessão. A combinação de análise estática (Ghidra) e dinâmica (Frida) é poderosa; colocar ferramentas conversacionais por cima do lado estático deixou tudo drasticamente mais rápido.

---

## Referência do protocolo

Para deixar completo, os campos protobuf que o relay realmente exige:

**Type=6 (sessão de controle)**:
```
user_name(1)=email, password(2)="" (MUST be present!),
device_name(3)=ANDRC_xxx, device_id(4)=ANDRC_xxx,
file_name(5)="{timestamp}_.raw", key(6)="ipcamcodec01",
type(7)=6, use_zlib(8)=1, version(9)="13.1",
channel_name(11)="websocket", cloud_token(13)=api_token,
unified_id(15)=email+timestamp, head_len(16)=4,
product_key(20)="xxxxxxxx-xxx", room_id(25)=uid, channel_no(27)=0
```

**Type=2 (sessão de dados)**:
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

**Resposta de autenticação** (63 bytes):
```
RelayMessage { message_type=2 (RESPONSE) }
Response { result=0, server_time="<ms timestamp>", session_id=0,
           cloud_token=<echoed back>, field7=4, field12=2 }
```

---

## Código

O código deste projeto está em [https://github.com/radzki/CloseliStreamServerRemote](https://github.com/radzki/CloseliStreamServerRemote).

---

*Este projeto foi feito para uso pessoal e fins educacionais, em hardware que é meu. O objetivo é ter controle local das minhas próprias câmeras, não acessar a infraestrutura de ninguém.*
