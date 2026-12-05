---
title: "Dando mãos e olhos ao Claude: revivendo um receptor de satélite Tocomsat morto"
description: "Como preparei um receptor de satélite Tocomsat Duplo Lite HD2 (Sunplus SPHE1506) morto para que uma IA pudesse ligá-lo, vê-lo, conversar com ele e apertar seus botões — e o que nós dois fizemos com isso: IPTV de qualquer provedor Xtream Codes, atualizações direto do GitHub com um cliente TLS de 50 KiB e a correção de um bug do firmware que apagava as configurações"
date: 2026-12-05
tags: [embedded, firmware, reverse-engineering, mips, ecos, iptv, e-waste, ai]
---

## Introdução


Tenho um Tocomsat Duplo Lite HD2 que ganhei de alguém faz um tempo. É um daqueles receptores de satélite que foram vendidos aos montes no Brasil e que deixaram de servir para qualquer coisa no dia em que o serviço por trás deles acabou. Ligue ele hoje sem o cartão SIM (eu perdi o meu) e ele te recebe com isto:

```
Security Error (4)
```

Não tem nada quebrado. A CPU está boa, a saída HDMI está boa, a porta de rede está boa. Um servidor sumiu, o fabricante sumiu junto, e um hardware perfeitamente funcional virou lixo.

Eu estou CANSADO de lixo eletrônico (pra ser sincero, eu nunca jogo eletrônico fora. Não chega a ser acumulação, mas dá pra dizer que tenho mais tralha do que gostaria...). Enfim, decidi que esse aqui não ia pro lixo.

**O objetivo**: fazer o aparelho voltar a ser útil como cliente IPTV para um provedor da *minha* escolha (bom, e agora da *sua*), sem nada no meio do caminho, e publicar tudo para que os aparelhos de outras pessoas também possam voltar à vida.

**O resultado**: [LiteHD2-revival](https://github.com/radzki/LiteHD2-revival) — um firmware modificado que você instala a partir de um pendrive. TV ao vivo, filmes e séries de qualquer assinatura Xtream Codes, configurações do provedor digitadas no próprio aparelho e atualizações baixadas direto da página de releases do GitHub.

**A parte honesta**: eu não fiz isso sozinho. Fiz com o Claude (o modelo da Anthropic, rodando como Claude Code no meu PC), e não teria conseguido sem ele. Talvez até conseguisse, mas teria levado *anos*, e isso levou dias. Bom, eu já tinha explorado essa placa uns 2 anos atrás, mas bati numa parede no binwalk do firmware e deixei de lado. Dessa vez eu queria testar o modelo mais recente do Claude, e a maior parte da leitura do disassembly, do design dos patches e do C no repositório é trabalho do Claude.

O que eu fiz foi outra coisa, e para mim é a parte mais interessante do projeto: montei a bancada que permitiu a uma IA explorar um hardware *sozinha*. Ela podia cortar a energia, olhar a tela, ler o console, escrever na RAM e apertar as teclas do controle remoto, ver o que acontecia e tentar de novo. Eu segurei o ferro de solda, o osciloscópio e o multímetro, tomei as decisões e desconectei as coisas quando tudo apagava (talvez eu devesse construir um braço robótico para automatizar isso também).

Então este post é sobre as duas coisas: a bancada e o que saiu dela.

![Menu principal](https://raw.githubusercontent.com/radzki/LiteHD2-revival/main/docs/menu.jpg)

**O aparelho**:
- **SoC**: Sunplus SPHE1506 (MIPS32, little-endian)
- **SO**: eCos, um único blob grande linkado estaticamente, dividido em módulos comprimidos com LZMA
- **Armazenamento**: flash SPI NOR de 16 MiB
- **Firmware**: `LITE_HD2_1.80`

---

## Parte 1: O ciclo de feedback

Este é o sistema de feedback que eu montei para o Claude explorar o hardware.

A ideia por trás dele: uma IA que só consegue ler um dump de firmware pode te dizer o que o código *provavelmente* faz. Para descobrir o que ele *realmente* faz, ela precisa rodar coisas no aparelho e observar o resultado. Cada peça abaixo fecha uma lacuna nesse ciclo.

```
                                   ┌──────────────────────────┐
  rede ──[ tomada smart ]─────────►│ energia                  │
                                   │                          │
  PC ──[ cabo RS232 ]──► Q7 ──────►│ UART RX     Tocomsat     │
  PC ◄──[ Arduino Nano ]◄── R146 ──│ UART TX     Lite HD2     │
                                   │                          │
  PC ──[ HTTP: WebRemote ]────────►│ teclas do controle       │
  PC ◄──[ captura HDMI ]◄──────────│ imagem                   │
                                   └──────────────────────────┘
```

### O dump (o caminho de volta)

Antes de qualquer coisa: a flash SPI (uma GD25Q128C, de 16 MiB), lida no próprio circuito com um CH341A e uma garra, duas vezes, com as duas leituras idênticas. Toda imagem construída depois é um patch em cima desse arquivo, e ele também é o botão de desfazer.

### Energia: uma tomada inteligente

Uma tomada Wi-Fi Tuya na alimentação do aparelho, controlada pela rede local com um pequeno script (`boxpower.sh on | off | cycle 3`). Parece trivial. É a peça que deixa o ciclo rodar sem eu estar na sala: um aparelho travado está a um comando de recomeçar do zero, e os logs de boot podem ser capturados desde o primeiro byte.

### Ouvidos: um Arduino Nano no pino TX do SoC

O aparelho tem um conector RS232 na traseira, e ele imprime um log de boot a 115200. Os quatro pads vazios na placa pareciam o header UART óbvio e não eram: eles levam ao footprint de um chip de 28 pinos que nunca foi montado.

O conector RS232 tem seu próprio problema. O conversor de nível dele é feito com dois transistores, e com um cabo normal de três fios a saída do próprio aparelho volta para a entrada. No momento em que o monitor de debug é desbloqueado, ele ecoa uma quebra de linha, ouve o próprio eco, ecoa isso de novo e se afoga numa tempestade sem fim.

A solução foi parar de usar o conector para leitura. Nada sofisticado: com o multímetro no modo continuidade, segui a saída RS232 de trás para frente, do conector, passando pelo estágio de transistores, até o SoC, e achei o ponto *antes* do transistor onde o sinal ainda é a lógica de 3,3 V do próprio chip. Esse ponto é um pad de resistor (R146). Soldei um fio ali e liguei num Arduino Nano com o pino de reset ligado ao terra. Um Nano preso em reset é só um adaptador USB-serial, que era tudo de que eu precisava: uma derivação limpa, em nível lógico, do que o chip está dizendo, antes da parte que estava causando problema.

Uma noite inteira de "o aparelho está mudo" acabou sendo um fio terra ruim. Hardware te mantém humilde.

### Voz: o cabo RS232, só em uma direção

A escrita continua passando pelo conector RS232, com só dois fios: o pino de transmissão do PC e o terra. O pino de recepção do cabo fica desconectado, então não tem nada para voltar. O transistor de recepção do aparelho (Q7) faz a conversão de nível.

Leitura em um adaptador, escrita no outro. Com isso, o monitor escondido do firmware fica utilizável: digite `mon` para desbloqueá-lo, limpe uma flag para liberar o console, e aí

```
MN> ew 0x80c4392c        # lê memória
MN> rw 0x80601310 0      # escreve memória
```

Escrever na memória é a parte mais importante. Significa que um patch pode ser testado com o aparelho rodando, na RAM, **sem gravar nada na flash**. Toda mudança neste projeto foi primeiro aplicada assim, observada, e só depois incorporada numa imagem.

### Dedos: o controle remoto web do próprio firmware

O firmware original traz um pequeno servidor HTTP chamado "WebRemote", com um endpoint `/api/ir/<key>`. Então apertar uma tecla do controle é um `curl`:

```bash
curl -b "$COOKIE" -d '' http://box/api/ir/enter
```

Tem até um script que digita texto no teclado virtual andando com o cursor por uma grade de 10x4: 131 toques de tecla para um endereço de servidor.

### Olhos: um stick de captura HDMI barato

Uma captura de quadro com `ffmpeg` a partir de um stick de captura USB depois de cada lote de teclas. O Claude lê imagens, então "aperta OK, olha a tela, decide o que fazer em seguida" virou um passo comum. É lento e é maravilhoso: mais de uma vez ele percebeu um toque de tecla perdido só de olhar.

### O ciclo e suas regras

Juntando tudo:

1. ler o código no dump e formar uma teoria
2. aplicar um patch na RAM pelo monitor
3. apertar teclas, capturar a tela, ler o console
4. se funcionar, incorporar numa imagem; se o aparelho travar, desligar e religar a tomada

E as regras que eu defini, porque um ciclo que consegue gravar a flash merece algumas:

- **Qualquer coisa que grave a flash precisa do meu aval explícito**, toda santa vez. O Claude levava o aparelho até a confirmação "Sim / Não" e parava ali até eu responder.
- **RAM primeiro**, flash por último.
- **Publicar é comigo**: commits e releases saem no meu nome, com a minha palavra.
- O provedor é sensível a excesso de requisições, então só requisições avulsas, nunca polling.

Esse último tipo de regra importa mais do que parece. O ciclo é rápido e incansável; nem tudo o que ele toca é seu para quebrar.

---

## Parte 2: Security Error (4)

A mensagem vem de uma função por onde passam todos os popups. Ela pede um código a uma rotina de "status de segurança" e, se o código não for zero, o que quer que o popup quisesse dizer é substituído por `Security Error (n)`:

| Código | Significado |
|---|---|
| 1 | falhou o desafio/resposta com um chip no barramento I2C |
| 3 | alguns bits de registradores do SoC não estão como deveriam |
| 4 | o cartão SIM não respondeu |

É o código 4: o aparelho quer o cartão SIM, e a única função do cartão era identificar o aparelho para um serviço que não existe mais. Um `jal` substituído por `move v0, zero` e os blocos do menu principal voltam a abrir.

O firmware também tinha mais coisa rodando em segundo plano do que eu esperava. Clientes de card sharing, threads consultando meia dúzia de hosts de DNS dinâmico, uma thread do tuner reconfigurando o LNB a cada poucos segundos, e uma thread que periodicamente pede a um servidor remoto um endereço de destino, uma faixa de portas e uma quantidade de pacotes, e então manda UDP para lá por até dez minutos. Vou deixar você decidir para que serve isso... Tudo isso fica desligado na imagem modificada.

---

## Parte 3: Um tradutor que mora dentro do aparelho

O firmware tem um front end de IPTV decente: uma tela de TV ao vivo com categorias e grades de filmes e séries com capas, temporadas e episódios. Ele espera uma API privada bem específica do outro lado.

Nossa primeira versão colocava um pequeno proxy num servidor meu, que falava essa API privada com o aparelho e Xtream Codes com o provedor. Funcionava, mas significava que todo aparelho do mundo dependeria do meu servidor. É exatamente o tipo de dependência que matou esses aparelhos, para começo de conversa.

Então a tradução tinha que ir para *dentro* do aparelho.

O plano: escrever C, compilar para MIPS, colocar num canto livre do firmware e redirecionar os cinco lugares onde o código de IPTV chama sua função auxiliar de requisição HTTP. O aparelho pede "a lista de canais", nosso código pede `get_live_streams` ao provedor, reescreve o JSON no formato que o front end espera e devolve isso.

A primeira execução derrubou o aparelho feio:

```
Exception num [4], cause: Address error Load
EPC 0x8333CADC   BADADDR 0xFFFF8002   s6 = 2
```

Olhe o `s6`. O firmware mantém um endereço base de registradores de hardware (`0xBFFE8000`) no registrador `$s6` **o tempo todo**, e os tratadores de interrupção usam ele sem carregá-lo. O C compilado usava o `s6` como um registrador callee-saved comum, chegou uma interrupção, e foi isso.

O clang não tem `-ffixed-s6` para MIPS. A solução é feia e eficaz: compilar para assembly, renomear todo `$22` para `$30` e fazer o build falhar se alguma instrução no binário final ainda mexer em `s6`, `gp`, `k0` ou `k1`.

Algumas outras coisas com que o tradutor teve que lidar:

- **Memória**. O catálogo completo de filmes de um provedor tem dezenas de megabytes de JSON. O aparelho não consegue guardar isso, muito menos transformar numa árvore. O tradutor percorre o JSON como um stream e guarda só os 500 filmes ou 300 séries mais recentes de uma categoria por vez.
- **Temporadas**. O front end aceita no máximo 30 episódios por entrada de temporada, então temporadas longas aparecem em partes: "2 (1-30)", "2 (31-60)".
- **Configurações**. Havia um submenu de configuração de proxy de que ninguém precisa. Suas quatro linhas de texto agora são *Servidor IPTV*, *Usuario*, *Senha* e *Formato*, guardadas pelo próprio código de configurações do firmware.

A coisa toda tem uns 17 KiB.

---

## Parte 4: "Tem certeza de que não tem nenhum jeito de baixar via HTTPS?"

O aparelho tem um menu de atualização que baixa um arquivo de descrição e depois uma imagem completa. Eu queria que ele apontasse para a página de releases do GitHub, para que nenhum servidor meu participasse das atualizações também.

O firmware até tem TLS: OpenSSL 0.9.8l, que vai no máximo até o TLS 1.0. O GitHub desliga na cara na hora.

O Claude tinha descartado essa possibilidade ("o aparelho só fala HTTP") e já estava projetando uma solução que contornasse isso. Eu fiz a pergunta do título desta seção, e a resposta honesta acabou sendo: tem um jeito, só dá trabalho. O aparelho precisa do seu próprio cliente TLS 1.2. Essa é a parte em que o humano no ciclo justifica o seu lugar: não por saber a resposta, mas por não aceitar a primeira.

**Achando espaço.** A imagem praticamente não tem espaço livre. Mas o firmware carrega uma pilha de aplicativos de mídia mortos, e um deles (Kartina TV) é um bloco de código autocontido de 90 KiB. O Claude tirou ele da tabela de aplicativos e preencheu o bloco com instruções `break`, e rodamos o aparelho assim por um tempo, como um canário. Nada nunca executou ali. 90 KiB de terreno livre.

**Construindo.** O [BearSSL](https://bearssl.org/) é feito para isso. Com exatamente uma cipher suite (ECDHE em P-256, ChaCha20-Poly1305, SHA-256) e verificação de assinaturas RSA/ECDSA, o cliente, incluindo nosso código HTTP, tem uns 50 KiB. Dessa vez ele precisa do GCC (que *consegue* reservar um registrador), de nenhuma `.bss` (o espaço depois do binário não é zerado) e do seu próprio `memcpy`, porque o GCC, todo prestativo, transforma um loop de `memcpy` escrito à mão numa chamada a `memcpy`.

Antes de chegar perto do aparelho, o Claude rodou exatamente o mesmo binário no `qemu-mipsel`, com o `socket`/`connect`/`read`/`write` do firmware mapeados para a libc. Isso pegou a maioria dos bugs bobos no PC, e não num aparelho que precisa ser desligado e religado depois de cada um.

**O primeiro download de verdade derrubou o aparelho.** A verificação funcionou, o download de 16 MiB funcionou e, logo depois: exceção de CPU. A página de atualização faz seu trabalho a partir de um timer da interface, e nosso código bloqueou esse timer por 84 segundos; a fila de mensagens da thread principal transbordou e as coisas desandaram a partir daí. A solução foi fazer o que o código original faz: um pedaço de 64 KiB por tick do timer. Mesma velocidade, a barra de progresso anda, nada fica passando fome.

Uma limitação sobre a qual quero ser transparente: o cliente **não** valida o certificado do servidor. Não existe repositório de certificados confiáveis no aparelho, e não quisemos fingir o contrário com uma meia-solução. A conexão é criptografada, o que protege contra uma rede curiosa, mas não contra um atacante ativo. Isso está escrito no README.

Com HTTPS funcionando, mais um recurso saiu barato: uma thread em segundo plano pergunta ao GitHub a cada seis horas se existe uma versão mais nova e, se existir, o texto no meio do menu principal muda para "Nova versão 3.02 em Utilitários". Ela nunca instala nada sozinha.

---

## Parte 5: O bug que comia as configurações

Duas vezes durante o projeto, as configurações do provedor digitadas no aparelho simplesmente sumiram depois de reiniciar. Tínhamos teorias. Por um tempo, a hipótese de trabalho do Claude era "elas se perdem quando o número da versão sobe", o que batia com quatro de quatro observações e estava completamente errado.

A causa real é um bug no firmware original:

1. As configurações ficam em grupos. Um checksum de três dos grupos é guardado junto deles.
2. No boot, se o checksum guardado não bate, o firmware carrega os padrões de fábrica para **tudo** e grava isso na flash na hora.
3. Salvar *um* grupo recalcula o checksum a partir da RAM, incluindo bytes de *outro* grupo que foram alterados na RAM mas nunca salvos.

Então: alguma coisa muda um byte do grupo A sem salvar, você mexe no ajuste de contraste (o grupo B é salvo, o checksum é regravado) e o aparelho reinicia antes de o grupo A ser salvo. No boot seguinte, o checksum não bate, e toda configuração que você já fez desaparece. Uma atualização só fornece o reinício; uma queda de energia funciona igualzinho.

Depois de entender isso, reproduzir levou um byte alterado na RAM, um toque de tecla na página de AV e um corte de energia. Configurações apagadas, sob demanda.

A correção é uma instrução. A rotina de checksum termina assim:

```
xor   v0, v1, v0      ; guardado ^ calculado
sltiu v1, v1, 1       ; guardado == 0 ?
movz  a0, v1, v0      ; bate -> "nunca gravado", senão 1
```

Troque o `movz` por um simples `move a0, v1` e a rotina passa a reportar só "esta área nunca foi gravada", que continua carregando os padrões, enquanto uma área com checksum divergente é carregada como está. O próximo salvamento grava um checksum correto de novo. Mesma reprodução no firmware modificado: o aparelho volta direto para a TV ao vivo.

Esse bug provavelmente vem apagando senhas de Wi-Fi e listas de canais das pessoas durante toda a vida do produto.

---

## Parte 6: O ensaio geral

Publicar uma imagem que só rodou num aparelho cheio dos nossos experimentos seria trapacear. Então o último teste foi o que um desconhecido faria:

1. Gravar o dump **original** de volta com o pendrive. O aparelho mostra `Security Error (4)` de novo. Ótimo, é assim que está o aparelho de todo mundo.
2. Baixar o `rom.bin` da página de releases do GitHub, conferir o SHA-256 e colocá-lo sozinho num pendrive FAT32 como `recovery/rom.bin`.
3. Ligar. O bootloader mostra uma porcentagem por uns cinco minutos e termina com "Upgrade Success".
4. Tirar o pendrive e ligar: menu principal, em português, sem erro de segurança.
5. Digitar servidor, usuário e senha com o teclado virtual. A TV ao vivo toca. Filmes e séries carregam.

Passou. A imagem da release tem as áreas onde o meu aparelho guardava seus próprios dados preenchidas com `FF`, e essa foi a primeira vez que essas áreas em branco rodaram em hardware de verdade.

---

## O que deu errado

Seria desonesto apresentar isso como uma execução limpa. Alguns destes erros são meus, outros são do Claude, e acho que a lista é mais útil com os nomes.

### Um padrão bonitinho que era pura coincidência (Claude)

"As configurações se perdem quando a versão sobe" era sustentado por todas as observações que tínhamos. O que resolveu a questão foi ler o código que carrega as configurações e depois reproduzir a perda de propósito. Justiça seja feita, o Claude marcou o padrão como não comprovado toda vez que o mencionou, e o abandonou assim que a evidência apareceu.

### Bloqueando um timer da interface por um minuto e meio (Claude)

O primeiro download por HTTPS funcionou, no sentido de que o arquivo chegou. Aí o aparelho caiu. Firmware construído em torno de um loop de mensagens não perdoa quem não retorna.

### Um one-liner de shell que pulou o toque de tecla (Claude)

`n=$(grep -c ...) && press_key` não aperta a tecla quando a contagem é zero, porque o `grep` sai com código 1. Duas confirmações de gravação na flash nunca foram enviadas, e por um tempo a culpa caiu na imagem.

### Desligando o aparelho durante o boot (Claude)

Uma verificação defeituosa de "travou?" cortou a energia três vezes enquanto o aparelho ainda estava iniciando. Nada morreu, mas isso embaralhou a investigação da perda de configurações por um dia.

### Fazendo dump de memória pelo monitor (Claude)

Umas cinquenta leituras seguidas e o firmware imprime `ISR/DSR code ... will lock the system`, e então faz exatamente isso. Sem imagem, sem rede, sem console até o próximo desliga e liga. Um punhado de leituras por boot, tudo bem. Centenas, não.

### Confiar que o aparelho ia ligar (eu)

O bootloader original às vezes trava logo ao ligar, antes de ler qualquer coisa: sem imagem, nada. Eu desconectei tudo e esperei trinta segundos, duas vezes, convencido de que tínhamos brickado o aparelho. É o loader original, acontece mais quando o aparelho ficou desligado por um tempo, e três segundos desligado e ligar de novo resolve. Isso agora está nas instruções de instalação, porque quem estiver começando *vai* passar por isso.

### O fio terra ruim (eu)

Veja a Parte 1. Uma noite de silêncio.

---

## O que eu acho de trabalhar desse jeito

Bom. O uso de IA ainda pode ser polêmico, e o assunto rende vários posts, que eu pretendo escrever em algum momento, se alguém se importar. Por ora, meus dois centavos, do ponto de vista de engenharia de software: os LLMs tiraram a graça de bater numa parede por horas, não conseguir resolver o problema, fechar o computador, comer alguma coisa, cortar a grama, tomar um banho e MILAGROSAMENTE, do nada, a solução aparecer na sua cabeça. Isso era divertido. Não bater na parede, mas a sensação de realização quando você resolve o problema. Isso não acontece mais. Temos um parça do Stack Overflow que te dá a resposta (bom, mais precisamente, escreve a resposta direto no código).

Então, enquanto essa parte se foi, outra tomou o lugar dela (pelo menos no meu caso, porque eu tenho muitos hobbies): prototipagem rápida, derrubar antigas "paredes impossíveis" (como a exploração do firmware deste projeto, por exemplo) e, mais importante, *aprender coisas novas*. O maior obstáculo para mim, ao explorar hobbies, sempre foi a curva de aprendizado de alguns deles. Eu já tinha que usar a maior parte dos meus neurônios para resolver as coisas no trabalho, então, quando começava um projeto paralelo, nem sempre queria aprender inteiramente um pedaço muito específico de conhecimento. Eu queria relaxar criando. É isso que a IA está me dando neste momento. A alegria de aprender *com facilidade* o que eu preciso aprender e, para o que não é tão importante absorver, de ter a ideia geral enquanto ela faz o trabalho.

Faço engenharia reversa de coisas há algum tempo. É a primeira vez que pareceu ter um colega na bancada que nunca se cansa de desligar e religar o aparelho.

Enfim, vou parar com esse papo, talvez eu volte a falar disso.

---

## Limitações

- Testado em exatamente um aparelho: o meu.
- Sem validação de certificado na conexão de atualização (veja a Parte 4).
- O Wi-Fi passa pelo driver Realtek original, que pode cair durante filmes longos. Use cabo para filmes e séries.
- Cada categoria mostra os 500 filmes ou 300 séries mais recentes. Os títulos perdem os acentos.
- A recepção de satélite saiu dos menus. Agora isto é um aparelho de IPTV.
- O projeto não fornece canais, listas nem contas. Você traz a sua própria assinatura.

---

## Links

- Código, instruções de build e guia de instalação: [github.com/radzki/LiteHD2-revival](https://github.com/radzki/LiteHD2-revival)
- Imagem pronta: [Releases](https://github.com/radzki/LiteHD2-revival/releases) (`rom.bin`, com `SHA256SUMS`)

---

*Se você tem um desses numa gaveta: ele não está quebrado. Use por sua conta e risco: gravar firmware pode matar um aparelho, e você é responsável pelo que assiste e pela conformidade do seu equipamento com as regras do seu país. O projeto não tem relação com a Tocomsat nem com nenhum provedor de IPTV.*
