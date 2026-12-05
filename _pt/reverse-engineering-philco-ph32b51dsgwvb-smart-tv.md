---
title: "Engenharia reversa da Smart TV Philco PH32B51DSGWVB"
description: "Modificando o firmware de uma Smart TV de entrada para rodar o SS-IPTV"
date: 2021-01-15
tags: [embedded, firmware, smart-tv]
---

## Introdução

O objetivo: instalar o [SS-IPTV](https://ss-iptv.com/) na velha smart TV Philco do meu avô, para ele poder assistir streams IPTV (m3u/m3u8) durante a pandemia. Simples, né?

A loja de apps da TV está basicamente morta — a maioria dos apps não funciona mais. Mas o hardware continua funcionando. Hora de fuçar no firmware.

---

## Obtendo o firmware

A Philco disponibiliza os firmwares para download no site deles:
[https://www.philco.com.br/site_o/index.php/indexs/drivers/](https://www.philco.com.br/site_o/index.php/indexs/drivers/)

Digite o número de série e baixe o arquivo `.bin`.

---

## Extraindo o firmware

Rodando o `binwalk` no arquivo do firmware:

```console
$ binwalk PH32B51DSGWVB.orig.bin

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             POSIX tar archive, owner user name: "img"
```

Surpreendentemente simples — é só um arquivo tar. Extraindo:

```bash
#!/bin/bash
mkdir PH32B51DSGWVB && cd PH32B51DSGWVB && tar -xvf ../$1
```

O conteúdo do arquivo:

```
0.vmlinux.rescue.bin  checksum.exe  customer     font.ttf   mkfs.jffs2     ...
busybox               config.txt    flash_erase  install_a  mkyaffs2image  ...
```

Depois de investigar um pouco, o arquivo interessante é o `squashfs1.img`, dentro do diretório `package2`:

```console
$ binwalk package2/squashfs1.img

DECIMAL       HEXADECIMAL     DESCRIPTION
--------------------------------------------------------------------------------
0             0x0             Squashfs filesystem, little endian, version 4.0, compression:gzip, size: 99022797 bytes, 2588 inodes, blocksize: 131072 bytes
```

Extraindo o sistema de arquivos SquashFS:

```console
$ unsquashfs package2/squashfs1.img
$ ls squashfs-root/

bin  dev  etc  lib  mnt  proc  sbin  sys  tmp  tmp_orig  usr  var
```

Agora temos acesso ao sistema de arquivos raiz da TV.

---

## Entendendo o framework da interface

Os arquivos em `/usr/local/bin/dfbApp/qt/Resource/ui_script/TV036_1_ISDB` são especialmente interessantes. A interface da TV é construída com arquivos XML no estilo RSS, com scripts Lua embutidos.

Por exemplo, o `NetworkPage.rss` define o menu de apps de rede:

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

    <!-- ... mais serviços ... -->
</onEnter>

<onUserInput>
    if(select == "$[YOUTUBE]") {
        Misc_SwitchToYoutube();
    }
    else if(select == "$[PICASA]") {
        Misc_SwitchToPicasa();
    }
    <!-- ... mais handlers ... -->
</onUserInput>
</rss>
```

Cada serviço tem uma função `Misc_SwitchTo*()` correspondente. Meu plano inicial: substituir a `Misc_SwitchToPicasa()` por uma chamada que carregasse o SS-IPTV.

Mas qual binário de fato lê esses arquivos e chama essas funções?

---

## Encontrando o binário principal

Depois de fuçar pelo sistema de arquivos, encontrei a aplicação central: **DvdPlayer** (sim, é sério — foi esse o nome que deram à aplicação principal da TV).

Esse binário cuida de tudo: sintonia de canais, abertura de apps, renderização da interface e mais.

Procurando strings relacionadas ao Picasa:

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

Rodar o `binwalk` no binário confirma que é um executável MIPS de 32 bits:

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

A saída revela caminhos para arquivos de configuração, bibliotecas SSL, configurações de rede e mais — uma mina de ouro de informações sobre o funcionamento interno do sistema.

---

## Decompilando com o Ghidra

Usando o [Ghidra](https://ghidra-sre.org/) para decompilar e analisar o binário, encontrei as funções relacionadas ao Picasa. A TV usa um navegador chamado `qjyBrowser` (em `/usr/local/bin/dfbApp/qjyBrowser`) para renderizar os apps web.

Meu plano: trocar a URL de login do Picasa na `Misc_SwitchToPicasa()` (que fica no segmento `.data` do DvdPlayer) pela URL do SS-IPTV (`https://app.ss-iptv.com/`).

---

## Reempacotando o firmware

Depois de modificar o binário, reempacote a imagem SquashFS:

```bash
#!/bin/bash
# Rodar dentro do diretório package2
rm squashfs1.img
sudo chown -R root:root squashfs-root/
mksquashfs squashfs-root/ squashfs1.img
sudo rm -rf squashfs-root
```

Depois reempacote o arquivo inteiro do firmware:

```bash
#!/bin/bash
cd PH32B51DSGWVB
pax -wf ../PH32B51DSGWVB.bin *
```

Copie o firmware modificado para um pendrive e grave pelo menu de recovery da TV.

---

## Primeira tentativa: fracasso

O firmware gravou sem problemas, mas o SS-IPTV não funcionou. O `qjyBrowser` é velho demais e incompatível com o web app do SS-IPTV.

Mas peraí — o YouTube ainda funciona nessa TV. Como?

De volta ao Ghidra.

---

## Descobrindo o navegador Qt

Investigando mais, descobri que o YouTube usa um navegador _diferente_ — um baseado em Qt:

```
SwitchToYoutube()

execQtTestBrowser.sh -useragent %s -no-loading-status -remote-inspector-port 9222 -service-type youtube http://www.youtube.com/tv
```

O Flickr também usa esse navegador Qt. Então, em vez de sequestrar o Picasa (que usa o `qjyBrowser`, mais antigo), vou sequestrar o Flickr:

```
SwitchToFlickr()  →  Modified to load SS-IPTV

execQtTestBrowser.sh -useragent %s -no-loading-status -remote-inspector-port 9222 -service-type youtube http://app.ss-iptv.com/
```

Deixei o YouTube intacto, já que meu avô usa ele de verdade.

---

## Segunda tentativa: problemas de compatibilidade com JavaScript

Reempacotei e gravei. Continua não funcionando.

O JavaScript do SS-IPTV precisa de:

1. **Acesso ao endereço MAC** — o navegador da TV não expõe isso
2. **API `window.history`** — não suportada pelo navegador Qt

A solução: hospedar localmente uma versão modificada do SS-IPTV. Convenientemente, a TV roda um servidor HTTP leve com suporte a CGI — perfeito para servir o JavaScript com patch.

---

## Fazendo patch no JavaScript

### Criando um stub para a API de histórico

```javascript
this._deviceInfoInterface.history = function () {
  return [];
};
```

### Deixando o endereço MAC fixo no código

```javascript
prepareMAC: function (a) {
    if (null == a || "" == a) return "00:00:00:00:00:00";
    // ... lógica de formatação do MAC ...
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

O bundle JS modificado vai na raiz do servidor HTTP da TV:

```console
$ ls tmp_orig/www/

index.html  tv.js
```

---

## Resultado final

Reempacota, grava e...

![SS-IPTV rodando na TV Philco](https://i.ibb.co/m4Jxxb1/efece87a-17ba-40e6-89e1-ac80c5fc942f.jpg)

**Funciona!**

A interface é lenta (é hardware velho, afinal), mas a reprodução de vídeo é fluida. Missão cumprida.

---

## Conclusão

O que começou como um simples "instalar um app pro vovô" virou um mergulho profundo em:

- Extração e reempacotamento de firmware (tar + SquashFS)
- Engenharia reversa de um binário MIPS com o Ghidra
- Entender um framework de interface proprietário baseado em RSS/Lua
- Fazer patch em JavaScript para contornar APIs que faltavam no navegador

A TV agora está felizona servindo streams IPTV. Nada mal para um hardware que foi basicamente abandonado pelo fabricante.
