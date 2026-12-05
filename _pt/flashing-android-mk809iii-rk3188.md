---
title: "Gravando Android no MK809III: uma história de bricks de mentira"
description: "Recuperando um stick Android RK3188 com o bootloader corrompido usando o modo Mask ROM, o rkflashtool e o upgrade_tool da Rockchip"
date: 2026-03-11
tags: [embedded, android, rockchip, firmware, hardware]
---

## Introdução

Tenho um MK809III — um stick Android minúsculo lá de 2013, construído em volta de um SoC Rockchip RK3188. Ele estava rodando uma instalação customizada de Debian Linux fazia um tempo, mas eu queria colocar o Android de fábrica de volta nele.

Simples, né?

Três tentativas depois, com o aparelho parecendo completamente morto, finalmente consegui. Aqui está tudo o que aprendi — inclusive o erro que parecia um brick, mas não era.

**O objetivo**: gravar o Android 4.4 de fábrica na eMMC do MK809III.

**O aparelho**:
- **SoC**: Rockchip RK3188 (quad-core Cortex-A9, 28nm)
- **Armazenamento**: eMMC de 8GB (acessada como MTD/NAND pelo bootloader)
- **Firmware**: `T010_8723bs_4.4_1080_20140924.img` (pacote RKFW de 519MB)

---

## Parte 1: O pacote de firmware

O firmware da Rockchip vem empacotado como um arquivo RKFW, que é um formato de contêiner aninhado. O invólucro externo é desempacotado com o `afptool`:

```bash
./rkflashtool/afptool -unpack T010_8723bs_4.4_1080_20140924.img partitions/
```

Isso te dá as imagens das partições de verdade:

| Arquivo | Tamanho | Partição |
|---|---|---|
| `misc.img` | 48K | misc (flags do bootloader) |
| `kernel.img` | 11M | kernel |
| `boot.img` | 12M | boot (ramdisk) |
| `recovery.img` | 15M | recovery |
| `system.img` | 482M | system (o Android em si) |
| `RK3188Loader(L)_V2.13.bin` | 197K | bootloader |
| `parameter` | 645B | tabela de partições |

O arquivo `parameter` é o mais importante — ele define o layout das partições na eMMC:

```
CMDLINE:...mtdparts=rk29xxnand:0x00002000@0x00002000(misc),
0x00006000@0x00004000(kernel),0x00006000@0x0000a000(boot),
0x00010000@0x00010000(recovery),...0x00180000@0x005e2000(system),...
```

---

## Parte 2: Modo de atualização pelo cartão SD — não funciona

Os aparelhos Rockchip têm um mecanismo de atualização pelo cartão SD: você grava o bootloader, o parameter assinado e o firmware em setores específicos de um cartão SD, insere o cartão e o aparelho se atualiza sozinho a partir dele.

Gravei os três componentes no cartão usando `dd`:

```bash
# Bootloader no setor 64
sudo dd if='RK3188Loader(L)_V2.13.bin' of=/dev/sda seek=64 conv=sync,fsync bs=512

# Parameter assinado no setor 0x2000
./rkflashtool/rkcrc -p partitions/parameter parameter_android.img
sudo dd if=parameter_android.img of=/dev/sda seek=$((0x2000)) conv=sync,fsync bs=512

# Firmware no setor 0x4000
sudo dd if=T010_8723bs_4.4_1080_20140924.img of=/dev/sda seek=$((0x4000)) conv=sync,fsync bs=512
```

Coloquei o cartão e liguei. O aparelho bootou direto no shell do miniroot — ignorando completamente a imagem de atualização no cartão SD. O mecanismo de atualização automática nunca disparou.

---

## Parte 3: Gravando via MTD a partir do miniroot — um sucesso catastrófico

Se a atualização automática não funciona, talvez eu possa simplesmente gravar as partições na mão a partir do shell do miniroot. Afinal, o miniroot tem um shell.

De dentro do miniroot:

```sh
cat /proc/mtd
```

```
dev:   size   erasesize  name
mtd0: 00400000 00000000 "misc"
mtd1: 01000000 00004000 "boot"
mtd2: 01000000 00004000 "kernel"
mtd3: 02000000 00004000 "recovery"
mtd4: 1ca400000 00004000 "system"
```

A eMMC estava acessível como block devices MTD. Montei a partição ext4 do cartão SD, conferi que as imagens estavam lá e comecei a gravar:

```sh
mount /dev/mmcblk0p1 /mnt
dd if=/mnt/android/misc.img     of=/dev/mtdblock0
dd if=/mnt/android/kernel.img   of=/dev/mtdblock2
dd if=/mnt/android/boot.img     of=/dev/mtdblock1
dd if=/mnt/android/recovery.img of=/dev/mtdblock3
dd if=/mnt/android/system.img   of=/dev/mtdblock4
sync
```

Tudo gravou sem nenhum erro. Tirei o cartão SD, desliguei, liguei.

Nada. Nenhum LED, nenhuma saída HDMI, nenhuma resposta de qualquer tipo.

O aparelho parecia completamente morto.

---

## Parte 4: O "brick" que não era

O primeiro instinto com uma placa morta é entrar em pânico. O segundo é ligá-la num PC via USB e olhar o `lsusb`.

```bash
lsusb | grep 2207
```

```
Bus 001 Device 013: ID 2207:310b Fuzhou Rockchip Electronics Company RK3188 in Mask ROM mode
```

O aparelho estava vivo. Ele tinha caído no **modo Mask ROM** — uma ROM gravada no próprio silício do RK3188 que entra em ação quando o bootloader na eMMC é inválido ou não existe. É um recurso de hardware que literalmente não dá para desativar, então aparelhos com RK3188 realmente não têm como virar um brick permanente por software.

O que aconteceu: o `mtdblock0` ("misc") não é só a partição misc do Android. O RK3188 guarda o bootloader **IDB (ID Block)** bem no começo da NAND — o que se sobrepõe à localização física da partição MTD misc. Gravar o `misc.img` no `mtdblock0` sobrescreveu os blocos do IDB, deixando o aparelho sem nenhum bootloader válido para rodar.

O modo Mask ROM se comunica via USB usando o protocolo rockusb. Com as ferramentas certas, dá para regravar tudo a partir do PC.

---

## Parte 5: Recuperando via USB

### Ferramentas

- `rkflashtool` — cliente rockusb open source, cuida da gravação das partições
- `upgrade_tool` da Rockchip — binário proprietário, necessário para gravar o bootloader (mais sobre o porquê lá embaixo)

```bash
git clone https://github.com/neo-technologies/rkflashtool.git
cd rkflashtool && make && cd ..

# o upgrade_tool fica no repositório rkbin
git clone --depth 1 https://github.com/rockchip-linux/rkbin.git
```

### Passo 1 — Inicializar o aparelho

No modo Mask ROM, o aparelho não tem a RAM inicializada nem nenhum loader USB rodando. Antes de conseguir conversar direito com ele, você precisa enviar dois blobs binários:

1. **DDR init**: inicializa a RAM LPDDR2
2. **USB plug**: o miniloader que fala o protocolo rockusb completo

Os dois estão embutidos dentro do `RK3188Loader(L)_V2.13.bin`, num formato empacotado específico da Rockchip. Extraia com Python:

```python
d = open('RK3188Loader(L)_V2.13.bin', 'rb').read()
open('rk3188_ddr.bin', 'wb').write(d[0x14a:0x14a+12288])
open('rk3188_usbplug.bin', 'wb').write(d[0x314a:0x314a+59392])
```

Depois envie os dois:

```bash
sudo ./rkflashtool/rkflashtool l < rk3188_ddr.bin    # Carrega o DDR init
sudo ./rkflashtool/rkflashtool L < rk3188_usbplug.bin # Carrega o USB plug

# Confere
sudo ./rkflashtool/rkflashtool v
# chip version: 310B-2013.01.31-V101
```

Agora o aparelho está em modo rockusb e pronto para aceitar operações de flash.

### Passo 2 — Gravar a tabela de partições

```bash
sudo ./rkflashtool/rkflashtool P < partitions/parameter
```

### Passo 3 — Gravar as imagens das partições

O `rkflashtool w` aceita o nome de uma partição e usa o arquivo parameter para achar o offset correto automaticamente:

```bash
sudo ./rkflashtool/rkflashtool w misc     < partitions/Image/misc.img
sudo ./rkflashtool/rkflashtool w kernel   < partitions/Image/kernel.img
sudo ./rkflashtool/rkflashtool w boot     < partitions/Image/boot.img
sudo ./rkflashtool/rkflashtool w recovery < partitions/Image/recovery.img
sudo ./rkflashtool/rkflashtool w system   < partitions/Image/system.img  # 482MB, ~5 min
```

### Passo 4 — Gravar o bootloader (e por que o rkflashtool não consegue)

O `rkflashtool` tem um comando `j` para gravar "IDBlocks" (setores crus da NAND). Mas ele manda blocos crus de 512 bytes — não faz ideia do formato de IDB que a BootROM do RK3188 espera.

O formato do IDB não é nada trivial:
- O magic number no setor 0 é criptografado com RC4 usando uma chave fixa
- O cabeçalho contém os offsets dos estágios de DDR init e do miniloader
- Várias cópias redundantes são gravadas nos offsets de setor `64 + 1024*n`

O `upgrade_tool` da Rockchip cuida de tudo isso internamente:

```bash
sudo rkbin/tools/upgrade_tool ul 'partitions/RK3188Loader(L)_V2.13.bin'
```

```
Loading loader...
Support Type:RK310B   Loader ver:2.13   Loader Time:2014-03-03 18:08:38
Prepare IDB Start
Prepare IDB Success
Download IDB Start
Download IDB Success
Upgrade loader ok.
```

### Passo 5 — Reiniciar

```bash
sudo ./rkflashtool/rkflashtool b
```

O Android boota. O primeiro boot leva uns 60 segundos enquanto ele inicializa a partição userdata.

---

## Onde eu errei

### Gravar o misc.img no mtdblock0

A partição MTD "misc" e os blocos IDB do bootloader dividem fisicamente a mesma área da NAND. Do ponto de vista do miniroot, o `mtdblock0` é a partição misc e gravar o misc.img nela deveria ser tranquilo. Só que a BootROM do RK3188 lê os blocos IDB a partir do setor físico 64, que fica dentro dessa mesma área. Sobrescrever isso com o misc.img do Android (um arquivinho de 48K quase todo de zeros) matou o IDB.

**Lição**: nunca grave imagens de partição direto pelos block devices MTD em aparelhos RK3188. Use sempre o método de gravação via USB.

### Tentar usar o rkflashtool para tudo

O `rkflashtool` é ótimo para ler e gravar partições do flash via USB, mas ele não consegue gravar o bootloader. O formato de IDB criptografado com RC4 e a estratégia de gravar várias cópias exigem o `upgrade_tool`. Uma ferramenta não substitui a outra.

---

## A rede de segurança inquebrável

O que salvou o aparelho foi uma coisa que eu nem sabia que existia: o modo Mask ROM do RK3188. Todo SoC da Rockchip tem uma ROM imutável que roda antes de qualquer código externo. Se o bootloader na NAND/eMMC estiver corrompido ou não existir, o chip cai nessa ROM e expõe uma interface USB para recuperação.

Desde que:
- O chip em si esteja fisicamente inteiro
- Você tenha um cabo USB e um PC rodando Linux

...o aparelho nunca vira um brick de verdade. Sempre dá para recuperar.

---

## Recursos

Todos os arquivos necessários para a gravação (binário do bootloader, arquivo parameter) estão no [repositório mk809iii no GitHub](https://github.com/radzki/mk809iii/tree/master/android). O pacote de firmware original de 519MB está anexado à [release v1.0-android](https://github.com/radzki/mk809iii/releases/tag/v1.0-android).

---

*O procedimento completo de gravação, com os comandos exatos, está documentado no [README](https://github.com/radzki/mk809iii#flashing-stock-android).*
