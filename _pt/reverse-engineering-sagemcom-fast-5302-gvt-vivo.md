---
title: "Engenharia reversa do Sagemcom F@ST 5302 (GVT/VIVO)"
description: "Conseguindo um shell root no roteador Sagemcom F@ST 5302 via UART"
date: 2021-01-14
tags: [router, embedded, uart]
---

## Introdução

Eu tinha um roteador [Sagemcom F@ST 5302](https://www.manualslib.com/products/Sagemcom-F-St-5302-9140809.html) velho pegando poeira — herança de um amigo. Quando precisei de um roteador sobrando para uma rede de laboratório e o que eu costumo usar estava ocupado em outro projeto, resolvi dar uma chance pra ele. O que era pra ser uma configuração rápida virou uma sessão de engenharia reversa bem interessante.

Meu primeiro instinto com qualquer sistema embarcado: procurar uma interface UART.

---

## Encontrando a UART

Abrindo o roteador e olhando a PCB, você encontra um header UART de 4 pinos. O layout, da frente para trás, é mais ou menos este:

```
┌─────────────────────────────┐
│  LEDs (frente do roteador)  │
├─────────────────────────────┤
│  Dissipador da CPU          │
├─────────────────────────────┤
│  Header UART (4 pinos):     │
│    • RX                     │
│    • TX                     │
│    • GND                    │
│    • 3.3V                   │
├─────────────────────────────┤
│  Portas Ethernet (traseira) │
└─────────────────────────────┘
```

---

## Conectando na UART

Use um adaptador USB-TTL (ou um Arduino com o RST em curto com o GND) para conectar nos pinos da UART. Depois abra uma sessão serial:

```console
screen -L /dev/ttyUSB0 115200
```

A flag `-L` ativa o log, o que é útil para capturar as mensagens de boot e a saída de debug.

---

## Escapando do shell restrito

Depois de conectar, você ganha um TTY — mas logo percebe que a maioria dos comandos comuns está bloqueada. O roteador roda um shell restrito que filtra ou suprime a saída dos binários mais comuns.

O truque é encadear um comando que _é_ permitido (tipo o `ping`) com `bash`. Como o shell executa a linha inteira, dá pra escapar do ambiente restrito:

```console
ping 8.8.8.8 -c 1 > /dev/null 2>&1; bash
```

Isso abre um bash de verdade — com privilégios de root.

---

## Desativando o firewall para acesso remoto

As regras padrão do firewall bloqueiam conexões de entrada. Se você quiser habilitar o Telnet para um acesso remoto mais prático (em vez de depender da conexão serial), limpe as regras do iptables:

```console
iptables -P INPUT ACCEPT
iptables -P FORWARD ACCEPT
iptables -P OUTPUT ACCEPT
iptables -t nat -F
iptables -F
iptables -X
```

---

## Obtendo as credenciais

Tem dois jeitos de conseguir a senha de admin:

1. **Quebrar o hash** em `/etc/passwd` usando o John the Ripper (demorado)
2. **Inspecionar o código-fonte da interface web** — a senha fica exposta no HTML (fácil)

As credenciais:

```
superadmin:1234567gvt
```

---

## Log de boot para referência

Aqui está a saída do bootloader CFE para referência. Ela confirma que estamos lidando com um aparelho baseado no BCM6328:

```console
CFE version 7.222.1 for BCM96328 (32bit,SP,BE)
Build Date: Wed Apr  3 15:07:05 CST 2013 (cookiechen@SZ01007.DONGGUAN.CN)
Copyright (C) 2005-2012 SAGEMCOM Corporation.

HS Serial flash device: name ID_W25X64, id 0xef17 size 8192KB
Total Flash size: 8192K with 2048 sectors
Chip ID: BCM6328B0, MIPS: 320MHz, DDR: 320MHz, Bus: 160MHz
Main Thread: TP0
Memory Test Passed
Total Memory: 67108864 bytes (64MB)
Boot Address: 0xb8000000

Board IP address                  : 192.168.1.1:ffffff00
Host IP address                   : 192.168.1.100
Gateway IP address                :
Run from flash/host (f/h)         : f
Default host run file name        : vmlinux
Default host flash file name      : bcm963xx_fs_kernel
Boot delay (0-9 seconds)          : 1
Board Id (0-4)                    : F@ST5302V2
Primary AFE ID OVERRIDE           : 0x00000001
Bonding AFE ID OVERRIDE           : 0x00000002
Number of MAC Addresses (1-32)    : 11
Base MAC Address                  : 2c:39:96:f7:ae:14
PSI Size (1-64) KBytes            : 40
Enable Backup PSI [0|1]           : 0
System Log Size (0-256) KBytes    : 64
Main Thread Number [0|1]          : 0
Voice Board Configuration (0-0)   : LE89116

*** Press any key to stop auto run (1 seconds) ***
```

---

## Comandos úteis da CLI

Com acesso ao shell, aqui vão alguns comandos práticos para configurar o roteador:

### Configuração da WAN

```console
# Remove o serviço WAN existente
wan delete service eth3.0

# Adiciona um novo serviço WAN com IPoE
wan add service eth3 --protocol ipoe --firewall disable --nat enable --igmp enable --dhcpclient enable

# Mostra/define o gateway padrão
defaultgateway show
defaultgateway config eth3.0

# Define DNS estático
dns config static 8.8.8.8 8.8.4.4
```

### Rotas no cliente (se precisar)

Se a sua máquina cliente não estiver roteando o tráfego direito pelo roteador:

```console
sudo ip route add 192.168.2.0/24 via 192.168.25.1 dev wlp2s0
```

---

## Removendo o limite de velocidade do Wi-Fi

O firmware da operadora limita artificialmente o Wi-Fi a 10 Mbps. Para tirar essa restrição e definir o canal que você preferir:

```console
wlctl down
wlctl rate -1
wlctl rateset default
wlctl channel 11
wlctl up
```

---

## Limitações atuais

Consegui fazer o roteador funcionar como access point Wi-Fi, recebendo internet pela WAN (IPoE) e fazendo bridge para os clientes wireless. Nada mal para um aparelho que estava indo pro lixo.

Mas tem uma limitação importante: **toda a configuração se perde no reboot**. Não temos acesso de escrita persistente ao firmware. Possíveis próximos passos:

- Extrair o firmware via JTAG
- Procurar um jeito de modificar a flash diretamente
- Investigar o bootloader CFE em busca de recursos para fazer dump do firmware

---

## Edit (2025)

Revisitando meus posts antigos, com o conhecimento que tenho hoje, posso dizer tranquilamente que daria para extrair o firmware facilmente tanto via UART (usando os comandos de dump embutidos no CFE) quanto lendo o chip de flash diretamente com um programador CH341A, por exemplo.

---

## Referências

- [Engenharia reversa do F@ST 2704](https://github.com/Mixbo-zz/FaST2704)
- [Referência da CLI da ZyXEL (comandos wan)](<ftp://ftp.zyxel.fr/ftp_download/P-660HN-51/firmware/P-660HN-51_1.12(AADW.7)C0_2.pdf>)
- [Referência da CLI BCM (em chinês)](http://bbs.mydigit.cn/simple/?t1478045.html)
- [Código-fonte dos comandos da CLI](https://github.com/ad7843/hi/blob/master/cli_cmd.c)
- [Referência do comando wlctl](http://ahmedfarazch.blogspot.com/2013/11/ptcltenda-w150d-and-micronet-sp3367nl.html)
- [Ferramenta de dump de firmware via CFE](https://github.com/openwrt-es/cfe-backup/blob/master/cfetool.py)
- [Fórum do OpenWrt: fazendo dump de imagens de roteador](https://forum.archive.openwrt.org/viewtopic.php?id=55648)
- [Técnicas para escapar de shells restritos](https://fireshellsecurity.team/restricted-linux-shell-escaping-techniques/)
