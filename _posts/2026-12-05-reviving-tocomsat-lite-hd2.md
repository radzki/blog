---
layout: post
title: "Giving Claude Hands and Eyes: Reviving a Dead Tocomsat Satellite Box"
description: "Wiring a dead Tocomsat Duplo Lite HD2 (Sunplus SPHE1506) satellite receiver so an AI could power it, watch it, talk to it and press its buttons — and what the two of us did with that: IPTV from any Xtream Codes provider, self-updates from GitHub over a 50 KiB TLS client, and a fix for a firmware bug that wiped settings"
date: 2026-12-05
tags: [embedded, firmware, reverse-engineering, mips, ecos, iptv, e-waste, ai]
---

## Introduction


I have a Tocomsat Duplo Lite HD2 that I got from someone a while ago. It is one of those satellite receivers that were sold in Brazil by the truckload, and that stopped being useful the day the service behind them went away. Plug it in today without the SIM card (I lost it) and it greets you with this:

```
Security Error (4)
```

Nothing is broken. The CPU is fine, the HDMI output is fine, the network port is fine. A server disappeared, the vendor disappeared with it, and a perfectly good piece of hardware became trash.

I am TIRED of electronic waste (to be honest, I never throw electronics out. It doesn't get to the point of hoarding, but I could say I have more stuff than I'd like to...). Anyway, I decided this one was not going to the bin.

**The Goal**: Make the box useful again as an IPTV client for a provider of *my* choice (well, and now *yours*), with nothing in between, and publish it so other people's boxes can come back too.

**The Result**: [LiteHD2-revival](https://github.com/radzki/LiteHD2-revival) — a patched firmware you install from a thumb drive. Live TV, films and series from any Xtream Codes subscription, provider settings typed on the box itself, and updates pulled straight from the GitHub release page.

**The honest part**: I did not do this alone. I did it with Claude (Anthropic's model, running as Claude Code on my PC), and I could not have done it without it. Maybe I could, but it would have taken me *years*, and this took days. Well, I had explored this board maybe 2 years ago, but I hit a wall on the firmware binwalking, so I left it aside. This time I wanted to test the latest Claude model, and most of the disassembly reading, the patch design and the C in the repo is Claude's work.

What I did was different, and to me it is the most interesting part of the project: I built the bench that let an AI explore a piece of hardware *by itself*. It could cut the power, watch the screen, read the console, write into RAM and press the remote's keys, see what happened, and try again. I held the soldering iron, the oscilloscope and the multimeter, made the decisions, and unplugged things when it all went dark (maybe I should build a robotic arm to automate that as well).

So this post is about both: the rig, and what came out of it.

![Main menu](https://raw.githubusercontent.com/radzki/LiteHD2-revival/main/docs/menu.jpg)

**The Device**:
- **SoC**: Sunplus SPHE1506 (MIPS32, little-endian)
- **OS**: eCos, one big statically linked blob split in LZMA-compressed modules
- **Storage**: 16 MiB SPI NOR flash
- **Firmware**: `LITE_HD2_1.80`

---

## Part 1: The Feedback Loop

Here is the feedback system I built for Claude to explore the hardware.

The idea behind it: an AI that can only read a firmware dump can tell you what the code *probably* does. To find out what it *actually* does, it needs to run things on the device and observe the result. Every piece below closes one gap in that loop.

```
                                   ┌──────────────────────────┐
  mains ──[ smart plug ]──────────►│ power                    │
                                   │                          │
  PC ──[ RS232 cable ]──► Q7 ─────►│ UART RX     Tocomsat     │
  PC ◄──[ Arduino Nano ]◄── R146 ──│ UART TX     Lite HD2     │
                                   │                          │
  PC ──[ HTTP: WebRemote ]────────►│ remote-control keys      │
  PC ◄──[ HDMI capture ]◄──────────│ picture                  │
                                   └──────────────────────────┘
```

### The dump (the way back)

Before anything else: the SPI flash (a GD25Q128C, 16 MiB), read in-circuit with a CH341A and a clip, twice, with both reads identical. Every image built later is a patch on top of this file, and it is also the undo button.

### Power: a smart plug

A Tuya Wi-Fi plug on the box's mains, driven over the LAN with a small script (`boxpower.sh on | off | cycle 3`). It sounds trivial. It is the piece that lets the loop run without me in the room: a crashed box is one command away from a fresh start, and boot logs can be captured from the very first byte.

### Ears: an Arduino Nano on the SoC's TX pin

The box has an RS232 socket on the back, and it does print a boot log at 115200. The four unpopulated pads on the board looked like the obvious UART header and were not: they lead to the footprint of a 28-pin chip that was never fitted.

The RS232 socket has its own problem. Its level shifter is two transistors, and with a normal three-wire cable the box's own output loops back into its input. The moment the debug monitor is unlocked, it echoes a line feed, hears its own echo, echoes that, and drowns in an endless storm.

The fix was to stop using the socket for reading. Nothing fancy: with the multimeter in continuity mode I followed the RS232 output backwards, from the socket through the transistor stage to the SoC, and found the point *before* the transistor where the signal is still the chip's own 3.3 V logic. That point is a resistor pad (R146). I soldered a wire there and connected it to an Arduino Nano with its reset pin tied to ground. A Nano held in reset is just a USB-serial adapter, which is all I needed: a clean, logic-level tap on what the chip is saying, upstream of the part that was causing trouble.

One whole evening of "the box is silent" turned out to be a bad ground wire. Hardware keeps you humble.

### Voice: the RS232 cable, one direction only

Writing still goes through the RS232 socket, with just two wires: the PC's transmit pin and ground. The cable's receive pin is left unconnected, so there is nothing to loop back. The box's receive transistor (Q7) does the level shifting.

Read on one adapter, write on the other. With that, the firmware's hidden monitor is usable: type `mon` to unlock it, clear one flag to un-gate the console, and then

```
MN> ew 0x80c4392c        # read memory
MN> rw 0x80601310 0      # write memory
```

Memory write is the big one. It means a patch can be tried on the running box, in RAM, **without flashing anything**. Every change in this project was first poked in that way, observed, and only then built into an image.

### Fingers: the firmware's own web remote

The stock firmware carries a small "WebRemote" HTTP server with an `/api/ir/<key>` endpoint. So pressing a key on the remote is a `curl`:

```bash
curl -b "$COOKIE" -d '' http://box/api/ir/enter
```

There is even a script that types text on the on-screen keyboard by walking the cursor around a 10x4 grid, 131 key presses for a server address.

### Eyes: a cheap HDMI capture stick

One `ffmpeg` frame grab from a USB capture stick after each batch of keys. Claude reads images, so "press OK, look at the screen, decide what to do next" became an ordinary step. It is slow and it is wonderful: it found a missed key press more than once just by looking.

### The loop, and its rules

Put together:

1. read the code in the dump, form a theory
2. poke a patch into RAM through the monitor
3. press keys, grab the screen, read the console
4. if it holds, build it into an image; if the box hangs, cycle the plug

And the rules I set, because a loop that can write flash deserves some:

- **Anything that writes the flash needs my explicit go**, every single time. Claude would bring the box to the "Sim / Não" confirmation and stop there until I answered.
- **RAM first**, flash last.
- **Publishing is mine**: commits and releases go out under my name, on my word.
- The provider is rate-sensitive, so single requests only, never polling.

That last kind of rule matters more than it looks. The loop is fast and tireless; the things it touches are not all yours to break.

---

## Part 2: Security Error (4)

The message comes from one function that every popup goes through. It asks a "security status" routine for a code, and if the code is not zero, whatever the popup wanted to say is replaced by `Security Error (n)`:

| Code | Meaning |
|---|---|
| 1 | challenge/response with a chip on the I2C bus failed |
| 3 | some SoC register bits are not what they should be |
| 4 | the SIM card did not answer |

Code 4 it is: the box wants its SIM card, and the card's only job was to identify the box to a service that no longer exists. One `jal` replaced by `move v0, zero` and the main menu tiles open again.

The firmware also had more going on in the background than I expected. Card-sharing clients, threads polling half a dozen dynamic-DNS hosts, a tuner thread re-arming the LNB every few seconds, and one thread that periodically asks a remote server for a target address, a port range and a packet count, and then sends UDP there for up to ten minutes. I will let you decide what that is for... All of that is switched off in the patched image.

---

## Part 3: A Translator That Lives Inside the Box

The firmware has a decent IPTV front end: a live TV view with categories, and grids for films and series with covers, seasons and episodes. It expects a very specific private API on the other side.

Our first version put a small proxy on a server of mine that spoke that private API to the box and Xtream Codes to the provider. It worked, but it meant every box in the world would depend on my server. That is exactly the kind of dependency that killed these boxes in the first place.

So the translation had to move *into* the box.

The plan: write C, compile it for MIPS, drop it in a free corner of the firmware, and redirect the five places where the IPTV code calls its HTTP fetch helper. The box asks for "the channel list", our code asks the provider for `get_live_streams`, rewrites the JSON into the shape the front end expects, and hands that back.

The first run crashed the box hard:

```
Exception num [4], cause: Address error Load
EPC 0x8333CADC   BADADDR 0xFFFF8002   s6 = 2
```

Look at `s6`. The firmware keeps a hardware register base (`0xBFFE8000`) in register `$s6` **at all times**, and interrupt handlers use it without loading it. The compiled C used `s6` as an ordinary callee-saved register, an interrupt came in, and that was that.

clang has no `-ffixed-s6` for MIPS. The fix is ugly and effective: compile to assembly, rename every `$22` to `$30`, and fail the build if any instruction in the final binary still touches `s6`, `gp`, `k0` or `k1`.

A few other things the translator had to deal with:

- **Memory**. A provider's full film catalogue is tens of megabytes of JSON. The box cannot hold that, let alone parse it into a tree. The translator walks the JSON as a stream and keeps only the newest 500 films or 300 series of one category at a time.
- **Seasons**. The front end takes at most 30 episodes per season entry, so long seasons are offered in parts: "2 (1-30)", "2 (31-60)".
- **Settings**. There was a proxy configuration sub-menu nobody needs. Its four text rows are now *Servidor IPTV*, *Usuario*, *Senha* and *Formato*, stored by the firmware's own settings code.

The whole thing is about 17 KiB.

---

## Part 4: "Are You Sure There Is No Way of Fetching HTTPS?"

The box has an update menu that downloads a description file and then a full image. I wanted it to point at the GitHub release page, so that no server of mine is involved in updates either.

The firmware does have TLS: OpenSSL 0.9.8l, which tops out at TLS 1.0. GitHub hangs up on that immediately.

Claude had written this off ("the box only speaks HTTP") and was already designing around it. I asked the question in the title of this section, and the honest answer turned out to be: there is a way, it is just work. The box needs its own TLS 1.2 client. This is the part where the human in the loop earns his keep: not by knowing the answer, but by not accepting the first one.

**Finding room.** The image has no free space to speak of. But the firmware carries a pile of dead media apps, and one of them (Kartina TV) is a self-contained 90 KiB block of code. Claude removed it from the app table and filled the block with `break` instructions, and we ran the box like that for a while as a canary. Nothing ever executed there. 90 KiB of free real estate.

**Building it.** [BearSSL](https://bearssl.org/) is made for this. With exactly one cipher suite (ECDHE on P-256, ChaCha20-Poly1305, SHA-256) and RSA/ECDSA signature checks, the client including our HTTP code is about 50 KiB. It needs GCC this time (which *can* reserve a register), no `.bss` (the room after the binary is not zeroed), and its own `memcpy`, because GCC helpfully turns a hand-written `memcpy` loop into a call to `memcpy`.

Before it ever touched the box, Claude ran the exact binary under `qemu-mipsel`, with the firmware's `socket`/`connect`/`read`/`write` mapped to libc. That caught most of the silly bugs on the PC instead of on a box that needs a power cycle after each one.

**The first real download crashed the box.** The check worked, the 16 MiB download worked, and right after it: CPU exception. The update page does its work from a UI timer, and our code blocked that timer for 84 seconds; the main thread's message queue overflowed and things went downhill from there. The fix was to do what the original code does: one 64 KiB piece per timer tick. Same speed, progress bar moves, nothing starves.

One limitation I want to be upfront about: the client does **not** validate the server certificate. There is no trust store on the box, and we did not want to pretend otherwise with a half-measure. The connection is encrypted, which protects against a curious network, not against an active attacker. It is written in the README.

With HTTPS in place, one more feature was cheap: a background thread asks GitHub every six hours whether there is a newer version, and if there is, the text in the middle of the main menu changes to "Nova versão 3.02 em Utilitários". It never installs anything by itself.

---

## Part 5: The Bug That Ate the Settings

Twice during the project the provider settings typed into the box were simply gone after a restart. We had theories. For a while Claude's working pattern was "they are lost when the version number goes up", which fit four data points out of four and was completely wrong.

The real cause is a bug in the original firmware:

1. Settings live in groups. A checksum over three of the groups is stored next to them.
2. At boot, if the stored checksum does not match, the firmware loads factory defaults for **everything** and immediately writes them to flash.
3. Saving *one* group recomputes the checksum from RAM, including bytes of *another* group that were changed in RAM but never saved.

So: something changes a byte in group A without saving it, you touch the contrast setting (group B is saved, checksum rewritten), and the box restarts before group A is ever saved. Next boot, checksum mismatch, every setting you ever made is gone. An update only supplies the restart; a power cut works just as well.

Once that was understood, reproducing it took one byte poked into RAM, one key press on the AV page and one power cut. Settings wiped, on demand.

The fix is one instruction. The checksum routine ends like this:

```
xor   v0, v1, v0      ; stored ^ computed
sltiu v1, v1, 1       ; stored == 0 ?
movz  a0, v1, v0      ; match -> "never written", else 1
```

Change the `movz` into a plain `move a0, v1` and the routine only reports "this store was never written", which still gets defaults, while a mismatching store is loaded as it is. The next save writes a correct checksum again. Same reproduction on the patched firmware: the box comes back straight into live TV.

This bug has presumably been wiping people's Wi-Fi passwords and channel lists for the whole life of the product.

---

## Part 6: The Rehearsal

Publishing an image that only ever ran on a box full of our experiments would be cheating. So the last test was the one a stranger would do:

1. Flash the **original** dump back with the thumb drive. The box shows `Security Error (4)` again. Good, that is what everyone else's box looks like.
2. Download `rom.bin` from the GitHub release page, check the SHA-256, put it alone on a FAT32 stick as `recovery/rom.bin`.
3. Power on. The boot loader shows a percentage for about five minutes and ends with "Upgrade Success".
4. Pull the stick, power on: main menu, in Portuguese, no security error.
5. Type server, user and password with the on-screen keyboard. Live TV plays. Films and series load.

It passed. The release image has the areas where my box kept its own data filled with `FF`, and this was the first time those blank areas ran on real hardware.

---

## What Went Wrong

It would be dishonest to present this as a clean run. Some of these are mine, some are Claude's, and I think the list is more useful with the names on it.

### A neat pattern that was pure coincidence (Claude)

"Settings are lost when the version goes up" was supported by every observation we had. What settled it was reading the code that loads the settings and then reproducing the loss on purpose. To its credit, Claude labelled the pattern as unproven every time it mentioned it, and dropped it the moment the evidence came in.

### Blocking a UI timer for a minute and a half (Claude)

The first HTTPS download worked in the sense that the file arrived. Then the box fell over. Firmware built around a message loop does not forgive you for not returning.

### A shell one-liner that skipped the key press (Claude)

`n=$(grep -c ...) && press_key` does not press the key when the count is zero, because `grep` exits 1. Two flash confirmations were never sent, and for a while the image got the blame.

### Power-cycling the box during boot (Claude)

A faulty "is it stalled?" check cut the power three times while the box was still starting. Nothing died, but it muddied the investigation of the settings loss for a day.

### Dumping memory through the monitor (Claude)

About fifty read commands in a row and the firmware prints `ISR/DSR code ... will lock the system`, and then does exactly that. No picture, no network, no console until the next power cycle. A handful of reads per boot is fine. Hundreds are not.

### Trusting the box to power on (me)

The original boot loader sometimes stalls right at power-on, before it reads anything: no picture, nothing. I unplugged everything and waited thirty seconds, twice, convinced we had bricked it. It is the stock loader, it happens more after the box has been off for a while, and three seconds off and on again fixes it. It is now in the install instructions, because a newcomer *will* hit it.

### The bad ground wire (me)

See Part 1. A night of silence.

---

## What I Think About Working This Way

Well. AI usage might still be controversial, and it has enough content for multiple posts, which I intend to do at some point, if anyone cares. For now, my 2 cents are, from a software engineering perspective: LLMs took out the joy of hitting a wall for hours, being unable to solve the issue, closing the computer, grabbing a bite, mowing the lawn, taking a shower and MIRACULOUSLY, all of a sudden, having the solution pop into your head. This was fun. Not hitting a wall, but feeling fulfilled once you solve the issue. This does not happen anymore. We have a Stack Overflow bro that gives you the answer (well, more accurately, writes the answer directly in code).

So, while that part is gone, another one took its place (at least in my case, because I have a lot of hobbies): fast prototyping, solving old "impossible walls" (such as this project's firmware exploration, for example) and, most importantly, *learning new things*. The biggest obstacle for me, when exploring hobbies, was always the learning curve of some of them. I already had to use most of my brain cells to figure out things at work, so, when I started a side project, I didn't always want to entirely learn a very specific subset of knowledge. I wanted to relax by creating. This is what AI is giving me at this point in time. The joy of learning *easily* what I need to learn, and, for what is not that important to absorb, giving me the general idea while it does the work.

I have been reverse engineering things for some time. This is the first time it felt like having a colleague at the bench who never gets tired of power-cycling.

Anyway, I'll quit this chatter, maybe I'll talk again about this.

---

## Limitations

- Tested on exactly one box: mine.
- No certificate validation on the update connection (see Part 4).
- Wi-Fi goes through the stock Realtek driver, which can fall over during long films. Use a cable for films and series.
- Each category shows the newest 500 films or 300 series. Titles lose their accents.
- Satellite reception is gone from the menus. This is an IPTV box now.
- The project provides no channels, lists or accounts. You bring your own subscription.

---

## Resources

- Code, build instructions and install guide: [github.com/radzki/LiteHD2-revival](https://github.com/radzki/LiteHD2-revival)
- Ready-made image: [Releases](https://github.com/radzki/LiteHD2-revival/releases) (`rom.bin`, with `SHA256SUMS`)

---

*If you have one of these in a drawer: it is not broken. Use at your own risk, flashing firmware can kill a device, and you are responsible for what you watch and for your equipment's compliance with your country's rules. The project has no relation to Tocomsat or to any IPTV provider.*
