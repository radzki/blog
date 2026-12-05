---
title: "Engenharia Reversa 101: ensinando Ghidra no trabalho"
description: "Uma introdução à engenharia reversa para iniciantes que preparei para o learning lab do offsite da minha empresa"
date: 2025-06-08
tags: [reverse-engineering, ghidra, teaching, workshop]
---

## Introdução

No último offsite da minha empresa, rolou uma sessão de "Learning Lab" em que qualquer pessoa podia ensinar algo novo para os colegas. Eu escolhi apresentar engenharia reversa — mais especificamente, como analisar binários compilados usando ferramentas como o Ghidra.

Este post é uma versão revisada do material que preparei. O código-fonte completo e os binários estão disponíveis no [GitHub](https://github.com/radzki/reverse-engineering-101).

---

## O que é engenharia reversa?

Engenharia reversa é o processo de descobrir como algo funciona analisando sua estrutura, função e operação — sem acesso aos documentos de projeto originais ou ao código-fonte.

Apesar de o termo costumar trazer à mente imagens de hackers, na verdade é uma disciplina bem ampla:

- **Engenheiros** fazem engenharia reversa de produtos da concorrência para entender decisões de projeto
- **Arqueólogos** fazem engenharia reversa de tecnologias antigas
- **Mecânicos** fazem engenharia reversa de peças de carros antigos que não são mais fabricadas
- **Pesquisadores de segurança** fazem engenharia reversa de software para encontrar vulnerabilidades

O objetivo não é necessariamente copiar — é **entender**.

---

## Recapitulando rapidinho: do código-fonte ao binário

Quando você compila um programa em C, acontecem várias transformações:

```
Source Code (.c)
      ↓
  Preprocessing    →  Expands #include, #define
      ↓
  Compilation      →  Generates assembly (.s)
      ↓
  Assembly         →  Produces object code (.o)
      ↓
  Linking          →  Creates final executable
      ↓
   Binary
```

O binário resultante contém código de máquina — bytes crus que a CPU executa diretamente. Os nomes originais das variáveis, os comentários e a estrutura de alto nível são **perdidos** nesse processo.

É isso que torna a engenharia reversa desafiadora: estamos trabalhando de trás pra frente, a partir desses bytes crus, para entender a intenção do programador original.

---

## A caixa de ferramentas

Estas são as ferramentas essenciais para engenharia reversa de software:

| Ferramenta                                                 | Para que serve                                         |
| ---------------------------------------------------------- | ------------------------------------------------------ |
| `strings`                                                  | Extrair strings legíveis de binários                   |
| `objdump`                                                  | Disassemblar binários, mostrar headers e seções        |
| `strace`                                                   | Rastrear as chamadas de sistema feitas por um programa |
| `ltrace`                                                   | Rastrear chamadas de bibliotecas                       |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Framework open source de engenharia reversa da NSA     |
| [IDA Free](https://hex-rays.com/ida-free)                  | Disassembler padrão da indústria (versão gratuita)     |

Neste workshop, o foco foi **análise estática** — examinar binários sem executá-los.

---

## A abordagem

Engenharia reversa é trabalho de detetive. Raramente existe um jeito "certo" de resolver um problema. Algumas técnicas comuns:

1. **Reconhecimento** — Rode `strings`, `file` e `objdump` para levantar as primeiras informações
2. **Análise estática** — Carregue o binário no Ghidra e identifique as funções interessantes
3. **Reconhecimento de padrões** — Procure construções comuns (comparações de strings, checagens de autenticação)
4. **Teste de hipóteses** — Faça palpites embasados e verifique se estão certos

O mais legal dessa área é que muitas vezes dá pra chegar no mesmo objetivo por caminhos completamente diferentes — de força bruta a patch no binário.

---

## Desafio do workshop: verificador de senha

Para a parte prática, criei dois binários simples de verificação de senha com vulnerabilidades propositais.

### Desafio 1: o básico

O primeiro binário é bem direto. Você nem precisa do Ghidra — só do `strings`:

```console
$ strings first
Enter password:
correct_password_here
Access granted!
Access denied.
```

Às vezes a resposta está escondida bem debaixo do seu nariz.

### Desafio 2: um pouco mais interessante

O segundo binário exige análise de verdade. No Ghidra, dá pra:

1. Encontrar a função `main`
2. Localizar a lógica de validação da senha
3. Entender a comparação que está sendo feita

Tem vários jeitos de "resolver" esse aqui:

- **Fazer patch no binário** — Modificar o salto condicional para sempre dar certo
- **Entender o algoritmo** — Reverter a lógica de derivação da senha
- **Achar a flag de debug** — Alguns binários têm backdoors escondidos

> 💡 Curiosidade: existem mais de 25 bilhões de senhas válidas para o segundo desafio. A lógica de validação tem falhas de propósito.

---

## Usando o Ghidra

Para quem nunca usou o Ghidra, aqui vai um fluxo rápido:

1. **Crie um projeto novo** — File → New Project
2. **Importe o binário** — File → Import File
3. **Analise** — Deixe o Ghidra fazer a análise automática (aceite os padrões)
4. **Navegue** — Use a Symbol Tree para achar a `main` ou procure por strings
5. **Decompile** — A janela do decompiler mostra pseudocódigo em C

A saída do decompiler não vai ser perfeita — os nomes das variáveis são genéricos (`param_1`, `local_10`) e algumas construções podem parecer estranhas —, mas normalmente é o suficiente para entender a lógica.

---

## Principais lições

Do workshop, os participantes saíram com:

1. **Entendimento do pipeline de compilação** — Por que engenharia reversa é difícil (perda de informação)
2. **Familiaridade com as ferramentas básicas** — `strings`, `objdump` e Ghidra
3. **Uma metodologia** — Reconhecimento → Análise → Hipótese → Verificação
4. **Experiência prática** — Quebrar de verdade um verificador de senha

E o mais importante: engenharia reversa é acessível. Você não precisa ser nenhum mago — só curioso e metódico.

---

## Recursos

- [Repositório do workshop](https://github.com/radzki/reverse-engineering-101) — Código-fonte e binários
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — Framework de engenharia reversa da NSA
- [GhidraMCP](https://github.com/LaurieWired/GhidraMCP) — Servidor MCP para o Ghidra (integração com IA)
- [Man page do strings](https://linux.die.net/man/1/strings)
- [Man page do objdump](https://linux.die.net/man/1/objdump)
- [Man page do strace](https://linux.die.net/man/1/strace)

---

## Conclusão

Dar esse workshop me lembrou por que eu entrei nessa área. Tem algo profundamente satisfatório em desmontar uma caixa-preta e descobrir como ela funciona.

Se você tem curiosidade sobre engenharia reversa, comece pequeno. Pegue um crackme simples, abra o Ghidra e veja o que consegue descobrir. As habilidades se aplicam surpreendentemente bem a debugging, pesquisa de segurança e entendimento de sistemas legados.

O código deste workshop está [no GitHub](https://github.com/radzki/reverse-engineering-101), se você quiser tentar por conta própria.
