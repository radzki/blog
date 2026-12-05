---
title: "Ingeniería inversa 101: enseñando Ghidra en el trabajo"
description: "Una introducción a la ingeniería inversa para principiantes que preparé para el learning lab del offsite de mi empresa"
date: 2025-06-08
tags: [reverse-engineering, ghidra, teaching, workshop]
---

## Introducción

En el último offsite de mi empresa tuvimos una sesión de "Learning Lab" en la que cualquiera podía enseñarles algo nuevo a sus compañeros. Yo elegí presentar la ingeniería inversa — más específicamente, cómo analizar binarios compilados usando herramientas como Ghidra.

Este post es una versión pulida del material que preparé. El código fuente completo y los binarios están disponibles en [GitHub](https://github.com/radzki/reverse-engineering-101).

---

## ¿Qué es la ingeniería inversa?

La ingeniería inversa es el proceso de descubrir cómo funciona algo analizando su estructura, su función y su operación — sin acceso a los documentos de diseño originales ni al código fuente.

Aunque el término suele evocar imágenes de hackers, en realidad es una disciplina muy amplia:

- **Ingenieros** le hacen ingeniería inversa a productos de la competencia para entender sus decisiones de diseño
- **Arqueólogos** le hacen ingeniería inversa a tecnologías antiguas
- **Mecánicos** le hacen ingeniería inversa a piezas de autos clásicos que ya no se fabrican
- **Investigadores de seguridad** le hacen ingeniería inversa al software para encontrar vulnerabilidades

El objetivo no es necesariamente copiar — es **entender**.

---

## Un repaso rápido: del código fuente al binario

Cuando compilas un programa en C, ocurren varias transformaciones:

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

El binario resultante contiene código máquina — bytes crudos que la CPU ejecuta directamente. Los nombres originales de las variables, los comentarios y la estructura de alto nivel se **pierden** en este proceso.

Eso es lo que hace que la ingeniería inversa sea un desafío: trabajamos al revés, a partir de esos bytes crudos, para entender la intención del programador original.

---

## La caja de herramientas

Estas son las herramientas esenciales para la ingeniería inversa de software:

| Herramienta                                                | Para qué sirve                                             |
| ---------------------------------------------------------- | ---------------------------------------------------------- |
| `strings`                                                  | Extraer strings legibles de los binarios                   |
| `objdump`                                                  | Desensamblar binarios, mostrar headers y secciones         |
| `strace`                                                   | Rastrear las llamadas al sistema que hace un programa      |
| `ltrace`                                                   | Rastrear llamadas a bibliotecas                            |
| [Ghidra](https://github.com/NationalSecurityAgency/ghidra) | Framework open source de ingeniería inversa de la NSA      |
| [IDA Free](https://hex-rays.com/ida-free)                  | Desensamblador estándar de la industria (versión gratuita) |

En este workshop nos enfocamos en el **análisis estático** — examinar binarios sin ejecutarlos.

---

## El enfoque

La ingeniería inversa es trabajo de detective. Casi nunca hay una única forma "correcta" de resolver un problema. Algunas técnicas comunes:

1. **Reconocimiento** — Ejecuta `strings`, `file` y `objdump` para reunir la información inicial
2. **Análisis estático** — Carga el binario en Ghidra e identifica las funciones interesantes
3. **Reconocimiento de patrones** — Busca construcciones comunes (comparaciones de strings, verificaciones de autenticación)
4. **Prueba de hipótesis** — Haz suposiciones fundamentadas y verifícalas

Lo lindo de este campo es que muchas veces puedes llegar al mismo objetivo por caminos completamente distintos — desde la fuerza bruta hasta parchear el binario.

---

## Desafío del workshop: verificador de contraseñas

Para la parte práctica, creé dos binarios sencillos de verificación de contraseñas con vulnerabilidades intencionales.

### Desafío 1: lo básico

El primer binario es bastante directo. Ni siquiera necesitas Ghidra — solo `strings`:

```console
$ strings first
Enter password:
correct_password_here
Access granted!
Access denied.
```

A veces la respuesta está escondida justo frente a tus ojos.

### Desafío 2: un poco más interesante

El segundo binario requiere un análisis de verdad. En Ghidra podemos:

1. Encontrar la función `main`
2. Ubicar la lógica de validación de la contraseña
3. Entender la comparación que se está haciendo

Hay varias formas de "resolver" este:

- **Parchear el binario** — Modificar el salto condicional para que siempre tenga éxito
- **Entender el algoritmo** — Revertir la lógica de derivación de la contraseña
- **Encontrar la flag de debug** — Algunos binarios tienen backdoors escondidos

> 💡 Dato curioso: hay más de 25 mil millones de contraseñas válidas para el segundo desafío. La lógica de validación tiene fallas a propósito.

---

## Usando Ghidra

Para quienes no conocen Ghidra, aquí va un flujo rápido:

1. **Crea un proyecto nuevo** — File → New Project
2. **Importa el binario** — File → Import File
3. **Analiza** — Deja que Ghidra haga el análisis automático (acepta los valores por defecto)
4. **Navega** — Usa el Symbol Tree para encontrar `main` o busca strings
5. **Decompila** — La ventana del decompiler muestra pseudocódigo en C

La salida del decompiler no va a ser perfecta — los nombres de las variables son genéricos (`param_1`, `local_10`) y algunas construcciones pueden verse raras —, pero normalmente alcanza para entender la lógica.

---

## Lecciones clave

Del workshop, los participantes se llevaron:

1. **Comprensión del pipeline de compilación** — Por qué la ingeniería inversa es difícil (pérdida de información)
2. **Familiaridad con las herramientas básicas** — `strings`, `objdump` y Ghidra
3. **Una metodología** — Reconocimiento → Análisis → Hipótesis → Verificación
4. **Experiencia práctica** — Crackear de verdad un verificador de contraseñas

Y lo más importante: la ingeniería inversa es accesible. No necesitas ser un mago — solo curioso y metódico.

---

## Recursos

- [Repositorio del workshop](https://github.com/radzki/reverse-engineering-101) — Código fuente y binarios
- [Ghidra](https://github.com/NationalSecurityAgency/ghidra) — Framework de ingeniería inversa de la NSA
- [GhidraMCP](https://github.com/LaurieWired/GhidraMCP) — Servidor MCP para Ghidra (integración con IA)
- [Man page de strings](https://linux.die.net/man/1/strings)
- [Man page de objdump](https://linux.die.net/man/1/objdump)
- [Man page de strace](https://linux.die.net/man/1/strace)

---

## Conclusión

Dar este workshop me recordó por qué me metí en este campo. Hay algo profundamente satisfactorio en desarmar una caja negra y descubrir cómo funciona.

Si te da curiosidad la ingeniería inversa, empieza con algo pequeño. Consigue un crackme sencillo, abre Ghidra y mira qué puedes descubrir. Estas habilidades se transfieren sorprendentemente bien al debugging, la investigación de seguridad y la comprensión de sistemas legacy.

El código de este workshop está [en GitHub](https://github.com/radzki/reverse-engineering-101) si quieres intentarlo por tu cuenta.
