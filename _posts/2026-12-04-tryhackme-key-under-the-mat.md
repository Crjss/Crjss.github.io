---
title: "Key under the mat - Advent of Cyber 2026 (Día 2)"
date: 2026-12-04 09:00:00 -0400
description: "Análisis de por qué fallan las contraseñas débiles y cómo se corrigen: ataques de diccionario, ingeniería social a partir de perfiles públicos, credential stuffing, gestores de contraseñas y MFA, resueltos con el minijuego PassSec."
categories: [TryHackMe, Advent of Cyber 2026]
tags: [tryhackme, advent-of-cyber, passwords, credential-stuffing, mfa, password-manager, osint, facil]
---

> 📌 **Ficha Técnica**
> - **Plataforma:** TryHackMe
> - **Evento/Sala/Reto:** Advent of Cyber 2026 - Día 2: *Key under the mat*
> - **Dificultad:** Fácil
> - **Categoría:** Seguridad de contraseñas / Concientización (Blue Team y Red Team a nivel conceptual)
> - **Técnicas Clave:** Ataque de diccionario, reglas de sustitución de caracteres, perfilado de objetivos con información pública (OSINT), credential stuffing, gestores de contraseñas, autenticación multifactor (MFA)

---

## Introducción y contexto

El Día 2 del Advent of Cyber plantea un escenario muy cercano a la realidad: el panel del SOC de McSkidy lleva horas lanzando alertas y una de ellas confirma **acceso no autorizado a SleighTrack**, el sistema de seguimiento de regalos de Wareville. El atacante entró en varias cuentas de elfos y manipuló las rutas de envío de tres regiones.

La investigación revela el patrón común: **todas las cuentas comprometidas tenían contraseñas terribles**.

| Elfo | Contraseña | Problema |
|------|-----------|----------|
| Frosty | `snowflake123` | Palabra del diccionario + secuencia numérica |
| Jingle | `santa` | Palabra única, corta y temática |
| Tinsel | `wareville1` | Nombre del pueblo + un dígito |

Antes de redactar las políticas de contraseñas para todos los elfos, el objetivo de la sala es entender **por qué** fallaron y **qué** hace fuerte a una contraseña. Los objetivos de aprendizaje son:

- Comprender qué hace débil o fuerte a una contraseña.
- Construir una contraseña fuerte aplicando buenas prácticas.
- Entender el papel de los gestores de contraseñas y de la autenticación multifactor (MFA).

> 💡 **Tip:** Observa que ninguna de las tres contraseñas necesitó un ataque sofisticado. Todas caen frente a una lista de palabras básica. En seguridad ofensiva siempre se prueba primero lo más barato y probable; por eso lo "predecible" es el verdadero enemigo.
{: .prompt-tip }

---

## Task 2 - Qué hace débil a una contraseña

### Errores más comunes

La sala parte de una idea clave: los humanos buscamos atajos, repetimos lo familiar y reutilizamos lo que ya funcionó. Esos mismos hábitos son los que un atacante explota. Una contraseña débil es aquella que puede **adivinarse, crackearse o encontrarse con muy poco esfuerzo**. Los errores más comunes son:

1. **Patrones de teclado** (*keyboard walks*): `qwerty`, `tyuiop`, `asdfgh`.
2. **Datos personales**: nombres, fechas de nacimiento, mascotas.
3. **Palabras del diccionario**: `password`, `elephant`, `dolphin`.
4. **Reutilización de contraseñas**: la misma clave en varios servicios.
5. **Mal almacenamiento**: notas adhesivas, archivos de texto sin cifrar, etc.

La analogía de la sala lo resume bien: usar una contraseña común es como cerrar la puerta con llave y **dejarla debajo del felpudo**, que es el primer sitio donde mira cualquier intruso.

| Contraseña | Por qué es débil |
|-----------|------------------|
| `123456` | Patrón numérico simple; la más común del mundo |
| `password` | Palabra literal del diccionario; aparece en todas las listas |
| `sarah1990` | Nombre propio + año de nacimiento; se deduce con redes sociales |
| `qwerty` | Patrón de teclado ampliamente conocido |
| `iloveyou` | Frase común; está en el top 20 de filtraciones cada año |
| `Fluffy99` | Probable nombre de mascota + número; corta y personal |

### Cómo obtienen los atacantes una contraseña

La sala presenta tres técnicas fundamentales:

| Técnica | Cómo funciona | Qué explota |
|---------|---------------|-------------|
| **Brute Force** | Prueba sistemáticamente todas las combinaciones posibles de caracteres | Contraseñas cortas y con poca variedad de caracteres |
| **Dictionary Attack** | Prueba una lista precompilada de palabras, frases y contraseñas filtradas | Palabras del diccionario, sustituciones comunes, patrones predecibles |
| **Credential Stuffing** | Reutiliza pares usuario/contraseña robados en múltiples servicios | Reutilización de contraseñas entre cuentas |

Aplicado a los ejemplos anteriores:

- `123456` cae por fuerza bruta en menos de un segundo, porque solo tiene 10^6 combinaciones posibles.
- `password` es de las primeras entradas de cualquier diccionario.
- Si Frosty usó `snowflake123` en SleighTrack y en su correo personal, **una sola brecha compromete ambas cuentas** mediante credential stuffing.

### Preguntas de la Task 2

**¿Qué técnica de atacante reutiliza la misma contraseña filtrada en múltiples servicios?**

La definición coincide con la tabla anterior: se toman credenciales robadas de un sitio y se prueban en otros.

```text
Credential Stuffing
```

**¿Cómo se llama el error que cometen los usuarios al crear contraseñas como `qwerty` o `tyuiop`?**

Ambas son secuencias de teclas contiguas en el teclado. El campo de respuesta tiene el formato `_ _ _ _ _ _ _ _   _ _ _ _   _ _ _ _ _ _ _` (8, 4 y 7 letras), que encaja con:

```text
Keyboard walk pattern
```

> ⚠️ **Advertencia:** El texto de la sala se refiere a este error como *keyboard patterns*, mientras que el formato del campo de respuesta (8-4-7 letras) corresponde a *keyboard walk pattern*. Si tu intento no es aceptado, prueba la variante *keyboard patterns*.
{: .prompt-warning }

---

## Task 3 - Una contraseña que nadie puede adivinar

La sala resume una contraseña fuerte en **tres ideas**: es **larga**, es **difícil de predecir** y se **usa en un solo lugar**. En lugar de listar reglas, se parte de una contraseña terrible (una palabra del diccionario, corta y presente en el top de las listas filtradas) y se corrige en tres pasos.

### Paso 1: Hacerla más larga

La longitud es lo más importante que puedes hacer. Cada carácter extra **multiplica** el número de combinaciones que el atacante debe probar. El espacio de búsqueda (*keyspace*) es:

```text
combinaciones = (tamaño del conjunto de caracteres) ^ (longitud)
```

Se puede comprobar con un pequeño script en Python:

```python
import math

def keyspace(charset: int, length: int) -> int:
    """Combinaciones posibles para una contraseña aleatoria."""
    return charset ** length

VELOCIDAD = 1e10  # intentos por segundo (valor ilustrativo)

ejemplos = {
    "123456 (10 dígitos, 6 caracteres)":           keyspace(10, 6),
    "kX9!q (94 imprimibles, 5 caracteres)":        keyspace(94, 5),
    "8 caracteres aleatorios (95 imprimibles)":    keyspace(95, 8),
    "zprmvqxutbnhskcw (26 letras, 16 caracteres)": keyspace(26, 16),
    "b3Kx9mQwZaFtrQp (62 alfanum., 15 caracteres)": keyspace(62, 15),
    "7yQ$mK2pLxRt9nZ (94 imprimibles, 15 car.)":   keyspace(94, 15),
    "4 palabras aleatorias (lista de 7776)":       keyspace(7776, 4),
}

for nombre, combinaciones in ejemplos.items():
    bits = math.log2(combinaciones)
    segundos = combinaciones / VELOCIDAD
    print(f"{nombre:<48} {combinaciones:.2e} comb. | {bits:5.1f} bits | {segundos:.2e} s")
```

Los resultados aproximados que se obtienen:

| Ejemplo | Combinaciones | Entropía | Tiempo a 10^10 intentos/s |
|---------|--------------|----------|---------------------------|
| `123456` (6 dígitos) | 1,0 x 10^6 | 19,9 bits | Instantáneo (0,0001 s) |
| `kX9!q` (5 caracteres) | 7,3 x 10^9 | 32,8 bits | Menos de 1 segundo |
| 8 caracteres aleatorios | 6,6 x 10^15 | 52,6 bits | Aproximadamente 8 días |
| `zprmvqxutbnhskcw` (16 letras minúsculas) | 4,4 x 10^22 | 75,2 bits | Más de 100 000 años |
| `b3Kx9mQwZaFtrQp` (15 alfanuméricos) | 7,7 x 10^26 | 89,3 bits | Del orden de 10^9 años |
| `7yQ$mK2pLxRt9nZ` (15 imprimibles) | 3,9 x 10^29 | 98,3 bits | Del orden de 10^12 años |
| 4 palabras aleatorias (lista de 7776) | 3,7 x 10^15 | 51,7 bits | Aproximadamente 4 días |

> ℹ️ **Nota:** Estos cálculos son **ilustrativos**. Asumen que la contraseña es realmente aleatoria, que el atacante conoce el conjunto de caracteres y que dispone de una velocidad muy alta (típica de un ataque *offline* contra hashes rápidos). En sistemas bien diseñados las contraseñas se almacenan con funciones lentas como bcrypt o Argon2, lo que reduce drásticamente esa velocidad. Aun así, el patrón es claro: **cada carácter adicional vale más que cualquier símbolo "ingenioso"**.
{: .prompt-info }

> ⚠️ **Advertencia:** Observa que `zprmvqxutbnhskcw`, formada **solo por minúsculas**, supera ampliamente a una contraseña "compleja" de 8 caracteres con todos los símbolos. La longitud gana a la variedad de caracteres.
{: .prompt-warning }

### Paso 2: Hacerla impredecible

Si las palabras elegidas están relacionadas entre sí (por ejemplo, un tema o una frase conocida), el atacante puede anticipar la estructura. **La longitud solo ayuda si el atacante no puede adivinar la forma de la contraseña.**

La solución es usar palabras **aleatorias y sin relación entre sí**, idealmente elegidas por una herramienta o tirando dados, y no por uno mismo. Cuando las elegimos nosotros, nos *parecen* aleatorias, pero nuestro cerebro tiende a las asociaciones familiares.

Una forma sencilla y segura de generar una frase aleatoria con Python es usar el módulo `secrets`, diseñado para fines criptográficos, y no `random`:

```python
import secrets

# Sustituye por una lista de palabras real (por ejemplo, la lista larga de EFF
# para diceware, de 7776 palabras). Esta lista corta es solo demostrativa.
palabras = ["kettle", "harbor", "violet", "spoon", "glacier", "quartz", "willow", "comet"]

frase = " ".join(secrets.choice(palabras) for _ in range(5))
print(frase)
```

También se puede generar una cadena aleatoria desde la terminal:

```bash
# 18 bytes aleatorios codificados en base64 (24 caracteres)
openssl rand -base64 18
```

- `openssl rand` genera bytes con el generador criptográfico del sistema.
- `-base64` los codifica en caracteres imprimibles.
- `18` es el número de bytes (más bytes, más longitud y entropía).

### Paso 3: Añadir complejidad

Agregar números o símbolos eleva un poco el listón y satisface a los sitios que los exigen. Una opción es usar símbolos como **separadores** entre las palabras. La sala insiste en un punto fundamental:

> ⚠️ **Advertencia:** No confíes únicamente en la complejidad. Las sustituciones predecibles, como convertir `password` en `P@ssw0rd!`, **no engañan a las herramientas modernas**, porque prueban esas variantes automáticamente. La complejidad es el toque final; la **longitud** y la **aleatoriedad** hacen el trabajo pesado.
{: .prompt-warning }

### Pregunta de la Task 3

**¿Cuál es la buena práctica más importante que debes usar en una contraseña?**

Lo dice el propio texto: la longitud es lo más importante que puedes hacer, porque cada carácter multiplica el espacio de búsqueda.

```text
Length
```

---

## Task 4 - Managing and protecting password

### El problema de la reutilización

La investigación de McSkidy reveló el peligro real: los elfos reutilizaban las mismas contraseñas débiles en SleighTrack y en sus cuentas personales. Es el **error número uno en el mundo real**. La analogía es usar la misma llave para la casa, el coche y la oficina: si la pierdes una vez, todo queda abierto. Cuando un sitio sufre una brecha, los atacantes toman la contraseña filtrada y **la prueban en todos los demás servicios**.

### Gestores de contraseñas

La solución es un **gestor de contraseñas**, una bóveda segura que:

- Genera una contraseña **única y aleatoria** para cada cuenta.
- Las almacena todas cifradas.
- Rellena los inicios de sesión automáticamente.
- Avisa si alguna contraseña se ha filtrado.

Solo debes recordar **una** contraseña: la **contraseña maestra**. Según las necesidades hay dos enfoques:

| Tipo | Ejemplo | Características |
|------|---------|-----------------|
| En la nube | 1Password | Sincroniza entre dispositivos; depende de un proveedor |
| Sin conexión (*offline*) | KeePass | Archivo local en tu equipo; tú gestionas la copia de seguridad |

### Autenticación multifactor (MFA)

Incluso una contraseña perfecta tiene una debilidad: es **algo que sabes**, y todo lo que se sabe puede robarse. La sala lo ejemplifica con un elfo que escribe una frase de acceso impecable de 30 caracteres en una página de inicio de sesión **falsa** (*phishing*): el atacante obtiene la contraseña sin importar su complejidad.

La MFA cierra esa brecha exigiendo dos o más factores de **categorías distintas**:

| Factor | Descripción | Ejemplos |
|--------|-------------|----------|
| Algo que **sabes** | Información que recuerdas | Contraseña, PIN |
| Algo que **tienes** | Un objeto en tu posesión | Teléfono, app autenticadora, llave de hardware |
| Algo que **eres** | Rasgos biométricos | Huella dactilar, rostro |

Si se roba un factor, el atacante sigue bloqueado porque le faltan los otros.

> ℹ️ **Nota:** No todos los segundos factores ofrecen la misma protección. Las apps autenticadoras y, sobre todo, las llaves de hardware (FIDO2) resisten mejor el phishing que los códigos por SMS, ya que existen páginas falsas que retransmiten en tiempo real el código que introduce la víctima.
{: .prompt-info }

### Pregunta de la Task 4

**¿Cómo se llama la contraseña que no puedes olvidar cuando usas un gestor de contraseñas?**

```text
Master password
```

---

## Task 5 - Save Wareville password (PassSec)

Elf Robin, un hacker amistoso de Wareville, creó **PassSec**, un sitio estático con tres minijuegos que muestran cómo los atacantes explotan contraseñas débiles y cómo se defienden. Al completar cada reto se obtiene una *flag* que sirve para responder las preguntas de la sala.

![Menú de PassSec con los tres juegos](/assets/img/posts/key-under-the-mat/break-01.png){: w="700" }
_Menú principal de PassSec: tres misiones cortas (The Break-In, The Stalker's Notebook y The Spare Key)._

---

### Reto 1: The Break-In

**Objetivo:** entender el orden en que un atacante prueba las técnicas contra una contraseña y por qué solo la longitud y la aleatoriedad sobreviven.

#### La idea: una lista de comprobación

Elf Robin explica que el hacking no requiere genialidad: se recorre una **lista de comprobación** (*checklist*) de los trucos más fáciles primero, y la mayoría de las contraseñas caen antes de que haga falta esforzarse.

![Introducción de Elf Robin](/assets/img/posts/key-under-the-mat/break-02.png){: w="700" }
_Elf Robin presenta la idea de la lista de comprobación._

La analogía es la de un ladrón que revisa primero el felpudo, luego la maceta y después las ventanas: los escondites predecibles primero.

![Analogía del ladrón](/assets/img/posts/key-under-the-mat/break-03.png){: w="700" }
_Las contraseñas también tienen escondites predecibles._

#### El orden real de los ataques

El juego muestra el orden real en que los atacantes prueban, **del más rápido al más lento**:

| N.º | Técnica | Qué prueba |
|-----|---------|-----------|
| 1 | Lista de contraseñas famosas | `123456`, `password`, `qwerty`... |
| 2 | Todo el diccionario | Palabras, nombres, equipos y mascotas, en segundos |
| 3 | Palabra + número o año | `sunset` → `Sunset2019`, el hábito humano más común |
| 4 | Sustituciones letra-símbolo | `a→@`, `o→0`, `s→$`, `i→1` |
| 5 | Probar todas las combinaciones | Último recurso; solo funciona si la contraseña es corta |

![Lista de comprobación del atacante](/assets/img/posts/key-under-the-mat/break-04.png){: w="700" }
_La lista del atacante: de arriba abajo, lo más rápido primero. La fuerza bruta queda al final._

> 💡 **Tip:** La fuerza bruta no es el primer movimiento, sino el último recurso. Es lo más lento y caro. Un buen atacante gasta su tiempo en los pasos 1 al 4, donde cae la mayoría de las contraseñas humanas.
{: .prompt-tip }

#### Caso 1: `Sunset2019`

Elf Tom eligió `Sunset2019`. La pregunta es en qué punto de la lista se detecta. Las opciones eran: lista de famosas, palabra + año, o que sobreviva a "probar todo".

![Pregunta sobre Sunset2019](/assets/img/posts/key-under-the-mat/break-05.png){: w="700" }
_Elf Tom y su contraseña `Sunset2019`._

**Respuesta correcta: palabra + año.** `sunset` es una palabra corriente y añadir un año es el hábito más extendido. Se detecta en el truco n.º 3 casi al instante, sin llegar nunca a los pasos lentos.

![Resultado: caída en el paso 3](/assets/img/posts/key-under-the-mat/break-06.png){: w="700" }
_`Sunset2019` supera los pasos 1 y 2 (marcados como "safe", porque no es una contraseña famosa ni una palabra suelta), pero cae en el paso 3, "palabra + número o año"._

#### Caso 2: `P@ssw0rd!`

Elf Dana convirtió `Password` en `P@ssw0rd!` con sustituciones de símbolos. ¿Engaña a la lista?

![Pregunta sobre P@ssw0rd!](/assets/img/posts/key-under-the-mat/break-07.png){: w="700" }
_Elf Dana cree que es una contraseña "astuta"._

**Respuesta correcta: no, las sustituciones también están en la lista.** Las sustituciones `a→@`, `o→0` y `s→$` no disfrazan nada: son un **disfraz que se ha visto mil veces**. La lista las prueba automáticamente, de modo que `P@ssw0rd!` es apenas más difícil que `Password`.

![Resultado: caída en las sustituciones](/assets/img/posts/key-under-the-mat/break-08.png){: w="700" }
_`P@ssw0rd!` cae en el paso 4 (sustituciones letra-símbolo)._

#### Caso 3: cuatro palabras aleatorias

Ahora se prueba una frase de **cuatro palabras aleatorias y sin relación**: `river otter maple cloud`.

![Frase de cuatro palabras aleatorias](/assets/img/posts/key-under-the-mat/break-09.png){: w="700" }
_No hay contraseña famosa que coincida, ni palabra suelta, ni nombre, fecha o patrón de sustitución._

Ningún truco de la lista encaja, así que solo queda el último paso, "probar todas las combinaciones". Al ser una contraseña larga, tardaría **prácticamente una eternidad**.

![Todos los pasos del atacante fallan](/assets/img/posts/key-under-the-mat/break-10.png){: w="700" }
_Todos los atajos fallan. La longitud y la aleatoriedad nos vencen, no los símbolos ni una palabra de apariencia ingeniosa._

#### Prueba práctica: 20 contraseñas

Elf Robin propone ahora una prueba: para **20 contraseñas**, decidir si **sobreviven** a la lista o **caen**.

![Introducción a la prueba de 20 contraseñas](/assets/img/posts/key-under-the-mat/break-11.png){: w="700" }
_Tu turno: ¿cuáles sobreviven?_

![Lista de contraseñas con botones Survives y Cracked](/assets/img/posts/key-under-the-mat/break-12.png){: w="700" }
_Cada contraseña tiene dos botones: "Survives" y "Cracked"._

Estas fueron mis respuestas, junto con el razonamiento de cada una:

| N.º | Contraseña | Veredicto | Técnica que la detecta / motivo |
|-----|-----------|-----------|--------------------------------|
| 1 | `quiet glacier violin nine` | 🛡️ Survives | Cuatro palabras sin relación: sin frase famosa, sin acierto de diccionario, sin fecha |
| 2 | `acorn feather quartz willow` | 🛡️ Survives | Cuatro palabras aleatorias superan cualquier atajo de la lista |
| 3 | `Soccer2019` | 💥 Cracked | Palabra + año (n.º 3) |
| 4 | `123456` | 💥 Cracked | En la lista de famosas: lo primero que se prueba (n.º 1) |
| 5 | `Tiger2024` | 💥 Cracked | Mismo patrón: palabra + año (n.º 3) |
| 6 | `xhqzvupmertbn` | 🛡️ Survives | No necesita símbolos: es larga y aleatoria por sí sola |
| 7 | `b3Kx9mQwZaFtrQp` | 🛡️ Survives | Cadena larga y aleatoria; solo queda la fuerza bruta |
| 8 | `velvet cactus harbor plum` | 🛡️ Survives | Cuatro palabras no relacionadas; nada que agarrar |
| 9 | `P@ssword` | 💥 Cracked | Al deshacer `@→a` queda `password` (n.º 4) |
| 10 | `Adm1n2020` | 💥 Cracked | `Adm1n` decodifica a `admin` y lleva año encima (n.º 3 y 4) |
| 11 | `kX9!q` | 💥 Cracked | Sin patrón, pero demasiado corta: la fuerza bruta (n.º 5) la alcanza rápido |
| 12 | `jL8wQznFtkPa3xR` | 🛡️ Survives | Larga, aleatoria y con mayúsculas y minúsculas |
| 13 | `otter maple river cloud` | 🛡️ Survives | Palabras aleatorias sin patrón que explotar |
| 14 | `zprmvqxutbnhskcw` | 🛡️ Survives | La longitud por sí sola (incluso solo minúsculas) puede bastar |
| 15 | `gecko harbor lantern comet` | 🛡️ Survives | Nada predecible: la lista no tiene punto de apoyo |
| 16 | `elephant` | 💥 Cracked | Palabra de diccionario (n.º 2) |
| 17 | `qwerty123` | 💥 Cracked | Contraseña común: letras de una fila del teclado + dígitos (n.º 1) |
| 18 | `iloveyou` | 💥 Cracked | Una de las más usadas del mundo (n.º 1) |
| 19 | `dolphin` | 💥 Cracked | Palabra de diccionario (n.º 2) |
| 20 | `7yQ$mK2pLxRt9nZ` | 🛡️ Survives | Larga y totalmente aleatoria: nada que acortar |

![Resultado de la prueba: 20 de 20](/assets/img/posts/key-under-the-mat/break-13.png){: w="700" }
_Puntuación final: **20 / 20**._

> 💡 **Tip:** Un truco rápido para clasificar: (1) ¿es una contraseña típica? (2) ¿es una palabra o un nombre? (3) ¿es palabra + número? (4) ¿es una palabra "disfrazada" con símbolos? (5) ¿es corta? Si ninguna respuesta es afirmativa y la contraseña es larga, sobrevive.
{: .prompt-tip }

> ⚠️ **Advertencia:** El caso `kX9!q` es el más instructivo: **no tiene ningún patrón**, pero cae por ser corta. Con apenas 5 caracteres, aun siendo aleatoria, el espacio de búsqueda es pequeño. La aleatoriedad sin longitud no basta.
{: .prompt-warning }

> ⚠️ **Advertencia:** Las frases de ejemplo de PassSec (`river otter maple cloud`, `otter maple river cloud`, etc.) son **públicas** y, a partir del momento en que aparecen en un sitio o en un writeup, dejan de ser seguras. Una contraseña solo es aleatoria mientras sea secreta: nunca uses un ejemplo visto en un tutorial.
{: .prompt-warning }

#### Conclusión del reto y flag

![Lección del reto 1](/assets/img/posts/key-under-the-mat/break-14.png){: w="700" }
_Los atacantes no adivinan al azar: recorren una lista de hábitos humanos comunes. Todo lo predecible ya está en esa lista; solo sobrevive lo largo y aleatorio._

![Flag de The Break-In](/assets/img/posts/key-under-the-mat/break-15.png){: w="700" }
_Flag obtenida al completar el reto._

```text
THM{Ch3ckl1st_B34ts_H4ck3rs}
```

---

### Reto 2: The Stalker's Notebook

**Objetivo:** comprobar cómo un atacante que apunta a **una persona concreta** convierte sus publicaciones públicas en una lista de intentos de contraseña personalizada.

Una lista genérica de contraseñas no sirve contra una persona cuidadosa. Por eso un atacante dirigido hace otra cosa: **lee tus publicaciones públicas** y construye una lista de intentos hecha con **tu** vida.

![Introducción del reto](/assets/img/posts/key-under-the-mat/stalker-01.png){: w="700" }
_Esta vez el atacante no adivina al azar: va tras una sola persona._

#### Parte 1: construir el cuaderno contra Elf Maya

Se interpreta el papel del atacante. El perfil público de **Elf Maya R.** tiene cuatro publicaciones; cada una aporta un dato:

![Presentación de Elf Maya](/assets/img/posts/key-under-the-mat/stalker-02.png){: w="700" }
_Elf Maya tiene un perfil público; tocamos cada publicación y vemos qué puede extraer un extraño._

![Perfil de Elf Maya con el cuaderno vacío](/assets/img/posts/key-under-the-mat/stalker-03.png){: w="700" }
_El cuaderno del atacante empieza vacío (0/4 publicaciones analizadas)._

| Publicación | Dato que revela | Candidatas añadidas al cuaderno |
|-------------|-----------------|--------------------------------|
| "Coco being adorable again" 🐩 | Nombre de la mascota: **Coco** | `Coco`, `Coco1`, `Coco!`, `C0co1994` |
| "Turning 32 next week!" 🎂 | Edad 32 → año de nacimiento **1994** | `1994`, `Maya1994`, `Coco1994` |
| "Tigers game tonight!" 🏀 | Equipo favorito: **Tigers** | `Tigers`, `Tigers94`, `GoTigers` |
| "Sunsets in Bristol never get old" 🌇 | Ciudad: **Bristol** | `Bristol`, `Bristol30`, `Bristol!` |

![Una publicación analizada](/assets/img/posts/key-under-the-mat/stalker-04.png){: w="700" }
_Con 1/4 analizada: la mascota genera las primeras variantes._

![Dos publicaciones analizadas](/assets/img/posts/key-under-the-mat/stalker-05.png){: w="700" }
_Con 2/4: la edad aporta el año de nacimiento y las combinaciones con el nombre._

![Tres publicaciones analizadas](/assets/img/posts/key-under-the-mat/stalker-06.png){: w="700" }
_Con 3/4: el equipo favorito añade más candidatas._

![Cuaderno completo](/assets/img/posts/key-under-the-mat/stalker-07.png){: w="700" }
_Cuaderno completo con las 13 candidatas, listo para ejecutarse contra Elf Maya._

Al ejecutar las candidatas contra la cuenta, se produce el acierto:

![Coincidencia con C0co1994](/assets/img/posts/key-under-the-mat/stalker-08.png){: w="700" }
_`C0co1994` coincide. Elf Maya tomó el nombre de su perro, su año de nacimiento y cambió la O por un cero._

![Explicación del acierto](/assets/img/posts/key-under-the-mat/stalker-09.png){: w="700" }
_El cuaderno combinó sus datos y añadió automáticamente las sustituciones obvias, que es exactamente lo que hacen las herramientas reales de los atacantes. Su "ingenioso" cero no engañó a nadie. Bastaron dos publicaciones públicas._

> 💡 **Tip:** Observa que el cero por la letra "o" (`C0co`) **no aportó ninguna protección**: el atacante generó esa variante por sistema. Es la misma lección del reto 1 aplicada a un caso personalizado.
{: .prompt-tip }

#### Parte 2: ¿qué contraseña es segura frente a ese cuaderno?

La pregunta ahora es cuál de estas opciones resiste un cuaderno construido con la vida de Elf Maya:

| Opción | Evaluación |
|--------|-----------|
| `Coco2024!` (nuevo año al final) | ❌ Parte del nombre de la mascota, dato público |
| `GoTigers1994` (mezcla de dos datos) | ❌ Ambos datos están en su perfil |
| `kettle-harbor-violet-spoon` (palabras aleatorias) | ✅ Nada procede de su vida |

![Pregunta sobre la contraseña segura](/assets/img/posts/key-under-the-mat/stalker-10.png){: w="700" }
_¿Cuál es segura frente a un cuaderno hecho con la vida de Elf Maya?_

La respuesta correcta es `kettle-harbor-violet-spoon`.

![Respuesta correcta](/assets/img/posts/key-under-the-mat/stalker-11.png){: w="700" }
_Nada de esa frase sale de la vida de Maya, así que ninguna lectura de su perfil puede construirla. Los datos personales están vetados; las palabras aleatorias y sin relación son el camino._

#### Parte 3: tú desde cero, tres perfiles

Elf Robin plantea tres perfiles más. Ahora hay que pensar como atacante **desde cero**: sin opciones múltiples, con **5 intentos por perfil**, y con una pista resaltada si fallas.

![Instrucciones de la segunda parte](/assets/img/posts/key-under-the-mat/stalker-12.png){: w="700" }
_Tres perfiles, cinco intentos cada uno._

**Perfil 1: Elf Jake T.**

Sus publicaciones: pizza de los viernes, mudanza a Denver, un Mustang usado llamado **Bessie**, un concierto de Nickels y la promoción de **2015**. No todas las publicaciones son útiles: hay que distinguir los datos que suelen convertirse en contraseña (apodos de objetos queridos, años significativos) del ruido (comida, ciudad, conciertos).

![Perfil de Elf Jake](/assets/img/posts/key-under-the-mat/stalker-13.png){: w="700" }
_Perfil de Elf Jake T._

![Contraseña de Jake resuelta](/assets/img/posts/key-under-the-mat/stalker-14.png){: w="700" }
_Solución: `Bessie2015`, el apodo de su coche y su año de graduación._

**Perfil 2: Elf Priya K.**

Entre sus publicaciones: un viaje a Bali, una noche de vino, "7 years married today! 2019 was the best year", "Milo is judging me again" 😸 y 50 millas en bici. Los datos clave son el gato **Milo** y el año de aniversario **2019**.

![Contraseña de Priya resuelta](/assets/img/posts/key-under-the-mat/stalker-15.png){: w="700" }
_Solución: `Milo2019`, el nombre del gato y el año de la boda._

**Perfil 3: Elf Tom R.**

Entre sus publicaciones: cafetería como segunda oficina, "State champs in 2011, never forget that season!", nuevo setup gamer, primer día en un trabajo nuevo y un maratón de películas. En este caso la pista incluye **el propio nombre del perfil** (Elf Tom) y el año del campeonato estatal.

![Contraseña de Tom resuelta](/assets/img/posts/key-under-the-mat/stalker-16.png){: w="700" }
_Solución: `Tom2011`, su propio nombre y el año del campeonato._

![Puntuación 3/3](/assets/img/posts/key-under-the-mat/stalker-17.png){: w="700" }
_Resultado: **3/3**, ya piensas como un atacante._

> ⚠️ **Advertencia:** Fíjate en el patrón común de las tres soluciones: **dato personal + año** (`Bessie2015`, `Milo2019`, `Tom2011`). Es la combinación más repetida por las personas y la primera que prueba un atacante con información pública a mano.
{: .prompt-warning }

#### Conclusión del reto y flag

![Lección del reto 2](/assets/img/posts/key-under-the-mat/stalker-18.png){: w="700" }
_Nunca construyas una contraseña con tu nombre, mascotas, cumpleaños, equipo, ciudad o coche. Si lo publicaste, es munición. Usa palabras aleatorias que no digan nada sobre ti._

![Flag de The Stalker's Notebook](/assets/img/posts/key-under-the-mat/stalker-19.png){: w="700" }
_Flag obtenida al completar el reto._

```text
THM{Y0ur_P0st5_4r3_Clu35}
```

---

### Reto 3: The Spare Key

**Objetivo:** ver en la práctica qué ocurre cuando una contraseña se filtra desde **un solo sitio web**, cómo se explota con *credential stuffing* y cómo lo mitigan un gestor de contraseñas y la MFA.

#### El escenario

Elf Sam reutiliza la misma contraseña, `Sunshine2015`, en muchos sitios. Un par de cuentas usan otra distinta, pero no se sabe cuáles. Hoy se hackea una pequeña aplicación de pizza (**PizzaGo**) en la que Elf Sam se registró.

![Introducción de Elf Sam](/assets/img/posts/key-under-the-mat/key-01.png){: w="700" }
_Elf Sam reutiliza `Sunshine2015` en muchos sitios._

Una brecha real es, en esencia, **un archivo de texto con correos y contraseñas**. La lista filtrada de PizzaGo contiene 48 213 cuentas, entre ellas la de Elf Sam:

```text
pizzago_users.txt · 48,213 accounts leaked
j.okafor@example.com : liverpool99
ad_smith@example.com : qwerty123
sam.rivera@example.com : Sunshine2015   <-- Elf Sam
m.tanaka@example.com : hunter2
chloe.dubois@example.com : ilovecats
```

![Archivo filtrado de PizzaGo](/assets/img/posts/key-under-the-mat/key-02.png){: w="700" }
_Una brecha real es solo un archivo de correos y contraseñas._

Ese par correo + contraseña ahora circula en listas que los atacantes **comparten e intercambian**. El peligro no es la cuenta de la pizza, sino que la gente **reutiliza** contraseñas y ese mismo par puede abrir otros sitios.

![Explicación del riesgo](/assets/img/posts/key-under-the-mat/key-03.png){: w="700" }
_El problema real es la reutilización._

#### Parte 1: credential stuffing contra cuatro sitios

La actividad simula un navegador (`credential-stuffing.sim`) con cuatro pestañas: **MailBox**, **NorthBank**, **Snapgram** y **ShopMart**. Para cada una, se pega la contraseña robada y se pulsa *Log in*.

![Instrucciones del ataque](/assets/img/posts/key-under-the-mat/key-04.png){: w="700" }
_Eres el atacante: pruebas el login robado en cada sitio._

![Simulador con las cuatro pestañas](/assets/img/posts/key-under-the-mat/key-05.png){: w="700" }
_Estado inicial: 0 de 4 sitios probados._

| Sitio | Resultado | Qué significa |
|-------|-----------|---------------|
| 📧 MailBox | 🔓 Acceso concedido | Sam reutilizó la contraseña en su correo |
| 🏦 NorthBank | ❌ Contraseña incorrecta | Sam usó una distinta |
| 📸 Snapgram | 🔓 Acceso concedido | Reutilizada en su red social |
| 🛒 ShopMart | ❌ Contraseña incorrecta | Sam usó una distinta |

**MailBox: acceso.** La bandeja muestra correos del banco, de Snapgram, de ShopMart, de su madre y de PizzaGo.

![Inicio de sesión en MailBox](/assets/img/posts/key-under-the-mat/key-06.png){: w="700" }
_Se prueba la contraseña robada en MailBox._

![Dentro de MailBox](/assets/img/posts/key-under-the-mat/key-07.png){: w="700" }
_Acceso al correo de Sam: la "llave maestra". Desde aquí un atacante puede usar "olvidé mi contraseña" en **todos los demás sitios** y quedarse también con esas cuentas._

**NorthBank: rechazado.**

![NorthBank con la contraseña pegada](/assets/img/posts/key-under-the-mat/key-08.png){: w="700" }
_Se intenta en NorthBank con `Sunshine2015`._

![NorthBank rechaza la contraseña](/assets/img/posts/key-under-the-mat/key-09.png){: w="700" }
_Contraseña incorrecta: Sam usó una distinta en el banco._

**Snapgram: acceso.** Cuenta social con mensajes privados, fotos y todos los contactos de Sam, lista para usarse en estafas con su nombre.

![Acceso a Snapgram](/assets/img/posts/key-under-the-mat/key-10.png){: w="700" }
_Acceso a la cuenta social de Sam._

**ShopMart: rechazado.**

![ShopMart rechaza la contraseña](/assets/img/posts/key-under-the-mat/key-11.png){: w="700" }
_Tras cuatro intentos: 2 cuentas comprometidas de 4._

![Explicación del credential stuffing](/assets/img/posts/key-under-the-mat/key-12.png){: w="700" }
_Esto es credential stuffing: tomar un login filtrado y probarlo en todas partes. Cayeron 2 de 4, justo los sitios donde Sam reutilizó la contraseña de la pizza. Lo más grave es que cayó el **correo**, porque desde él se pueden restablecer las demás._

![El banco y la tienda sobrevivieron por suerte](/assets/img/posts/key-under-the-mat/key-13.png){: w="700" }
_El banco y la tienda se salvaron **solo porque** Sam usó allí otra contraseña. Fue pura suerte, no protección._

> ⚠️ **Advertencia:** El correo electrónico es el eslabón más crítico de la cadena. Quien controla tu bandeja de entrada puede restablecer prácticamente cualquier otra cuenta. Por eso esa cuenta merece la contraseña más fuerte y siempre MFA.
{: .prompt-warning }

#### Parte 2: la cuenta que tenía un segundo candado (MFA)

Aún hay una cuenta más con la misma contraseña, **CloudDrive**, que Sam nunca mencionó y que no se había probado. Esta, sin embargo, tiene un segundo candado.

![Introducción a CloudDrive](/assets/img/posts/key-under-the-mat/key-14.png){: w="700" }
_Una cuenta más usa la contraseña filtrada, pero con un segundo candado._

![Inicio de sesión en CloudDrive](/assets/img/posts/key-under-the-mat/key-15.png){: w="700" }
_Se prueba la contraseña robada en CloudDrive._

La contraseña es correcta, pero el sitio pide un **código de verificación de 6 dígitos** enviado por SMS al teléfono de Sam (terminado en `92`). El atacante no tiene ese teléfono y no puede conocer el código real. La actividad pide introducir cualquier valor para ver qué ocurre:

![Verificación en dos pasos](/assets/img/posts/key-under-the-mat/key-16.png){: w="700" }
_CloudDrive acepta la contraseña, pero exige un segundo factor. Probé con `123456`._

![Código incorrecto](/assets/img/posts/key-under-the-mat/key-17.png){: w="700" }
_Código incorrecto o caducado: el código fue directo al teléfono de Sam, no al atacante. La contraseña sola no basta._

![El código llega al teléfono de Sam](/assets/img/posts/key-under-the-mat/key-18.png){: w="700" }
_El código real (`482913`) llega al teléfono de Sam y nunca al navegador del atacante._

![Explicación de la MFA](/assets/img/posts/key-under-the-mat/key-19.png){: w="700" }
_Esto es la **autenticación multifactor (MFA)**, también llamada verificación en dos pasos: incluso una contraseña perfectamente correcta no basta si la cuenta pide algo que el atacante no tiene._

![Suerte frente a diseño](/assets/img/posts/key-under-the-mat/key-20.png){: w="700" }
_El banco y la tienda sobrevivieron por **suerte** (otra contraseña). CloudDrive sobrevivió por **diseño** (un segundo candado)._

#### Parte 3: arreglar las cuentas de Sam con un gestor de contraseñas

Ahora se pasa al lado defensivo: un gestor de contraseñas **inventa y almacena** una contraseña fuerte y distinta para cada sitio, y se desbloquea con una sola contraseña maestra.

![Introducción al gestor](/assets/img/posts/key-under-the-mat/key-21.png){: w="700" }
_Un gestor de contraseñas recuerda todas las claves por ti._

![Creación de la bóveda](/assets/img/posts/key-under-the-mat/key-22.png){: w="700" }
_Se crea la bóveda de Elf Sam con una contraseña maestra._

![Bóveda creada](/assets/img/posts/key-under-the-mat/key-23.png){: w="700" }
_Bóveda creada. La contraseña maestra del simulador es de solo 4 caracteres._

> ⚠️ **Advertencia:** En el simulador la contraseña maestra se introdujo con solo 4 caracteres, lo cual es válido para una demostración pero **muy inseguro en la vida real**. La contraseña maestra protege todas las demás, por lo que debe ser una frase larga y aleatoria (como las vistas en el reto 1), memorizada y nunca reutilizada. Además, conviene activar MFA en el propio gestor.
{: .prompt-warning }

La bóveda lista cinco cuentas. Tres tienen la contraseña reutilizada (`Sunshine2015`, marcada como *reused*): **MailBox**, **Snapgram** y **PizzaGo**. NorthBank y ShopMart ya eran únicas (*already unique*).

![Bóveda con contraseñas reutilizadas](/assets/img/posts/key-under-the-mat/key-24.png){: w="700" }
_Tres cuentas reutilizan `Sunshine2015` (0/3 corregidas)._

Se pulsa **Generate** en cada cuenta reutilizada para crear una contraseña nueva y establecerla como la contraseña real de esa cuenta:

![Contraseñas generadas](/assets/img/posts/key-under-the-mat/key-25.png){: w="700" }
_Las tres cuentas ahora tienen una contraseña única generada por el gestor._

![Todas las cuentas con contraseña propia](/assets/img/posts/key-under-the-mat/key-26.png){: w="700" }
_Cada cuenta tiene su propia contraseña larga y aleatoria, y no hubo que memorizar ninguna: el gestor las rellena. Solo se recuerda la contraseña maestra._

#### Parte 4: repetir el ataque

De nuevo en el rol de atacante, se vuelve a probar el login robado de PizzaGo (su filtración sigue circulando) en los sitios que cayeron antes.

![Bóveda lista, vuelta al ataque](/assets/img/posts/key-under-the-mat/key-27.png){: w="700" }
_Con la bóveda arreglada, se repite el ataque._

![Segundo intento: 0 de 4](/assets/img/posts/key-under-the-mat/key-28.png){: w="700" }
_El gestor cambió las contraseñas reutilizadas._

![ShopMart rechaza de nuevo](/assets/img/posts/key-under-the-mat/key-29.png){: w="700" }
_Tras probar los 4 sitios, ninguno acepta la contraseña robada._

![Resultado: 0 cuentas comprometidas](/assets/img/posts/key-under-the-mat/key-30.png){: w="700" }
_**Cuentas comprometidas: 0.** La contraseña robada ya no sirve en ningún sitio. Una filtración en un solo sitio ahora **se queda atrapada en ese sitio**._

#### Conclusión del reto y flag

![Recordatorio sobre la MFA](/assets/img/posts/key-under-the-mat/key-31.png){: w="700" }
_El segundo candado de CloudDrive es la razón de que sobreviviera incluso a una contraseña perfecta y robada. Conviene activarlo en las cuentas más importantes (correo y banco)._

![Lección del reto 3](/assets/img/posts/key-under-the-mat/key-32.png){: w="700" }
_Reutilizar contraseñas convierte una brecha pequeña en una toma de control total. Un gestor hace que cada sitio tenga la suya sin esfuerzo, y la verificación en dos pasos protege las cuentas críticas aunque una contraseña se filtre._

![Flag de The Spare Key](/assets/img/posts/key-under-the-mat/key-33.png){: w="700" }
_Flag obtenida al completar el reto._

```text
THM{MFA_St0ps_Br34ch3s}
```

---

## Respuestas de la sala

| Task | Pregunta | Respuesta |
|------|----------|-----------|
| 2 | Técnica de atacante que reutiliza la misma contraseña filtrada en varios servicios | `Credential Stuffing` |
| 2 | Error al crear contraseñas como `qwerty` o `tyuiop` | `Keyboard walk pattern` |
| 3 | Mejor práctica más importante en una contraseña | `Length` |
| 4 | Contraseña que no puedes olvidar al usar un gestor | `Master password` |
| 5 | Flag de *The Break-In* | `THM{Ch3ckl1st_B34ts_H4ck3rs}` |
| 5 | Flag de *The Stalker's Notebook* | `THM{Y0ur_P0st5_4r3_Clu35}` |
| 5 | Flag de *The Spare Key* | `THM{MFA_St0ps_Br34ch3s}` |

---

## Conclusión y Aprendizajes

🏁 Esta sala demuestra que la seguridad de las contraseñas **no se basa en la ingeniosidad, sino en eliminar la predictibilidad**. A lo largo de los tres retos de PassSec se observa la misma idea desde ángulos distintos:

1. **Los atacantes siguen una lista de comprobación, no la intuición** (The Break-In). Prueban primero lo más barato: contraseñas famosas, diccionario, palabra + año y sustituciones. La fuerza bruta es el último recurso. Por eso las "contraseñas con símbolos" (`P@ssw0rd!`, `Adm1n2020`) caen casi tan rápido como su versión simple, mientras que una frase larga y aleatoria, o incluso una cadena de 16 minúsculas, supera todos los atajos. El caso `kX9!q` enseña la otra cara: **la aleatoriedad sin longitud tampoco basta**.

2. **Lo que publicas es munición** (The Stalker's Notebook). Un atacante dirigido convierte mascotas, edades, equipos, ciudades, coches y aniversarios en una lista personalizada, y añade las sustituciones por sistema. Las tres contraseñas de los perfiles de práctica (`Bessie2015`, `Milo2019`, `Tom2011`) siguen el patrón "dato personal + año". La defensa es no usar jamás datos personales y reducir lo que se expone públicamente.

3. **La reutilización convierte una brecha pequeña en una catástrofe** (The Spare Key). Una filtración en una aplicación de pizzas terminó comprometiendo el correo y la red social de Sam. Lo crítico fue el **correo**, pues permite restablecer el resto de cuentas. El banco y la tienda se salvaron por azar, no por diseño.

4. **Las defensas por capas funcionan** (The Spare Key). El gestor de contraseñas eliminó la reutilización sin esfuerzo de memoria, y la **MFA** protegió CloudDrive aunque la contraseña era correcta y estaba filtrada. Ningún control es perfecto por sí solo; combinados, reducen drásticamente el impacto.

### Recomendaciones prácticas

- Usa un **gestor de contraseñas** y genera una clave única, larga y aleatoria para cada cuenta.
- Protege el gestor con una **contraseña maestra larga** (una frase de varias palabras aleatorias) y con **MFA**.
- Activa la **MFA** primero en el correo y en las cuentas financieras; prefiere apps autenticadoras o llaves de hardware sobre los SMS.
- No uses datos personales, patrones de teclado, palabras de diccionario ni sustituciones predecibles.
- Revisa periódicamente si tus correos aparecen en brechas conocidas y cambia de inmediato las contraseñas afectadas.

### Valor técnico del reto

Aunque la sala es introductoria, sus conceptos son la base de áreas más avanzadas: en **Red Team**, la construcción de diccionarios personalizados, el uso de reglas de transformación y el credential stuffing son técnicas habituales de acceso inicial; en **Blue Team**, la detección de inicios de sesión masivos con credenciales filtradas, las políticas de contraseñas basadas en longitud y la exigencia de MFA son controles de primera línea. Si quieres profundizar, la propia sala recomienda dos salas complementarias: **Enumeration & Brute Force** (perspectiva ofensiva) y **Phishing Analysis Fundamentals** (perspectiva defensiva, centrada en el robo de credenciales).

> 💡 **Tip:** Cuando evalúes la fortaleza de una contraseña, hazte siempre esta pregunta: "¿podría un atacante generarla a partir de una lista, de un patrón o de información sobre mí?". Si la respuesta es sí, no es una buena contraseña, por muy compleja que parezca.
{: .prompt-tip }
