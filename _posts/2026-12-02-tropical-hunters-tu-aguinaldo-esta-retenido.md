---
title: "Tu aguinaldo está retenido"
date: 2026-12-02 10:00:00 -0400
description: "Análisis de una campaña de phishing por SMS: seguimos una cadena de tres enlaces cortos hasta un dominio con un carácter homógrafo y decodificamos el parámetro ref, que ocultaba la flag y la Pieza 01/24."
categories: [Tropical Hunters, CTF de Adviento 2026]
tags: [misc, phishing, osint, acortador-de-enlaces, url-encoding, homoglifo, muy-facil]
---

> 📌 **Ficha Técnica**
> - **Plataforma:** Tropical Hunters
> - **Evento/Sala/Reto:** CTF de Adviento 2026, «Tu aguinaldo está retenido» (Pieza 01/24)
> - **Dificultad:** Muy fácil
> - **Categoría:** Misc
> - **Técnicas Clave:** análisis del registro de un acortador de URLs, resolución manual de redirecciones encadenadas, detección de dominios con caracteres homógrafos, decodificación de percent-encoding (URL encoding)

---

## Contexto del reto

El reto abre el calendario de adviento de Tropical Hunters con una escena navideña bastante realista, aunque con un trasfondo muy actual: una campaña de phishing por SMS. 

> —¡Sloty, qué dicha que llegaste! —dice Chispa, con el café temblándole en la mano—. Anoche Papá Noel salió a probar el trineo y no ha vuelto. Y como si fuera poco, a medio taller le llegó un mensaje diciendo que su aguinaldo está retenido y que lo confirmen en un enlacito corto.
>
> Nadie de Recursos Humanos mandó eso, mae. Por suerte, el servicio de enlaces cortos nos pasó su registro completo, y yo junté los SMS que reenviaron los elfos.
>
> Necesito saber a dónde lleva de verdad ese enlace y qué se llevaba en la maleta quien lo armó. Algo me dice que ahí viene la primera pista para encontrar a Santa.

Además de la flag, el reto entrega una pieza (**Pieza 01/24**) que se necesitará el 24 de diciembre para el rompecabezas final. El formato de la flag es `TH{tu_flag_aqui}` y los archivos proporcionados son `sms_elfos.txt` y `chlat_export.csv`.

De la descripción se desprenden dos preguntas concretas que guiarán todo el análisis:

1. **¿A dónde lleva de verdad el enlace corto del SMS?** Es decir, hay que resolver el destino final sin fiarnos del enlace que se nos muestra.
2. **¿Qué llevaba en la maleta quien lo armó?** La «maleta» es una metáfora de lo que el atacante cargaba consigo, algo que en la jerga del phishing se conoce como *kit* (el paquete de herramientas y plantillas de la campaña). Esto es una pista de qué buscar.

---

## Reconocimiento inicial

### Preparación del entorno

Trabajamos desde una carpeta dedicada al reto. Primero confirmamos dónde estamos y qué archivos tenemos:

```bash
pwd
ls
```

```text
/home/crjs/tropicalCTF/aguinaldoRetenido
chlat_export.csv  sms_elfos.txt
```

- `pwd` imprime el directorio de trabajo actual. Verificarlo evita crear o leer archivos en la ruta equivocada.
- `ls` lista el contenido. Tenemos solo dos archivos, tal como promete el enunciado: un `.txt` con los mensajes y un `.csv` con el registro del acortador.

> 💡 **Tip:** La terminal utilizada en este writeup es `fish`. Por eso, para el análisis más largo se usa un script de Python guardado en un archivo, en lugar de bucles con sintaxis de Bash. Los comandos de una línea que se muestran funcionan igual en ambos intérpretes.
{: .prompt-tip }

### Análisis de los SMS

Leemos primero el archivo de texto, porque nos dice **qué enlace** hay que investigar:

```bash
cat sms_elfos.txt
```

```text
Bandeja compartida: SMS reenviados por el personal del taller
Exportado el 2026-12-02 07:15 (-06:00)
============================================================

[2026-12-01 16:02] De: +506 7012 4412 (Bodega)
Recordatorio: el turno de envoltura empieza a las 6 pm. Traer tijeras propias.

[2026-12-01 17:48] De: TALLER-INFO
Menu del comedor de diciembre: tallerdesanta.lat/comedor/menu-diciembre

[2026-12-01 19:52] De: TALLER-PAGOS
TALLER: Tu aguinaldo está retenido, confirmá aquí: ch.lat/Ag24 antes de las 23:59 o se pierde.

[2026-12-01 20:05] De: +506 7012 4412 (Bodega)
Alguien sabe por que me llego un mensaje de que mi aguinaldo esta retenido??

[2026-12-01 20:31] De: Rodolfo
La nariz anda bien, pero Santa no ha vuelto de la prueba del trineo. Aviso si veo algo.

[2026-12-01 21:10] De: TALLER-INFO
Recuerden: Recursos Humanos nunca pide confirmar pagos por SMS.
```

El mensaje sospechoso es el de las **19:52**, enviado por `TALLER-PAGOS`. Reúne varios indicadores clásicos de phishing:

| Indicador | Qué observamos | Por qué es sospechoso |
|---|---|---|
| Remitente | `TALLER-PAGOS`, un identificador alfanumérico | Los remitentes de texto se pueden suplantar con facilidad; el nombre solo imita a un departamento legítimo. |
| Urgencia artificial | «antes de las 23:59 o se pierde» | Presionar con un plazo corto busca que la víctima actúe sin pensar. |
| Enlace acortado | `ch.lat/Ag24` | Un acortador oculta el dominio real, así que la víctima no puede evaluarlo antes de hacer clic. |
| Acción financiera por SMS | «confirmá aquí» | Pedir confirmar un pago desde un enlace es la táctica típica de robo de credenciales. |
| Contradicción oficial | A las 21:10, `TALLER-INFO` aclara que RR. HH. nunca pide confirmar pagos por SMS | La propia organización desmiente el mensaje. |
| Corroboración | A las 20:05 un compañero de Bodega pregunta por qué le llegó el mismo aviso | Se trata de una campaña masiva, no de un error aislado. |

Hay además un contraste útil: el SMS legítimo de `TALLER-INFO` (17:48) comparte el menú del comedor con el **dominio completo** (`tallerdesanta.lat/comedor/menu-diciembre`), sin acortar nada.

> ℹ️ **Nota:** El mensaje de Rodolfo sobre la nariz y el trineo no aporta a este reto, pero confirma la historia general de la competencia: Santa sigue desaparecido y esta es solo la primera pista.
{: .prompt-info }

### El registro del acortador

Ahora revisamos la estructura del CSV con `head`:

```bash
head -n 5 chlat_export.csv
```

```text
codigo,destino,creado
LS4k,https://es.wikipedia.org/wiki/Reno,2026-11-20T08:24:00-06:00
bWEn,https://www.timeanddate.com/worldclock/,2026-11-20T10:48:00-06:00
NnGH,https://es.wikipedia.org/wiki/Aurora_polar,2026-11-20T11:16:00-06:00
Y3ya,https://es.wikipedia.org/wiki/Tamal,2026-11-20T11:54:00-06:00
```

El archivo tiene tres columnas y más de doscientas filas:

- `codigo`: lo que aparece después de `ch.lat/` en el enlace corto.
- `destino`: la URL a la que redirige ese código.
- `creado`: fecha y hora de creación en formato ISO 8601, con el desfase horario `-06:00`.

Hay dos detalles que condicionan toda la investigación:

1. **Algunos destinos son otros enlaces `ch.lat`.** Esto significa que existen **cadenas de redirecciones**: un código apunta a otro código, que apunta a otro, hasta llegar a un destino final. Para saber a dónde lleva realmente un enlace hay que seguir la cadena completa.
2. **Los códigos distinguen entre mayúsculas y minúsculas.** Esto es importante porque, como veremos enseguida, el registro contiene códigos casi idénticos.

---

## Localización del enlace del SMS

Buscamos el código `Ag24` en el registro. Para ver también los códigos parecidos usamos `grep` sin distinguir mayúsculas:

```bash
grep -i '^ag24,' chlat_export.csv
```

```text
AG24,https://tallerdesanta.lat/rrhh/aguinaldo-preguntas-frecuentes,2026-12-01T18:02:00-06:00
ag24,https://es.wikipedia.org/wiki/Aguinaldo,2026-12-01T18:13:00-06:00
Ag24,https://ch.lat/q7Rz,2026-12-01T19:41:07-06:00
```

- `-i` ignora la diferencia entre mayúsculas y minúsculas, de modo que aparecen las tres variantes.
- `^ag24,` ancla la búsqueda al inicio de la línea y exige la coma final, para que solo coincida con el campo `codigo` completo y no con un fragmento de otra columna.

Tres códigos, tres destinos distintos:

| Código | Destino | Creado | Interpretación |
|---|---|---|---|
| `AG24` | Preguntas frecuentes de RR. HH. (dominio legítimo) | 18:02:00 | Señuelo |
| `ag24` | Artículo de Wikipedia sobre el aguinaldo | 18:13:00 | Señuelo |
| `Ag24` | **`https://ch.lat/q7Rz`** | 19:41:07 | **El enlace del SMS** |

El SMS dice exactamente `ch.lat/Ag24` (con la «A» mayúscula y la «g» minúscula), así que el código que nos interesa es el tercero. Fíjate también en el destino: no es una página final, sino **otro enlace corto**, de modo que estamos ante el inicio de una cadena.

> ⚠️ **Advertencia:** Usar `grep -i` es útil para descubrir los señuelos, pero para resolver el enlace hay que comparar de forma exacta. Quedarse con `AG24` (que lleva a una página de RR. HH. perfectamente legítima) habría hecho creer que el enlace era inofensivo. También existe un código `Ag42` que apunta al menú del comedor, otro intento de despistar con un código casi igual.
{: .prompt-warning }

---

## Seguimiento de la cadena de redirecciones

### Resolución manual

Con `awk` consultamos el destino de cada código, uno por uno:

```bash
awk -F, '$1=="Ag24" {print $2}' chlat_export.csv
```

```text
https://ch.lat/q7Rz
```

- `-F,` define la coma como separador de campos.
- `$1=="Ag24"` selecciona solo las filas cuyo primer campo es exactamente `Ag24`. A diferencia de `grep -i`, esta comparación **sí distingue mayúsculas**.
- `{print $2}` imprime la segunda columna, es decir, el destino.

El destino es el código `q7Rz`, así que repetimos la consulta con él:

```bash
awk -F, '$1=="q7Rz" {print $2}' chlat_export.csv
```

```text
https://ch.lat/Tw9k
```

Otro salto. Consultamos `Tw9k`:

```bash
awk -F, '$1=="Tw9k" {print $2}' chlat_export.csv
```

```text
https://taIlerdesanta.lat/aguinaldo/confirmar?ref=%72%75%6D%62%6F%3D%73%75%72%3B%20%6B%69%74%3D%54%48%7B%6C%6F%73%5F%65%6E%6C%61%63%65%73%5F%63%6F%72%74%6F%73%5F%74%61%6D%62%69%65%6E%5F%6D%69%65%6E%74%65%6E%5F%33%30%7D%3B%20%50%69%65%7A%61%20%30%31%2F%32%34%3A%20%53%61%6E%74%61%3B%20%2D%2D%20%4C%6F%73%20%54%72%61%76%69%65%73%6F%73
```

Esta vez el destino ya no es un enlace de `ch.lat`: hemos llegado al **final de la cadena**.

| Salto | Código | Destino | Creado |
|---|---|---|---|
| 1 | `Ag24` | `ch.lat/q7Rz` | 2026-12-01 19:41:07 |
| 2 | `q7Rz` | `ch.lat/Tw9k` | 2026-12-01 19:38:07 |
| 3 | `Tw9k` | `taIlerdesanta.lat/aguinaldo/confirmar?ref=...` | 2026-12-01 19:35:07 |

> 💡 **Tip:** Fíjate en las marcas de tiempo: la cadena se creó **al revés**. Primero se registró el último eslabón (`Tw9k`, a las 19:35:07), luego el intermedio (`q7Rz`, 19:38:07) y por último el que se enviaría por SMS (`Ag24`, 19:41:07). Tiene sentido: para crear un enlace corto hay que conocer ya su destino. El SMS salió unos once minutos después de crear el primer eslabón.
{: .prompt-tip }

> ℹ️ **Nota:** El registro contiene otras cadenas de varios saltos, por ejemplo `oJbR → oUFb → DNuy`, que terminan en páginas legítimas como `tallerdesanta.lat/turnos/envoltura?ref=boletin-diciembre`. Son ruido para despistar. Una observación curiosa es que esas cadenas tienen saltos separados por intervalos regulares de 37 segundos, mientras que la maliciosa se creó con intervalos de tres minutos exactos.
{: .prompt-info }

### Automatización con un script

Seguir tres saltos a mano es sencillo, pero conviene tener una herramienta reutilizable por si la cadena fuera más larga. Guardamos el siguiente código como `seguir_cadena.py`:

```python
#!/usr/bin/env python3
"""Sigue una cadena de enlaces cortos usando el CSV exportado (sin salir a internet)."""
import csv
from urllib.parse import urlparse, unquote

HOST_ACORTADOR = "ch.lat"
HOST_LEGITIMO = "tallerdesanta.lat"

# Diccionario codigo -> destino. Las claves distinguen mayúsculas y minúsculas.
with open("chlat_export.csv", newline="", encoding="utf-8") as f:
    tabla = {fila["codigo"]: fila["destino"] for fila in csv.DictReader(f)}

codigo = "Ag24"
salto = 0
while True:
    destino = tabla[codigo]
    salto += 1
    vista = destino if len(destino) <= 56 else destino[:56] + "..."
    print(f"[salto {salto}] {codigo} -> {vista}")
    url = urlparse(destino)
    if url.netloc != HOST_ACORTADOR:
        break
    codigo = url.path.lstrip("/")

print()
print("Host final      :", url.netloc)
print("Ruta final      :", url.path)

# Comparación carácter por carácter contra el dominio legítimo
for pos, (a, b) in enumerate(zip(HOST_LEGITIMO, url.netloc)):
    if a != b:
        print(f"Diferencia      : posición {pos} -> real {a!r} (U+{ord(a):04X}) vs falso {b!r} (U+{ord(b):04X})")

ref = url.query.removeprefix("ref=")
print("ref decodificado:", unquote(ref))
```

Ejecutamos el script:

```bash
python3 seguir_cadena.py
```

```text
[salto 1] Ag24 -> https://ch.lat/q7Rz
[salto 2] q7Rz -> https://ch.lat/Tw9k
[salto 3] Tw9k -> https://taIlerdesanta.lat/aguinaldo/confirmar?ref=%72%75...

Host final      : taIlerdesanta.lat
Ruta final      : /aguinaldo/confirmar
Diferencia      : posición 2 -> real 'l' (U+006C) vs falso 'I' (U+0049)
ref decodificado: rumbo=sur; kit=TH{los_enlaces_cortos_tambien_mienten_30}; Pieza 01/24: Santa; -- Los Traviesos
```

Qué hace cada parte del script:

- `csv.DictReader` lee el CSV usando la primera fila como nombres de columna, y el diccionario `tabla` permite buscar cualquier código de forma instantánea y **con distinción de mayúsculas**.
- El bucle `while True` busca el destino del código actual. Si el host del destino es `ch.lat`, el siguiente código es la ruta de esa URL (`url.path.lstrip("/")` elimina la barra inicial) y el ciclo continúa. Cuando el host es otro, se rompe el bucle: es el destino final.
- Usamos `url.netloc` y **no** `url.hostname`, porque este último convierte el host a minúsculas y habría ocultado justo la diferencia que nos interesa.
- El `for` con `zip` compara el host final con el dominio legítimo posición por posición e imprime los puntos de código Unicode de la primera diferencia.
- `unquote` deshace el percent-encoding del parámetro `ref` (lo veremos en detalle más abajo).

---

## Análisis del destino final

### Anatomía de la URL

Descomponemos la URL del último eslabón:

| Componente | Valor |
|---|---|
| Esquema | `https` |
| Host | `taIlerdesanta.lat` |
| Ruta | `/aguinaldo/confirmar` |
| Parámetro | `ref=%72%75%6D%62%6F...` |

La ruta `/aguinaldo/confirmar` está diseñada para convencer a la víctima: promete una «confirmación» del aguinaldo. Comparémosla con una URL legítima del propio taller que aparece en el registro:

```text
https://tallerdesanta.lat/rrhh/aguinaldo-preguntas-frecuentes?ref=sms-oficial
```

El sitio oficial usa el parámetro `ref` como etiqueta de campaña (`sms-oficial`, `boletin-diciembre`). El atacante imitó ese mismo estilo, por lo que un `ref` largo no llamaría demasiado la atención en un vistazo rápido. Probablemente esa fue su intención al esconder ahí su carga.

### El dominio con homóglifo

Mira el host con atención: `taIlerdesanta.lat`. La tercera letra **no es una «l» minúscula**, sino una **«I» mayúscula** (U+0049), mientras que el dominio legítimo es `tallerdesanta.lat`, con dos «l» minúsculas (U+006C). Nuestro script lo confirma en la posición 2:

```text
Diferencia      : posición 2 -> real 'l' (U+006C) vs falso 'I' (U+0049)
```

En muchas tipografías sin serifas (como las que usan los SMS y las aplicaciones de mensajería) la «I» mayúscula y la «l» minúscula son prácticamente idénticas. Dos aclaraciones técnicas:

- Esto **no** es un ataque homógrafo IDN (con letras de otros alfabetos, como una «а» cirílica y su equivalente punycode). Es un truco más simple que usa únicamente caracteres ASCII visualmente parecidos.
- Los nombres de dominio no distinguen mayúsculas de minúsculas. Por eso, al resolverse, `taIlerdesanta.lat` equivale a `tailerdesanta.lat` (con «i» minúscula), un dominio completamente distinto de `tallerdesanta.lat` y que el atacante pudo registrar a su nombre. Los navegadores suelen mostrarlo ya en minúsculas, pero en un SMS o en un correo el texto puede aparecer tal cual y engañar a la vista.

### Cómo detectar al intruso en todo el registro

Una técnica útil para detectar dominios sospechosos es listar los **hosts únicos** del registro y buscar valores atípicos o casi duplicados:

```bash
tail -n +2 chlat_export.csv | cut -d, -f2 | sed -E 's#https?://([^/]+).*#\1#' | sort -u
```

- `tail -n +2` omite la fila de encabezados.
- `cut -d, -f2` extrae la columna `destino`.
- `sed -E 's#https?://([^/]+).*#\1#'` conserva solamente el host: captura todo lo que hay entre `://` y la primera `/`.
- `sort -u` ordena y elimina duplicados.

```text
ch.lat
es.wikipedia.org
taIlerdesanta.lat
tallerdesanta.lat
www.gutenberg.org
www.nasa.gov
www.openstreetmap.org
www.timeanddate.com
www.youtube.com
```

Aparecen **dos dominios casi idénticos**: `tallerdesanta.lat` (el real, con muchas entradas) y `taIlerdesanta.lat` (el falso, con una sola). Esta técnica es muy práctica en análisis de logs de proxies o de acortadores: los dominios casi duplicados merecen siempre una revisión manual.

---

## Decodificación del parámetro `ref`

### Qué es el percent-encoding

El percent-encoding (o URL encoding) está definido en el RFC 3986. Representa un byte como el símbolo `%` seguido de **dos dígitos hexadecimales**. Normalmente solo se codifican los caracteres reservados o no imprimibles (por ejemplo, un espacio se vuelve `%20`), pero aquí **el atacante codificó absolutamente todos los caracteres**, incluso las letras. Es perfectamente válido, y logra dos cosas:

- A simple vista, el valor parece una secuencia opaca de números hexadecimales.
- Una búsqueda de texto simple como `grep "TH{"` sobre el CSV no encuentra nada, porque la cadena `TH{` nunca aparece de forma literal.

### Decodificación paso a paso

Como cada `%XX` es un byte ASCII, podemos traducirlo con la tabla ASCII. Algunos valores que ayudan a orientarse: `%20` es el espacio, `%2D` es `-`, `%2F` es `/`, `%3A` es `:`, `%3B` es `;`, `%3D` es `=`, `%5F` es `_`, `%7B` es `{` y `%7D` es `}`.

| Secuencia codificada | Texto decodificado |
|---|---|
| `%72%75%6D%62%6F` | `rumbo` |
| `%3D` | `=` |
| `%73%75%72` | `sur` |
| `%3B%20` | `; ` |
| `%6B%69%74%3D` | `kit=` |
| `%54%48%7B` | `TH{` |
| `%6C%6F%73` | `los` |
| `%5F` | `_` |
| `%65%6E%6C%61%63%65%73` | `enlaces` |
| `%5F` | `_` |
| `%63%6F%72%74%6F%73` | `cortos` |
| `%5F` | `_` |
| `%74%61%6D%62%69%65%6E` | `tambien` |
| `%5F` | `_` |
| `%6D%69%65%6E%74%65%6E` | `mienten` |
| `%5F` | `_` |
| `%33%30` | `30` |
| `%7D` | `}` |
| `%3B%20` | `; ` |
| `%50%69%65%7A%61%20` | `Pieza ` |
| `%30%31%2F%32%34` | `01/24` |
| `%3A%20` | `: ` |
| `%53%61%6E%74%61` | `Santa` |
| `%3B%20` | `; ` |
| `%2D%2D%20` | `-- ` |
| `%4C%6F%73%20` | `Los ` |
| `%54%72%61%76%69%65%73%6F%73` | `Traviesos` |

En la práctica no es necesario hacerlo a mano: la función `unquote` de Python (ya incluida en nuestro script) hace la conversión completa. Otra alternativa es [CyberChef](https://gchq.github.io/CyberChef/) con la operación **URL Decode**.

El texto completo es:

```text
rumbo=sur; kit=TH{los_enlaces_cortos_tambien_mienten_30}; Pieza 01/24: Santa; -- Los Traviesos
```

Es decir, un pequeño «paquete» de cuatro datos separados por `;`:

1. `rumbo=sur`: una pista adicional (quizás útil más adelante en la búsqueda de Santa).
2. `kit=TH{...}`: **la maleta del atacante**, que contiene la flag.
3. `Pieza 01/24: Santa`: la pieza del rompecabezas final.
4. `-- Los Traviesos`: una firma, probablemente el nombre del grupo detrás de la campaña.

### Extracción automática de la flag

Si en otro reto el texto decodificado fuera más largo, podemos extraer la flag con una expresión regular:

```bash
python3 seguir_cadena.py | grep -oE 'TH\{[^}]+\}'
```

- `-o` imprime solo la parte que coincide, no la línea completa.
- `-E` activa las expresiones regulares extendidas.
- `TH\{` busca el texto literal `TH{` (las llaves se escapan porque tienen significado especial en las expresiones regulares).
- `[^}]+` captura uno o más caracteres que **no** sean `}`, es decir, todo el contenido hasta la llave de cierre.
- `\}` cierra con la llave final.

```text
TH{los_enlaces_cortos_tambien_mienten_30}
```

---

## 🏁 Flag y pieza

```text
TH{los_enlaces_cortos_tambien_mienten_30}
```

🧩 **Pieza 01/24:** `Santa`

> 💡 **Tip:** Guarda la pieza y el resto de datos del `ref` (`rumbo=sur` y la firma `Los Traviesos`). El propio reto avisa de que el 24 de diciembre se necesitarán todas las piezas para el rompecabezas final, y las pistas laterales pueden servir en los retos siguientes.
{: .prompt-tip }

---

## Respuestas a las preguntas de Chispa

**¿A dónde lleva de verdad el enlace del SMS?**
A `hxxps://taIlerdesanta[.]lat/aguinaldo/confirmar`, un dominio que imita a `tallerdesanta.lat` cambiando una «l» minúscula por una «I» mayúscula. El camino es `ch.lat/Ag24` → `ch.lat/q7Rz` → `ch.lat/Tw9k` → dominio falso.

**¿Qué se llevaba en la maleta quien lo armó?**
El parámetro `ref` de la última URL, codificado con percent-encoding, contiene el campo `kit`: `TH{los_enlaces_cortos_tambien_mienten_30}`.

---

## Línea de tiempo del incidente

Todas las horas corresponden al desfase `-06:00` de los archivos.

| Hora | Evento |
|---|---|
| 2026-12-01 19:35:07 | Se crea `Tw9k`, el destino final con el dominio falso. |
| 2026-12-01 19:38:07 | Se crea `q7Rz`, que apunta a `Tw9k`. |
| 2026-12-01 19:41:07 | Se crea `Ag24`, que apunta a `q7Rz`; es el enlace que irá en el SMS. |
| 2026-12-01 19:52 | Llega el SMS fraudulento de `TALLER-PAGOS`. |
| 2026-12-01 20:05 | Un compañero de Bodega pregunta por qué recibió el aviso. |
| 2026-12-01 21:10 | `TALLER-INFO` recuerda que RR. HH. nunca pide confirmar pagos por SMS. |

---

## Indicadores de compromiso (IoC)

Por seguridad, los indicadores se presentan «defanged» (con la forma `hxxps` y los puntos entre corchetes), para evitar clics accidentales.

| Tipo | Valor | Comentario |
|---|---|---|
| Remitente SMS | `TALLER-PAGOS` | Suplanta al departamento de pagos. |
| Enlace corto | `ch[.]lat/Ag24` | Primer eslabón, el que llega a la víctima. |
| Enlace intermedio | `ch[.]lat/q7Rz` | Segundo eslabón. |
| Enlace intermedio | `ch[.]lat/Tw9k` | Tercer eslabón; apunta al sitio falso. |
| Dominio | `taIlerdesanta[.]lat` | Homógrafo de `tallerdesanta.lat` («I» mayúscula en lugar de «l»). |
| URL final | `hxxps://taIlerdesanta[.]lat/aguinaldo/confirmar` | Página de «confirmación» de aguinaldo. |
| Firma | `Los Traviesos` | Incluida en el parámetro `ref`. |

---

## Recomendaciones defensivas

- **Desconfiar de los enlaces cortos** que llegan por SMS, sobre todo si piden confirmar datos o pagos. Un servicio legítimo suele usar su dominio completo, como hace `TALLER-INFO` con el menú del comedor.
- **Resolver el destino de forma segura** antes de abrir un enlace: con el registro del acortador (como en este reto), con servicios de expansión de URLs o con un entorno aislado. Nunca desde el dispositivo personal.
- **Revisar el dominio carácter por carácter**, o mejor aún, escribirlo manualmente en el navegador en lugar de seguir el enlace. Cuidado con la «I» mayúscula, la «l» minúscula, el «1» y la «O» frente al «0».
- **Analizar los dominios de un registro con `sort -u`** y buscar casi duplicados es una técnica rápida de detección en análisis de logs.
- **Confirmar por un canal oficial** cualquier aviso sobre pagos, como hizo la organización con su comunicado de las 21:10.
- **Para equipos de seguridad:** monitorear dominios parecidos al propio (typosquatting) y registrar los más evidentes de forma preventiva.

---

## Conclusión y Aprendizajes

«Tu aguinaldo está retenido» es un reto de dificultad muy baja, pero condensa varios conceptos que se repiten en incidentes reales de phishing, y por eso vale la pena detenerse en cada uno:

1. **Los enlaces cortos ocultan, y las cadenas ocultan más.** Encadenar tres acortadores dificulta la revisión manual y, en entornos reales, también puede dificultar el trabajo de los filtros automáticos. Aprender a seguir una cadena paso a paso, ya sea con `awk` o con un script, es una habilidad básica de análisis de URLs.
2. **El detalle importa: mayúsculas y minúsculas.** Los códigos `AG24`, `ag24`, `Ag24` y `Ag42` pertenecían al mismo «universo visual» pero llevaban a destinos totalmente distintos. Usar `grep -i` ayuda a descubrir los señuelos, y una comparación exacta (como la de `awk` o un diccionario de Python) es necesaria para resolver el enlace correcto.
3. **Los homóglifos ASCII son baratos y eficaces.** Cambiar una «l» por una «I» no requiere alfabetos extranjeros ni punycode, y aun así engaña a la vista en cuanto la tipografía las hace casi idénticas. Compararlas por punto de código Unicode (`U+006C` frente a `U+0049`) es un método objetivo para confirmarlo, y es un ejemplo del porqué de usar `url.netloc` en lugar de `url.hostname`, que habría normalizado el host y ocultado la pista.
4. **El percent-encoding no es cifrado.** Codificar todos los caracteres no protege nada: solo evita búsquedas literales y desalienta la lectura casual. Cualquier decodificador (`unquote`, CyberChef) lo revierte al instante. Saber distinguir entre *codificar*, *ofuscar* y *cifrar* es un concepto fundamental en CTF y en análisis de malware.
5. **Los parámetros de URL son un canal de datos.** El atacante aprovechó que el sitio legítimo ya usaba `ref` como etiqueta de campaña para esconder ahí su carga. Los campos de seguimiento (`ref`, `utm_*`) merecen una mirada rápida al analizar URLs sospechosas.
6. **Los logs cuentan una historia.** Las marcas de tiempo mostraron que la cadena se construyó de atrás hacia adelante y que el SMS salió minutos después, y el listado de hosts únicos delató el dominio falso. Correlacionar el contenido de los mensajes con el registro del acortador es un ejercicio típico de respuesta a incidentes.
7. **La metodología pesa más que la dificultad.** Leer los dos archivos, formular las preguntas (¿a dónde lleva?, ¿qué hay en la maleta?), aislar el enlace, seguirlo, decodificar y automatizar el proceso es un flujo reutilizable en retos más complejos.

El valor técnico del reto está en que reproduce, a pequeña escala, el trabajo real de un analista de phishing: partir de un mensaje y de un registro de infraestructura para reconstruir la cadena de ataque, extraer indicadores de compromiso y recomendar medidas. Con la flag `TH{los_enlaces_cortos_tambien_mienten_30}` y la **Pieza 01/24** en el bolsillo, queda la primera pista en el camino para encontrar a Santa. 🎅
