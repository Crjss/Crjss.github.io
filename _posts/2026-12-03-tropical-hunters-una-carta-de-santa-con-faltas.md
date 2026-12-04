---
title: "Una carta de santa... con faltas"
date: 2026-12-03 12:00:00 -0400
description: "Análisis forense de un correo de phishing que suplanta a Santa Claus: se detecta el dominio parecido (typosquatting con I mayúscula), se traza el origen real del mensaje y se extrae del adjunto HTML en base64 un comentario oculto con la flag."
categories: [Tropical Hunters, CTF de Adviento 2026]
tags: [forensics, phishing, email-analysis, email-headers, typosquatting, mime, base64, muy-facil]
---

> 📌 **Ficha Técnica**
> - **Plataforma:** Tropical Hunters
> - **Evento/Sala/Reto:** CTF de Adviento de Navidad 2026 - "Una carta de santa... con faltas"
> - **Dificultad:** Fácil (etiquetado como "Muy fácil" por la plataforma)
> - **Categoría:** Forensics
> - **Técnicas Clave:** Análisis de cabeceras de correo (`Received`, `Authentication-Results`), detección de typosquatting con homógrafos visuales, estructura MIME multipart, decodificación de base64, inspección de comentarios HTML ocultos
{: .prompt-info }

---

## Contexto del reto

El enunciado nos pone en el papel de un analista del taller de Santa. Anoche, justo después de que Papá Noel desapareció, todos los elfos recibieron una carta "de Santa" que pedía reiniciar las claves antes de la medianoche. Chispa sospecha que el mensaje es falso: Santa jamás escribiría con tantas faltas de ortografía y, además, ni siquiera sabe dónde se guardan las claves. Varios elfos ya abrieron el adjunto, así que nuestra tarea es revisar el correo completo, de punta a punta, y responder tres preguntas:

1. ¿Quién lo mandó realmente?
2. ¿Desde dónde salió?
3. ¿Qué dejaron escondido los autores?

El único archivo entregado es `correo_santa.eml`. Además de la flag, el reto otorga la **Pieza 02/24** del rompecabezas final del 24 de diciembre.

> 💡 **Tip:** Cuando un reto de forensics de correo dice "de punta a punta", casi siempre significa que hay que revisar tres capas: las **cabeceras** (quién y desde dónde), el **cuerpo** (cómo intenta engañar) y los **adjuntos** (qué contiene realmente).
{: .prompt-tip }

---

## Reconocimiento inicial del archivo

Antes de leer el contenido conviene saber qué tipo de archivo tenemos. Un `.eml` es un mensaje de correo electrónico guardado como texto plano siguiendo el formato de internet (RFC 5322 para las cabeceras y RFC 2045 en adelante para MIME).

```bash
file correo_santa.eml
```

Salida:

```text
correo_santa.eml: SMTP mail, Unicode text, UTF-8 text, with CRLF line terminators
```

Qué se deduce de esta salida:

- `SMTP mail`: `file` reconoce la estructura de un mensaje de correo.
- `UTF-8 text`: es texto legible, por lo que podemos usar `cat`, `grep` o `less` sin problema.
- `with CRLF line terminators`: las líneas terminan en `\r\n`, como exige el protocolo SMTP. Este detalle es **importante** más adelante, porque los retornos de carro (`\r`) pueden romper herramientas como `awk` o `sed` si no los eliminamos.

Luego lo leemos completo:

```bash
cat correo_santa.eml
```

El mensaje se divide en tres zonas claras:

| Zona | Contenido |
|------|-----------|
| Cabeceras | `Return-Path`, `Received`, `Authentication-Results`, `From`, `To`, `Subject`, `Date`, `Message-ID`, `X-Mailer`, `Content-Type` |
| Parte 1 (`text/plain`) | El texto de la carta |
| Parte 2 (`text/html`) | El adjunto `Reinicio_Clave.html` codificado en base64 |

---

## Análisis de las cabeceras

### Remitente aparente: `From`, `Return-Path` y `Reply-To`

```text
Return-Path: <santa@taIlerdesanta.lat>
From: "Santa Claus" <santa@taIlerdesanta.lat>
Reply-To: santa@taIlerdesanta.lat
```

- `From` es lo que el cliente de correo muestra al usuario. Es el campo más fácil de falsificar o de maquillar.
- `Return-Path` es la dirección a la que rebotan los errores de entrega. Se asigna al momento de la entrega final y refleja el remitente del sobre (*envelope sender*).
- `Reply-To` indica a dónde irán las respuestas. Aquí coincide con `From`, de modo que cualquier respuesta de un elfo llegaría a la infraestructura del atacante.

A simple vista parece el dominio correcto, pero no lo es.

### El truco del dominio: la "I" mayúscula

Comparemos el dominio legítimo con el que aparece en el remitente:

```text
Legítimo:   tallerdesanta.lat   (t - a - l - l - e - r ...)
Del correo: taIlerdesanta.lat   (t - a - I - l - e - r ...)
```

En muchas tipografías sans-serif, la **"I" mayúscula** (i latina mayúscula) y la **"l" minúscula** (ele) son prácticamente indistinguibles. Para comprobarlo sin depender de la vista, imprimimos los códigos de cada carácter:

```bash
python3 -c "
print([hex(ord(c)) for c in 'taIl'])
print([hex(ord(c)) for c in 'tall'])
"
```

Salida:

```text
['0x74', '0x61', '0x49', '0x6c']
['0x74', '0x61', '0x6c', '0x6c']
```

El tercer carácter es `0x49` ("I" mayúscula) en el dominio falso y `0x6c` ("l" minúscula) en el legítimo. Se trata de un homógrafo **puramente visual** dentro de ASCII, no de un homoglifo Unicode, así que ni siquiera hace falta *punycode* para explicarlo.

Para ver todas las apariciones del dominio falso en el archivo:

```bash
grep -n "taIlerdesanta" correo_santa.eml
```

Aparece en siete líneas: `Return-Path`, el primer `Received`, las dos líneas de `Authentication-Results`, `From`, `Reply-To` y `Message-ID`. En cambio, el dominio legítimo (`tallerdesanta.lat`) solo aparece en las cabeceras que agregó la infraestructura **receptora** (`Delivered-To`, `To` y el nombre de los servidores internos `mx1` y `buzon`).

> 💡 **Tip:** Los nombres de dominio no distinguen entre mayúsculas y minúsculas. En la práctica, `taIlerdesanta.lat` se resuelve como `tailerdesanta.lat` (con una "i" minúscula). El engaño funciona porque, en el campo `From` y en el texto del correo, la "I" mayúscula se ve igual que una "l". Por eso conviene leer siempre el dominio en una fuente monoespaciada o inspeccionar los bytes.
{: .prompt-tip }

### Trazado del recorrido: las cabeceras `Received`

Cada servidor que maneja el mensaje **agrega** una cabecera `Received` en la parte superior. Por eso se leen **de abajo hacia arriba**: la más baja es la más cercana al origen.

```text
Received: from mx1.tallerdesanta.lat (mx1.tallerdesanta.lat [10.12.24.25])
	by buzon.tallerdesanta.lat with LMTP; Tue, 01 Dec 2026 21:14:11 -0600
Received: from correo.taIlerdesanta.lat (unknown [198.51.100.24])
	by mx1.tallerdesanta.lat (Postfix) with ESMTP id 7C1D24A0B1
	for <elfos@tallerdesanta.lat>; Tue, 01 Dec 2026 21:14:10 -0600
```

Recorrido real, en orden cronológico:

| Salto | Origen | Destino | Hora | Protocolo |
|-------|--------|---------|------|-----------|
| 1 | `correo.taIlerdesanta.lat` (`198.51.100.24`) | `mx1.tallerdesanta.lat` | 21:14:10 | ESMTP (Postfix, id `7C1D24A0B1`) |
| 2 | `mx1.tallerdesanta.lat` (`10.12.24.25`) | `buzon.tallerdesanta.lat` | 21:14:11 | LMTP |

Qué se deduce:

- **Origen real:** el mensaje no nació dentro del taller. Entró desde un servidor externo, `correo.taIlerdesanta.lat`, con la IP pública **`198.51.100.24`**.
- **`unknown`:** el paréntesis `(unknown [198.51.100.24])` indica que el servidor receptor no pudo asociar la IP con un nombre mediante resolución inversa (registro PTR), o que el nombre no coincidía. Es una señal habitual de infraestructura improvisada.
- **`10.12.24.25`:** pertenece a un rango privado (RFC 1918), lo que confirma que `mx1` es el servidor interno legítimo que simplemente recibió el correo y lo reenvió al buzón.
- **Coherencia temporal:** `Date` (21:14:09), primer salto (21:14:10) y entrega final (21:14:11) avanzan de forma consecutiva, sin saltos extraños que sugieran manipulación del reloj.
- **Postfix `id 7C1D24A0B1`:** identificador de cola que asignó el servidor del taller. Es útil para correlacionar el mensaje con los registros (*logs*) del servidor en una investigación real.

> ℹ️ **Nota:** La IP `198.51.100.24` pertenece al bloque `198.51.100.0/24`, reservado para documentación y ejemplos (RFC 5737, "TEST-NET-2"). En un incidente real sería una IP enrutable que habría que investigar con herramientas como `whois`, AbuseIPDB o Shodan; aquí es un recurso del escenario del CTF.
{: .prompt-info }

### Autenticación del correo: SPF, DKIM y DMARC

```text
Authentication-Results: mx1.tallerdesanta.lat;
	spf=pass smtp.mailfrom=taIlerdesanta.lat;
	dkim=none;
	dmarc=none header.from=taIlerdesanta.lat
```

Esta cabecera la agrega el servidor **receptor** y resume las verificaciones que hizo:

| Mecanismo | Resultado | Interpretación |
|-----------|-----------|----------------|
| SPF | `pass` | El servidor `198.51.100.24` está autorizado a enviar correo para `taIlerdesanta.lat`. |
| DKIM | `none` | El mensaje no lleva firma digital. |
| DMARC | `none` | No hay política DMARC publicada para el dominio del remitente. |

La parte más engañosa es el `spf=pass`. Un usuario poco experto podría pensar "pasó SPF, entonces es legítimo". Pero SPF solo comprueba que la IP esté autorizada por el dominio **que aparece en `smtp.mailfrom`**, y ese dominio es justamente el del atacante. El atacante controla el DNS de su dominio parecido y simplemente se autorizó a sí mismo.

Conclusiones:

- Las verificaciones no fallaron porque el atacante **no suplantó** el dominio real (`tallerdesanta.lat`), sino que registró uno **distinto pero parecido**. Ninguna política DMARC del dominio legítimo podía protegerlo.
- La ausencia de DKIM y de DMARC es coherente con un dominio improvisado, creado solo para esta campaña.

> ⚠️ **Advertencia:** `spf=pass` **no** significa "correo confiable". Solo indica que el servidor emisor está autorizado por el dominio que él mismo declaró. La defensa real contra dominios parecidos es la revisión del dominio y filtros específicos de *lookalike domains*.
{: .prompt-warning }

### Otras cabeceras de interés

```text
Subject: =?UTF-8?Q?URGENTE:_reinicia_tu_contrase=C3=B1a_antes_de_medianoche?=
Message-ID: <20261201211409.2412@correo.taIlerdesanta.lat>
X-Mailer: Trineo Mail 0.9
```

- **`Subject` codificado (RFC 2047):** el formato `=?UTF-8?Q?...?=` indica codificación UTF-8 en modo *Quoted-Printable*. Cada `=C3=B1` representa los bytes de la letra "ñ", y los guiones bajos `_` equivalen a espacios. Podemos decodificarlo así:

```bash
python3 -c "
from email.header import decode_header, make_header
s = '=?UTF-8?Q?URGENTE:_reinicia_tu_contrase=C3=B1a_antes_de_medianoche?='
print(make_header(decode_header(s)))
"
```

Salida:

```text
URGENTE: reinicia tu contraseña antes de medianoche
```

- **`Message-ID`:** el dominio después de la `@` vuelve a ser `correo.taIlerdesanta.lat`. Este campo lo genera el servidor emisor, así que confirma de nuevo que el mensaje se originó en la infraestructura del atacante.
- **`X-Mailer: Trineo Mail 0.9`:** es un cliente ficticio y no corresponde a ningún software de correo conocido. Es útil como indicador de compromiso (IOC) para buscar otros mensajes de la misma campaña.

---

## Análisis del cuerpo del mensaje

El texto de la carta contiene varias señales clásicas de **ingeniería social**:

| Señal | Evidencia en el correo |
|-------|------------------------|
| Urgencia | "URGENTE", "antes de la medianoche", "hoy mismo" |
| Amenaza | "perderán el acceso a la lista y a los turnos de envoltura" |
| Autoridad | Se hace pasar por el jefe del taller (Santa Claus) |
| Secretismo | "no tenés que avisarle a nadie", para evitar que la víctima verifique con otra persona |
| Adjunto que pide credenciales | `Reinicio_Clave.html` solicita usuario, clave actual y clave nueva |
| Errores de redacción | "escrivo" (escribo), "segurida" (seguridad), "travajo" (trabajo), "detecto" (detectó), "perderan" (perderán) y falta de tildes en "Abri" y "escribi" |

Dos observaciones técnicas adicionales:

- Un portal legítimo no pide la **clave actual por correo** a través de un archivo HTML adjunto. Los restablecimientos serios se hacen con un enlace de un solo uso hacia el dominio oficial.
- Los adjuntos `.html` son un vehículo muy usado en phishing, porque se ejecutan localmente en el navegador, no dependen de un sitio web alojado (que podría ser dado de baja) y evaden muchos filtros de enlaces.

---

## Extracción y análisis del adjunto

### Estructura MIME

La cabecera `Content-Type` principal declara un mensaje `multipart/mixed` con un delimitador (*boundary*):

```text
Content-Type: multipart/mixed; boundary="----=_Parte_2412_0101.1764645249"
```

Cada parte del mensaje comienza con una línea formada por dos guiones (`--`) seguidos del valor del *boundary*, y el mensaje termina con ese mismo delimitador seguido de `--`. La segunda parte es la que nos interesa:

```text
Content-Type: text/html; charset="utf-8"; name="Reinicio_Clave.html"
Content-Transfer-Encoding: base64
Content-Disposition: attachment; filename="Reinicio_Clave.html"
```

- `Content-Transfer-Encoding: base64`: el contenido del archivo está codificado para poder viajar por SMTP, que históricamente solo admitía texto ASCII.
- `Content-Disposition: attachment`: indica que el cliente de correo debe tratarlo como un archivo adjunto.

### Método 1: extracción manual con `awk` y `base64`

Como el archivo usa finales de línea CRLF, primero eliminamos los retornos de carro con `tr`. Luego `awk` localiza la línea `Content-Disposition` del adjunto, salta la línea en blanco que separa cabeceras de contenido e imprime todo hasta el siguiente delimitador:

```bash
tr -d '\r' < correo_santa.eml \
  | awk '/filename="Reinicio_Clave.html"/{f=1;next}
         f && /^$/ {g=1;next}
         g && /^------=_Parte/ {exit}
         g {print}' \
  | base64 -d > Reinicio_Clave.html
```

Qué hace cada parte:

| Elemento | Función |
|----------|---------|
| `tr -d '\r'` | Elimina los retornos de carro para que las expresiones regulares de `awk` funcionen. |
| `/filename="Reinicio_Clave.html"/{f=1;next}` | Activa la bandera `f` al encontrar la cabecera del adjunto y pasa a la siguiente línea. |
| `f && /^$/ {g=1;next}` | La primera línea vacía después de las cabeceras marca el inicio del contenido base64. |
| `g && /^------=_Parte/ {exit}` | Termina al llegar al siguiente delimitador MIME. |
| `g {print}` | Imprime las líneas del bloque base64. |
| `base64 -d` | Decodifica el contenido. |

> ⚠️ **Advertencia:** Si omites el `tr -d '\r'`, el patrón con `filename="..."` no coincidirá, porque la línea realmente termina en `"\r`. El resultado será un archivo vacío sin ningún mensaje de error, una trampa muy común al trabajar con archivos `.eml`.
{: .prompt-warning }

Comprobamos el resultado:

```bash
file Reinicio_Clave.html
```

```text
Reinicio_Clave.html: HTML document, Unicode text, UTF-8 text
```

### Método 2: extracción con Python

La librería estándar `email` entiende MIME y decodifica automáticamente el base64:

```python
import email
from email import policy

with open("correo_santa.eml", "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)

for parte in msg.iter_attachments():
    print("Archivo:", parte.get_filename())
    print(parte.get_content())
```

- `policy.default` activa la API moderna, que devuelve texto ya decodificado.
- `iter_attachments()` recorre únicamente las partes que son adjuntos.
- `get_content()` aplica la decodificación indicada en `Content-Transfer-Encoding`.

### Contenido del HTML decodificado

```html
<!DOCTYPE html>
<html lang="es">
<head>
<meta charset="utf-8">
<title>Reinicio de clave - Taller de Santa</title>
<style>
  body { font-family: Georgia, serif; background: #fdf6e3; color: #333; }
  .caja { max-width: 420px; margin: 60px auto; padding: 24px; border: 3px solid #b22222; border-radius: 10px; background: #fff; }
  ...
</style>
</head>
<body>
<div class="caja">
  <h1>Taller de Santa &mdash; Reinicio de clave</h1>
  <p>Por favor ingresa tu usuario del taller y tu clave actual para
  reiniciarla antes de la medianoche.</p>
  <form>
    <label>Usuario del taller <input type="text" name="usuario"></label>
    <label>Clave actual <input type="password" name="clave"></label>
    <label>Nueva clave <input type="password" name="nueva"></label>
    <p><button type="button">Reiniciar</button></p>
  </form>
  <p class="firma">Departamento de Sistemas del Polo Norte</p>
</div>
<!--
  nota interna (no borrar):
  lote de diciembre listo, mandar las claves al jefe.
  kit: TH{santa_no_escribe_con_i_mayuscula_46}
  Pieza 02/24: regresó
  -- Los Traviesos ^^
-->
</body>
</html>
```

Análisis del código:

1. **La página es un formulario de captura de credenciales.** Imita un portal interno con estilos simples (fondo crema, borde rojo navideño) y pide tres datos: usuario, clave actual y clave nueva. Pedir la clave **actual** es la señal más clara de que el objetivo es robarla.
2. **El `<form>` no tiene atributo `action`** y el botón es de tipo `button` (no `submit`). En esta versión simplificada del reto no se ve a dónde se enviarían los datos; en un ataque real habría un `action` apuntando a un servidor del atacante o un script en JavaScript que enviara los valores mediante `fetch`.
3. **El comentario final** (`<!-- ... -->`) es invisible en el navegador, pero está presente en el código fuente. Ahí los autores dejaron su "nota interna" y su firma.

---

## Hallazgo: flag y pieza

El comentario oculto responde la última pregunta del enunciado ("qué dejaron escondido los autores"):

- **Firma de los autores:** `Los Traviesos`
- **Flag:** `TH{santa_no_escribe_con_i_mayuscula_46}`
- **Pieza 02/24:** `regresó`

Para comprobarlo rápidamente sobre el archivo ya extraído:

```bash
grep -n "TH{" Reinicio_Clave.html
```

```text
31:  kit: TH{santa_no_escribe_con_i_mayuscula_46}
```

La flag resume el truco central del reto: el dominio falso se logra con una letra "I" mayúscula que parece una "l" minúscula.

> 🏁 **Flag:** `TH{santa_no_escribe_con_i_mayuscula_46}`
{: .prompt-tip }

---

## Respuestas a las preguntas del enunciado

| Pregunta | Respuesta |
|----------|-----------|
| ¿Quién lo mandó de verdad? | Los Traviesos, mediante el dominio parecido `taIlerdesanta.lat`. |
| ¿Desde dónde salió? | Del servidor `correo.taIlerdesanta.lat`, con IP `198.51.100.24`, ajeno al taller. |
| ¿Qué dejaron escondido? | Un comentario HTML en el adjunto, con la flag, la Pieza 02/24 y su firma. |

---

## Indicadores de compromiso (IOC)

Resumen de los artefactos que un equipo de seguridad bloquearía o buscaría en otros correos:

| Tipo | Valor |
|------|-------|
| Dominio | `taIlerdesanta.lat` (se resuelve como `tailerdesanta.lat`) |
| Servidor emisor | `correo.taIlerdesanta.lat` |
| Dirección IP | `198.51.100.24` |
| Remitente | `santa@taIlerdesanta.lat` |
| Cliente de correo | `Trineo Mail 0.9` |
| Adjunto | `Reinicio_Clave.html` |
| Asunto | `URGENTE: reinicia tu contraseña antes de medianoche` |
| Firma de los autores | `Los Traviesos` |

---

## Automatización: script de análisis

Para no repetir el proceso a mano en cada correo sospechoso, este script resume los pasos anteriores:

```python
#!/usr/bin/env python3
"""Análisis rápido de un correo sospechoso (.eml)."""
import email
import re
import sys
from email import policy

DOMINIO_LEGITIMO = "tallerdesanta.lat"

with open(sys.argv[1], "rb") as f:
    msg = email.message_from_binary_file(f, policy=policy.default)

print("Asunto:", msg["Subject"])

# 1. Comparación de dominios del remitente
for campo in ("From", "Return-Path", "Reply-To"):
    m = re.search(r"@([\w.\-]+)", str(msg[campo]))
    if m:
        dominio = m.group(1)
        estado = "OK" if dominio == DOMINIO_LEGITIMO else "SOSPECHOSO"
        print(f"{campo}: {dominio} -> {estado}")

# 2. Recorrido del mensaje (de abajo hacia arriba)
print("\nRecorrido (origen -> destino):")
for i, salto in enumerate(reversed(msg.get_all("Received", [])), 1):
    print(f"  {i}. {' '.join(salto.split())}")

# 3. Resultados de autenticación
print("\nAutenticación:", " ".join(str(msg["Authentication-Results"]).split()))

# 4. Adjuntos: comentarios ocultos y posibles flags
for parte in msg.iter_attachments():
    contenido = parte.get_content()
    print(f"\nAdjunto: {parte.get_filename()}")
    for c in re.findall(r"<!--(.*?)-->", contenido, re.S):
        print("Comentario oculto:", c.strip())
    print("Flags:", re.findall(r"TH\{[^}]+\}", contenido))
```

Uso:

```bash
python3 analiza_eml.py correo_santa.eml
```

---

## Cómo prevenir este tipo de ataque

- **Verificar el dominio carácter por carácter**, idealmente en una fuente monoespaciada, antes de confiar en un remitente.
- **Desconfiar de la urgencia y del secretismo.** Una petición que presiona y prohíbe consultar a otros es una señal de alerta.
- **No abrir adjuntos `.html`** que lleguen por correo y pidan credenciales.
- **Restablecer claves solo desde el portal oficial**, escribiendo la dirección manualmente o usando un marcador confiable.
- **A nivel de organización:** registrar dominios parecidos de forma preventiva, bloquear dominios recién creados o con parecido sospechoso, publicar SPF, DKIM y DMARC (con política `reject` o `quarantine`) en el dominio legítimo y activar la autenticación multifactor, de modo que una clave robada no sea suficiente.

---

## Conclusión y Aprendizajes

Aunque el reto está clasificado como "Muy fácil", resume en un solo archivo el flujo completo de un análisis forense de correo electrónico:

1. **Las cabeceras cuentan la historia real.** El campo `From` muestra lo que el atacante quiere que veamos, pero `Received`, `Message-ID` y `Authentication-Results` revelan el origen verdadero del mensaje: un servidor externo con un dominio que imita al legítimo.
2. **`spf=pass` no equivale a confianza.** Aprendimos que SPF valida la relación entre una IP y el dominio *declarado*; si el atacante controla ese dominio, puede autorizarse a sí mismo. La verdadera señal de alarma fue la ausencia de DKIM y DMARC, junto con el dominio que difiere en una sola letra.
3. **El homógrafo visual es muy eficaz.** La confusión entre "I" mayúscula y "l" minúscula demuestra que la inspección visual es insuficiente; hay que comparar los bytes o usar fuentes que distingan ambos caracteres.
4. **MIME y base64 no ocultan nada.** Entender la estructura `multipart/mixed` (cabeceras, delimitadores, línea en blanco, cuerpo) permite extraer cualquier adjunto con herramientas básicas de línea de comandos o con unas pocas líneas de Python.
5. **El código fuente oculta más que la pantalla.** Los comentarios HTML son invisibles para la víctima, pero visibles para el analista; revisar siempre el código completo de cualquier adjunto sospechoso es una buena práctica.
6. **Los detalles técnicos importan.** El problema de los finales de línea CRLF muestra que un `awk` que falla en silencio puede hacernos creer que el archivo está vacío; conviene verificar siempre el resultado de cada paso (`file`, `wc`, `grep`).

El valor técnico del reto está en que une teoría de correo electrónico (SMTP, SPF, DKIM, DMARC, MIME) con práctica de línea de comandos, y deja una lección sencilla pero crucial para cualquier usuario: **antes de confiar en un correo, verifica de verdad quién lo envió y desde dónde**. Con esto queda resuelta la Pieza 02/24; nos vemos en el siguiente reto. 🎄
