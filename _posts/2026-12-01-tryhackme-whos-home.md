---
title: "Who's Home?"
date: 2026-12-01 12:00:00 -0400
description: "Análisis de cuentas de usuario y registros de eventos en una estación de trabajo Windows (ElfOS) para detectar una cuenta administradora maliciosa que accedió de forma remota durante la madrugada. El vector principal es el abuso de credenciales débiles."
categories: [TryHackMe, Advent of Cyber 2026]
tags: [windows, event-viewer, event-id-4720, event-id-4624, cuentas-de-usuario, blue-team, soc, facil]
---

> 📌 **Ficha Técnica**
> - **Plataforma:** TryHackMe
> - **Evento/Sala/Reto:** Advent of Cyber 2026 - "Who's Home?" (reto del 1 de diciembre)
> - **Dificultad:** Fácil
> - **Categoría:** Forensics / Blue Team (análisis de cuentas y registros de Windows)
> - **Técnicas Clave:** Auditoría de usuarios y grupos locales, revisión de miembros del grupo Administrators, filtrado de Event ID 4720 (creación de cuentas) y 4624 (inicios de sesión exitosos), análisis del tipo de inicio de sesión, correlación con fuentes internas (tablón de anuncios) y deshabilitación de la cuenta maliciosa
{: .prompt-info }

---

## Introducción

En este reto de **Advent of Cyber 2026** asumimos el rol de **McSkidy**, la responsable del SOC (Security Operations Centre) de Wareville. El pueblo está vacío, pero desde su SOC detecta actividad que no debería existir: alguien más está "en casa". Nuestra misión es averiguar **quién está activo** analizando las **cuentas de usuario** de la estación de trabajo.

La sala se divide en tareas teóricas y una práctica. Las teóricas cubren los conceptos necesarios; la práctica (Task 6, *The uninvited guest*) nos entrega una máquina virtual en el navegador con el sistema operativo **ElfOS**, que se comporta igual que Windows y utiliza los mismos Event IDs.

### Objetivos de aprendizaje

- Comprender qué hace un sistema operativo y por qué registra cuentas de usuario.
- Diferenciar cuentas estándar de cuentas administradoras, y entender el papel de los grupos y de las cuentas integradas.
- Usar **Local Users and Groups** y **Event Viewer** para revisar cuentas, creaciones de cuentas e inicios de sesión.
- Identificar una cuenta sospechosa y deshabilitarla.

---

## Conceptos previos (Tasks 4 y 5)

Antes de pasar a la práctica conviene fijar la teoría, porque cada concepto se usa más adelante en la investigación.

### Task 4: Setting the scene

El sistema operativo (OS) es el software que se sitúa entre el usuario y el hardware. El hardware por sí solo no sabe qué hacer; el sistema operativo es quien le dice qué hacer cada vez que abrimos una aplicación o guardamos un archivo. Además, mantiene la lista de personas autorizadas a usar el equipo, verifica quién eres al iniciar sesión y controla a qué puedes acceder.

| Pregunta | Respuesta |
|---|---|
| ¿Qué le dice al hardware lo que tiene que hacer? | `Operating System` |

### Task 5: Key to the workshop

Una **cuenta de usuario** es el "carné de identidad" de una persona en el equipo: se compone de un nombre de usuario (quién eres) y una contraseña (la prueba de que realmente eres tú). Cada cuenta tiene sus propios archivos, ajustes y escritorio.

Un punto clave desde el punto de vista defensivo: **las cuentas no desaparecen cuando las personas se van**. Aunque Wareville esté vacío, todas las cuentas de los residentes siguen existiendo y cualquiera podría ser usada por alguien que no debería.

En Windows existen dos tipos principales de cuenta:

- **Usuarios estándar:** pueden usar aplicaciones y gestionar sus propios archivos, pero no pueden cambiar la configuración del equipo. Pertenecen al grupo `Users`.
- **Administradores:** tienen "la llave maestra". Pueden instalar software, cambiar configuraciones y crear, modificar o deshabilitar otras cuentas. Pertenecen al grupo `Administrators`.

Además, Windows incluye cuentas integradas como **Administrator** (pensada para configuración y recuperación) y **Guest** (para visitantes ocasionales). Ambas suelen estar sin uso o deshabilitadas, por lo que si de pronto una de ellas muestra actividad, merece una revisión inmediata.

Las dos herramientas principales para auditar cuentas son:

- **Local Users and Groups:** muestra todas las cuentas de la máquina, con sus propiedades (pestaña *General*, que incluye la casilla *Account is disabled*, y pestaña *Member Of*, que muestra los grupos).
- **Event Viewer:** es el "diario" de la máquina. Cada evento tiene un **Event ID**. Los dos relevantes para este reto son:

| Event ID | Significado |
|---|---|
| `4720` | Se creó una cuenta de usuario |
| `4624` | Una cuenta inició sesión correctamente |

| Pregunta | Respuesta |
|---|---|
| ¿Qué grupo otorga control total sobre una máquina Windows? | `Administrators` |
| ¿Qué herramienta muestra un registro de eventos en Windows? | `Event Viewer` |
| ¿Qué Event ID indica un inicio de sesión exitoso? | `4624` |

---

## Task 6: The uninvited guest

La práctica nos pide **encontrar la cuenta que no debería estar ahí**. Al pulsar *View Site* y luego *Power On*, McSkidy inicia sesión con su cuenta de administradora en la estación de trabajo de Wareville.

> ⚠️ **Nota sobre las fechas:** el laboratorio muestra las fechas en formato **día/mes/año**. Por lo tanto, `01/12/2026` corresponde al 1 de diciembre de 2026 y no al 12 de enero.
{: .prompt-warning }

La metodología que seguiremos es la de un analista de SOC en una revisión de cuentas:

1. Enumerar todas las cuentas existentes.
2. Identificar cuáles tienen privilegios de administrador.
3. Determinar qué cuentas se crearon recientemente.
4. Determinar qué cuentas iniciaron sesión durante la ventana sospechosa.
5. Contrastar cada sospechoso con información legítima (coartadas).
6. Contener la amenaza deshabilitando la cuenta maliciosa.

### Paso 1: ¿Quién tiene acceso?

Abrimos **Local Users and Groups** desde el escritorio y entramos en la carpeta **Users**. Esta vista lista todas las cuentas locales con su nombre, nombre completo y descripción.

![Listado de usuarios en Local Users and Groups](/assets/img/posts/whos-home/01-usuarios.png)
_Cuentas locales de la estación de trabajo de Wareville_

| Cuenta | Nombre completo | Descripción |
|---|---|---|
| `Administrator` | - | Cuenta integrada para administrar el equipo |
| `betti_user` | Betti Dangs | *(vacía)* |
| `buzz` | Buzz | *(vacía)* |
| `Guest` | - | Cuenta integrada para acceso de invitados |
| `holly` | Holly | Town Records |
| `McSkidy_Admin` | McSkidy | SOC Lead |
| `svc_backup` | - | Nightly backup service account |
| `vihari` | Vihari | IT Lead |

**¿Qué deducimos?** Fijémonos en la columna *Description*. Las cuentas legítimas del pueblo tienen un cargo o propósito documentado (`Town Records`, `SOC Lead`, `IT Lead`, `Nightly backup service account`). Dos cuentas carecen de descripción: `buzz` y `betti_user`. Por sí solo esto no prueba nada, pero deja dos candidatos que habrá que verificar más adelante.

> 💡 **Tip:** En una auditoría real, una cuenta sin descripción, sin propietario claro o con un nombre genérico es siempre un punto de partida para investigar. Mantener las descripciones al día es una buena práctica de higiene de identidades.
{: .prompt-tip }

### Paso 2: ¿Quiénes son los administradores?

Pasamos a la carpeta **Groups**, que muestra los grupos locales disponibles.

![Listado de grupos locales](/assets/img/posts/whos-home/02-grupos.png)
_Grupos locales: Administrators, Backup Operators, Guests y Users_

Los grupos que encontramos son:

- **Administrators:** acceso completo e irrestricto al equipo.
- **Backup Operators:** pueden saltarse la seguridad de archivos para respaldar o restaurar.
- **Guests:** acceso limitado, igual que Users por defecto.
- **Users:** pueden ejecutar la mayoría de las aplicaciones, pero no pueden hacer cambios a nivel de sistema.

Hacemos doble clic en **Administrators** para ver sus miembros.

![Miembros del grupo Administrators](/assets/img/posts/whos-home/03-administrators.png)
_Miembros del grupo Administrators_

Los miembros del grupo son:

- `Administrator`
- `betti_user`
- `McSkidy_Admin`
- `vihari`

**¿Qué deducimos?** Este paso reduce el problema de forma significativa:

- `McSkidy_Admin` (SOC Lead) y `vihari` (IT Lead) son administradores coherentes con sus cargos.
- `Administrator` es la cuenta integrada, lo cual es normal que exista en el grupo.
- `betti_user` **también es administradora**, a pesar de no tener descripción ni un cargo que lo justifique. Un usuario con la "llave maestra" y sin justificación documentada es una señal de alerta importante.
- `buzz`, `holly` y `svc_backup` **no** son administradores.

> ⚠️ **Advertencia:** Que una cuenta sea administradora no la hace maliciosa, pero sí multiplica el impacto de que esté comprometida. Un atacante con privilegios de administrador puede crear nuevas cuentas, instalar software, desactivar defensas y borrar rastros.
{: .prompt-warning }

### Paso 3: ¿Quién es nuevo? (Event ID 4720)

Abrimos **Event Viewer**. Se muestra por defecto el registro **Security**, que contiene 15 eventos en total. Entre ellos se mezclan eventos `4624` (inicios de sesión) y `4720` (creación de cuentas), por lo que hay que filtrar.

![Registro Security de Event Viewer](/assets/img/posts/whos-home/04-security-log.png)
_Registro Security sin filtrar: 15 eventos mezclados_

Pulsamos **Filter Current Log...** y escribimos `4720` en el campo de Event IDs.

![Filtro de Event ID 4720](/assets/img/posts/whos-home/05-filtro-4720.png)
_Filtro configurado con el Event ID 4720_

El campo acepta números y rangos separados por comas. También permite **excluir** IDs anteponiendo un signo menos (por ejemplo, `1,3,5-99,-76`). En nuestro caso basta con un único ID.

Tras aplicar el filtro, el registro pasa de 15 a **3 eventos**:

![Eventos 4720 filtrados](/assets/img/posts/whos-home/06-eventos-4720.png)
_Tres cuentas creadas, todas con Event ID 4720_

| Fecha y hora | Event ID | Categoría |
|---|---|---|
| 30/11/2026 10:05:22 | 4720 | User Account Management |
| 29/11/2026 23:47:36 | 4720 | User Account Management |
| 18/11/2026 11:20:14 | 4720 | User Account Management |

**¿Qué deducimos?** En apenas unas semanas se crearon tres cuentas. Dos de ellas son especialmente recientes: una el **29 de noviembre a las 23:47**, es decir, a casi medianoche, un horario atípico para una gestión administrativa normal, y otra el **30 de noviembre a las 10:05**. Al hacer clic en cada evento, el panel inferior muestra quién creó la cuenta y cuál es su nombre, información que anotamos para cruzarla con los demás datos.

> 💡 **Tip:** El Event ID `4720` registra tanto la cuenta **creada** como la cuenta **que la creó**. En una investigación real, ese segundo dato es tan valioso como el primero: si una cuenta recién creada fue generada por otra cuenta comprometida, tenemos una cadena de actividad que seguir.
{: .prompt-tip }

### Paso 4: ¿Quién estuvo activo anoche? (Event ID 4624)

Wareville se vació a las **18:00 del 30 de noviembre**, y McSkidy inició su propia sesión a las **08:00 del 1 de diciembre**. Por lo tanto, cualquier inicio de sesión entre ambos momentos ocurrió **durante la noche**, cuando nadie debería estar usando el equipo.

Cambiamos el filtro al Event ID `4624`. El resultado son **12 eventos** de inicio de sesión exitoso.

![Eventos 4624 filtrados y detalle de un inicio de sesión remoto](/assets/img/posts/whos-home/07-eventos-4624.png)
_Eventos 4624 filtrados. El evento seleccionado (01/12/2026 03:12:47) muestra un inicio de sesión remoto de betti_user_

Estos son los eventos visibles en la lista:

| Fecha y hora | Observación |
|---|---|
| 01/12/2026 08:00:12 | Inicio de sesión de McSkidy (límite de la ventana) |
| 01/12/2026 03:12:47 | **Madrugada, dentro de la ventana sospechosa** |
| 01/12/2026 02:00:03 | Madrugada, a las 02:00 |
| 30/11/2026 22:15:31 | Noche, dentro de la ventana sospechosa |
| 30/11/2026 09:58:40 | Horario laboral (antes de las 18:00) |
| 30/11/2026 08:47:15 | Horario laboral (antes de las 18:00) |
| 30/11/2026 08:30:02 | Horario laboral (antes de las 18:00) |
| 30/11/2026 02:00:04 | Madrugada, a las 02:00 |

Al seleccionar el evento de las **03:12:47 del 1 de diciembre**, el panel de detalles muestra la información clave:

```text
An account was successfully logged on.

Logon Information:
    Logon Type:     10 (Remote)

New Logon:
    Account Name:   betti_user
```

**¿Qué significa esto?**

- **Logon Type 10 (Remote):** el inicio de sesión no se hizo desde el teclado de la máquina, sino de forma **remota**, típicamente mediante Escritorio Remoto (RDP). Con el pueblo vacío, un acceso remoto a las 03:12 de la madrugada es sumamente sospechoso.
- **Account Name: betti_user:** la cuenta que accedió es la misma que, en el Paso 2, habíamos identificado como administradora sin descripción ni justificación.

> ℹ️ **Dato útil:** Los tipos de inicio de sesión ayudan a distinguir cómo se accedió al equipo. El tipo `2` es interactivo (teclado local), el `3` es de red y el `10` es remoto interactivo (RDP). Un tipo `10` fuera de horario en una cuenta privilegiada es un indicador clásico que todo analista debe revisar.
{: .prompt-info }

Los eventos de las 02:00 (30/11 y 01/12) se repiten con una hora casi idéntica, lo que sugiere un proceso automático. Lo comprobaremos en el siguiente paso.

### Paso 5: Revisar las coartadas

Cada cuenta anotada en los pasos 3 y 4 es un **sospechoso**. Para descartarlas, buscamos una razón legítima que justifique su actividad. Abrimos el **Notice Board** (tablón de anuncios) desde el escritorio.

![Tablón de anuncios de Wareville](/assets/img/posts/whos-home/08-notice-board.png)
_Notice Board: notas internas que sirven como coartadas_

Los mensajes del tablón son:

- "Welcome to our new intern, Buzz! Be nice, it's his first week."
- "Backups run every night at 2am. Please don't switch the workstation off! - IT"
- "Reminder: the built-in Administrator account is for emergencies ONLY. Nobody should be using it! - Vihari"
- "Holly is off until 2 Jan. Don't call unless the town is on fire."
- "Secret Santa: £10 limit. NO more singing fish."
- "Whoever keeps stealing gingerbread from the fridge: I know who you are."
- "Christmas party moved to Wareville Town Hall, 7pm."
- "Lock your screen when you step away!"

Contrastamos cada cuenta con esta información:

| Cuenta | ¿Tiene coartada? | Razonamiento |
|---|---|---|
| `buzz` | ✅ Sí | Es el nuevo intern, en su primera semana. Su reciente creación y actividad es esperable. |
| `svc_backup` | ✅ Sí | Es la cuenta de servicio de copias de seguridad, y las copias se ejecutan cada noche a las 02:00. Explica los inicios de sesión de las 02:00:03 y las 02:00:04. |
| `holly` | ✅ Sí | Está de vacaciones hasta el 2 de enero, por lo que no tiene actividad esperada, pero tampoco se vio ninguna actividad sospechosa asociada a ella. |
| `McSkidy_Admin` | ✅ Sí | Es la propia analista, que inicia sesión a las 08:00. |
| `vihari` | ✅ Sí | Es el IT Lead, y su cuenta administradora es coherente con su cargo. |
| `Administrator` | ⚠️ Vigilar | El tablón recuerda que es solo para emergencias. Es relevante para el análisis de la causa raíz, pero no es quien inició sesión remotamente. |
| `betti_user` | ❌ **No** | Cuenta administradora, sin descripción, que inició sesión **de forma remota (tipo 10)** a las 03:12 de la madrugada y **no aparece mencionada en ninguna nota**. |

**Conclusión del análisis:** `betti_user` es la única cuenta sin una explicación legítima. Es administradora, no tiene descripción, y su actividad ocurrió de madrugada y por acceso remoto. Esta es nuestra **invitada no deseada**.

> 💡 **Tip:** Este razonamiento es la esencia del trabajo de un analista de SOC: no basta con encontrar actividad anómala, hay que **descartar sistemáticamente** las explicaciones legítimas. Aquí, la actividad de las 02:00 resultó ser benigna gracias al contexto del tablón; sin esa verificación habríamos podido generar una falsa alarma.
{: .prompt-tip }

### Paso 6: Contención, bloqueo de la cuenta

Volvemos a **Local Users and Groups**, hacemos doble clic en `betti_user` y, en la pestaña **General**, marcamos la casilla **Account is disabled**. Después pulsamos **Apply** y **OK**.

![Propiedades de betti_user con la cuenta deshabilitada](/assets/img/posts/whos-home/09-betti-disabled.png)
_Propiedades de betti_user con "Account is disabled" marcada_

Deshabilitar una cuenta **no la elimina**: la bloquea, impidiendo nuevos inicios de sesión, pero conserva su perfil, archivos y registros asociados, lo cual es esencial para la investigación posterior. Eliminarla destruiría evidencia valiosa.

Al deshabilitar la cuenta correcta, el laboratorio muestra un mensaje de confirmación con la flag:

![Mensaje de cuenta deshabilitada con la flag](/assets/img/posts/whos-home/10-flag.png)
_Cuenta deshabilitada correctamente y flag obtenida_

> 🏁 **Flag:** `THM{b3tt1_d4ngs_l0ck3d_0ut}`
{: .prompt-danger }

---

## Respuestas de la Task 6

| Pregunta | Respuesta |
|---|---|
| ¿Quién es el Employee of the Month? | `[COMPLETAR]` |
| ¿Quién es el nuevo intern? | `Buzz` |
| ¿Cuál es la flag que recibes tras deshabilitar la cuenta del impostor? | `THM{b3tt1_d4ngs_l0ck3d_0ut}` |

---

## Línea de tiempo de la investigación

```text
18/11/2026 11:20:14  Se crea una cuenta (4720)
29/11/2026 23:47:36  Se crea una cuenta a casi medianoche (4720)
30/11/2026 10:05:22  Se crea una cuenta (4720)
30/11/2026 18:00     Wareville queda vacío
30/11/2026 22:15:31  Inicio de sesión nocturno (4624)
01/12/2026 02:00:03  Inicio de sesión de la copia de seguridad nocturna (4624)
01/12/2026 03:12:47  betti_user inicia sesión de forma REMOTA, tipo 10 (4624)
01/12/2026 08:00:12  McSkidy inicia sesión y comienza la investigación
```

---

## Mitigaciones recomendadas

Más allá de deshabilitar la cuenta, una respuesta completa a este tipo de incidente incluiría:

1. **Restablecer credenciales:** rotar las contraseñas de todas las cuentas privilegiadas, ya que la sala insinúa que la causa raíz está relacionada con contraseñas (se profundiza en el reto del día siguiente).
2. **Aplicar el principio de mínimo privilegio:** revisar por qué `betti_user` pertenecía al grupo `Administrators`.
3. **Restringir el acceso remoto:** limitar RDP a usuarios y orígenes autorizados, y exigir autenticación multifactor.
4. **Alertar sobre eventos críticos:** crear alertas para el Event ID `4720` (nuevas cuentas) y para el `4624` con tipo de inicio de sesión `10` fuera de horario.
5. **Mantener un inventario de cuentas:** exigir una descripción y un propietario para cada cuenta.
6. **Preservar la evidencia:** no borrar la cuenta ni los registros hasta completar el análisis forense.

---

## Conclusión y Aprendizajes

Este reto, aunque de nivel introductorio, resume con mucha claridad el flujo de trabajo real de un analista de SOC ante una sospecha de acceso no autorizado.

**Lo aprendido a nivel técnico:**

- **Las cuentas no desaparecen:** el inventario de cuentas es una superficie de ataque que se debe auditar de forma periódica, sobre todo en equipos que quedan sin supervisión humana.
- **Los privilegios importan más que la existencia de la cuenta:** el grupo `Administrators` fue el filtro que más redujo el campo de sospechosos. Una cuenta comprometida con privilegios de administrador es mucho más peligrosa que una estándar.
- **Dos Event IDs responden a dos preguntas distintas:** el `4720` responde a "¿cuándo apareció esta cuenta?" y el `4624` a "¿cuándo y cómo se usó?". Cruzarlos da una línea de tiempo muy completa.
- **El detalle del evento es tan importante como el evento:** el campo *Logon Type 10 (Remote)* fue el dato decisivo que transformó una simple hora extraña en un indicador claro de acceso remoto.
- **La contención no debe destruir evidencia:** deshabilitar es preferible a eliminar, ya que conserva el rastro para el análisis forense.

**Lo aprendido a nivel metodológico:**

- Una anomalía sola no es una prueba. La actividad de las 02:00 parecía sospechosa, pero el contexto (las copias de seguridad nocturnas) la explicó. Un buen analista **busca explicaciones legítimas antes de acusar**.
- La información "blanda" (notas, correos, descripciones de cuenta) es un complemento valioso de los registros técnicos. En un incidente real, esa información proviene de entrevistas, tickets o documentación interna.

**Valor técnico del reto:** más allá de la flag, el ejercicio entrena el razonamiento de triaje: enumerar, filtrar, correlacionar, descartar y contener. Son los mismos pasos que se aplican, con herramientas más avanzadas (SIEM, EDR), en un entorno corporativo. Además, deja una pregunta abierta, **¿cómo obtuvo `betti_user` acceso de administrador?**, que apunta a un problema de contraseñas débiles y que conecta con el siguiente reto de la serie. 🏁
