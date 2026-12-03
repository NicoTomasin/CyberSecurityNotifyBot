# SPDX-License-Identifier: MIT
# Spanish translation of locales/en/main.ftl.

language-name = Español

## Command descriptions shown by /help

command-start = Unirte a esta instancia con un código, o abrir el menú
command-help = Qué hace cada comando y cómo se usa
command-about = Versión, licencia y código fuente
command-upload = Mandar un lockfile o package.json para armar tu inventario
command-inventory = Los paquetes que se revisan por vos: ver, buscar, agregar, quitar
command-report = Qué te afecta ahora mismo y cómo arreglarlo
command-watch = Recibir novedades de una tecnología, un proveedor o una empresa, como Node.js o Cisco
command-unwatch = Dejar de recibir novedades de algo que seguís
command-watching = Lo que seguís
command-rules = Elegir qué alertas te llegan (severidad mínima)
command-delivery = Elegir cuándo te llega cada severidad: al instante, en un resumen o nunca
command-language = Cambiar el idioma del bot
command-invite = Invitar a una persona a esta instancia (admins)
command-subscribers = Quiénes usan esta instancia (admins)
command-remove = Eliminar a una persona y sus datos (admins)

## Buttons

button-upload = 📤 Subir un archivo
button-inventory = 📦 Inventario
button-report = 📋 Reporte
button-watching = 👀 Seguidos
button-rules = 🔔 Alertas
button-mutes = 🔕 Silencios
button-full-report = 📋 Reporte completo
button-done = ✓ Listo
button-cancel = Cancelar
button-remove-entries = ✕ Quitar entradas
button-clear = 🗑 Vaciar
button-clear-confirm = 🗑 Sí, vaciar todo
button-undo = ↩ Deshacer
button-mute-7d = Por 7 días
button-mute-30d = Por 30 días
button-mute-forever = Para siempre
button-delivery-instant = al instante
button-delivery-hourly = cada hora
button-delivery-daily = diario 09:00
button-delivery-off = apagado
button-delivery-quiet-on = 🌙 Silencio 23:00-08:00 (salvo críticas)
button-delivery-quiet-off = 🌙 Quitar horario silencioso
button-rules-reset = ↺ Volver a lo de por defecto
button-watch-more = ➕ Seguir más
button-browse-catalog = 📚 Ver el catálogo
button-help = ❓ Ayuda
button-menu = 🏠 Menú
button-run = ▶ /{ $command }
button-all-commands = ◀ Todos los comandos

## /start

start-admin = Ahora sos admin de esta instancia.
start-member = ¡Bienvenido! Te uniste a esta instancia.
start-home = Tocá un botón, o mandá /help para ver todos los comandos.
onboarding =
    Qué guarda este bot sobre vos: tu ID de chat en esta plataforma, tu idioma, lo que seguís y el inventario que subís o agregás, reducido a nombres de componentes y versiones. Los archivos subidos nunca se guardan y el inventario no se agrupa por proyecto.
    Quien opera esta instancia puede leer esos datos. Empezá mandando un lockfile, o mandá /help.

## /help

help-header = ❓ Ayuda
help-intro = Tocá un comando de abajo para ver cómo se usa, o mandá `/help <comando>`.
help-line = /{ $command } — { $description }
help-group-stack = 📦 Tu inventario
help-group-alerts = 🔔 Alertas
help-group-watching = 👀 Seguimiento
help-group-bot = ⚙️ Este bot
help-group-admin = 🛡 Admins
help-unknown-topic = No hay ningún comando llamado “{ $topic }”.
help-detail-header = ℹ️ /{ $command } — { $description }
help-help =
    /help lista los comandos por tema. Tocá uno, o mandá `/help <comando>`, para leer cómo funciona.
    También podés mandar una palabra como `/help alertas`; se muestra el comando más parecido.
help-about =
    Muestra la versión que está corriendo, la licencia (MIT) y dónde conseguir el código fuente de esta instancia.
help-upload =
    Mandá un archivo en este chat para armar tu inventario: package.json, package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, bun.lock, requirements.txt, poetry.lock, Pipfile.lock, uv.lock, Cargo.lock, go.mod, go.sum, Gemfile.lock, composer.lock, pom.xml, gradle.lockfile o packages.lock.json.
    El archivo se lee una vez y nunca se guarda; solo se conservan nombres de paquetes y versiones.
    Los lockfiles listan los paquetes que instalás directamente y los que esos traen; el bot te pregunta si agregar todos (recomendado) o solo los directos.
    Unos minutos después llega un primer reporte con las vulnerabilidades conocidas que afectan esas versiones. Desde ahí, las nuevas llegan como alertas.
help-inventory =
    Tu inventario es la lista de paquetes y versiones que el bot revisa por vos. Se llena cuando mandás un archivo, y nada se quita solo.
    /inventory lo muestra por páginas; “✕ Quitar entradas” convierte cada entrada en un botón para quitarla.
    “🔎 Buscar” y `/inventory find <nombre>` buscan entradas, por ejemplo `/inventory find lodash`; los resultados tienen páginas y su propio modo para quitar.
    “➕ Agregar” y `/inventory add <paquete> <versión>` agregan una a mano, por ejemplo `/inventory add lodash 4.17.21` o `/inventory add @babel/core@7.24.0`. La entrada nueva se revisa enseguida, como un archivo.
    `/inventory remove <paquete>` quita todas las versiones de un paquete; `/inventory clear` vacía el inventario después de preguntarte.
    Las alertas también tienen un botón “✕ Ya no uso …” que quita esa versión.
help-report =
    /report revisa ahora mismo todo lo que se sabe que te afecta: vulnerabilidades de tu inventario, de la más grave a la menos, y lo último de lo que seguís.
    Cada línea dice qué versión tenés y qué versión lo arregla. Tocá un número para ver esa alerta tal como llegaría.
    También dice cuántos problemas retienen tu filtro, tus reglas y tus silencios; “🙈 Retenidas” (`/report held`) los lista con el motivo.
    “📥 PDF” y “📥 Markdown” (`/report file pdf`, `/report file md`) mandan el reporte completo como archivo, para guardarlo o compartirlo.
    El reporte no marca nada como enviado, así que podés pedirlo las veces que quieras.
help-watch =
    Seguir algo te trae lo que le concierne, aunque no hayas mandado ningún archivo: lanzamientos de seguridad, vulnerabilidades y noticias de una tecnología (`/watch Node.js`) o de un proveedor y sus productos (`/watch Cisco`), y filtraciones, ataques y caídas de una empresa o servicio (`/watch org adobe.com`, o `/watch org Adobe`).
    /watch muestra el catálogo; tocá una para seguirla, o mandá `/watch <nombre>`. Lo que no está en el catálogo igual se puede seguir como organización con `/watch org <nombre o dominio>`.
    Las tecnologías que aparecen en tus archivos se siguen solas.
help-unwatch =
    `/unwatch <nombre>` deja de traerte lo de una tecnología, un proveedor o una organización, por ejemplo `/unwatch Bun` o `/unwatch org adobe.com`. También podés tocar ✕ en /watching.
help-watching =
    /watching lista lo que seguís, por páginas. “por tus archivos” marca las que salieron de una subida.
    Tocá ✕ para dejar de seguir una, o “➕ Seguir más” para abrir el catálogo.
help-rules =
    /rules decide qué alertas te llegan. Cada alerta tiene una severidad: 🔴 crítica, 🟠 alta, 🟡 media, 🟢 baja, ⚪ sin calificar.
    Cada línea dice de qué se trata una alerta y desde qué severidad te llega. Por defecto: las vulnerabilidades que se sabe que están siendo explotadas, siempre; una versión que usás está afectada, desde media; un paquete que usás cuya versión no se conoce, desde alta; noticias de algo que seguís, siempre; alertas de seguridad de un proveedor o producto que seguís, desde media; de una tecnología que seguís, desde alta; una filtración o un ataque en una organización que seguís, desde media; una caída ahí, desde alta.
    `/rules kind news off` apaga un tipo de alerta (noticias, filtraciones, ataques, caídas y otros) y `/rules kind news on` lo vuelve a prender.
    El filtro se aplica encima de esas líneas, salvo a las vulnerabilidades explotadas: “Todas”, “🟡 Media o más”, “🟠 Alta o más” o “🔴 Solo críticas”. Por comando: `/rules severity high`, `/rules severity off`.
    Después de un cambio, la respuesta dice cuántos de los problemas de hoy te llegarían. `/rules reset` vuelve a la configuración por defecto.
help-delivery =
    /delivery elige cómo te llega cada severidad: 🔴 crítica, 🟠 alta, 🟡 media, 🟢 baja, ⚪ sin calificar. Cada nivel tiene uno de cuatro modos: al instante, un resumen por hora, un resumen diario a la hora que elijas, o apagado (no se manda nada de ese nivel). Por defecto todos llegan al instante.
    Los resúmenes agrupan las alertas por severidad y tipo en un solo mensaje. Las horas son en tu zona horaria (/timezone). Las vulnerabilidades explotadas siguen el modo crítico, sea cual sea su severidad.
    Tocá un modo, o por comando: `/delivery medium daily 09:00`, `/delivery low hourly`, `/delivery high instant`, `/delivery low off`.
    El horario silencioso retiene las alertas hasta que termina la ventana, salvo los niveles que listes: `/delivery quiet 23:00-08:00 except critical,high`. `/delivery quiet off` lo quita y `/delivery reset` vuelve a lo de por defecto.
    Después de un cambio, las alertas que ya estaban esperando se reprograman para que coincidan.
help-mutes =
    Un silencio calla alertas que no querés: una alerta, un paquete, una versión o una tecnología, por 7 días, 30 días o para siempre.
    Los silencios se crean con los botones 🔕 de cada alerta, y la respuesta te deja elegir la duración o deshacerlo.
    /mutes los lista; tocá ✕ para quitar uno. Por comando: `/mutes add component pkg:npm/lodash 30d`, `/mutes remove <número>`.
help-language =
    /language muestra los idiomas disponibles como botones. También podés mandar `/language es` o `/language en`.
    Las novedades y los títulos de los avisos quedan en el idioma en que se publicaron.
help-invite =
    /invite crea un código para una persona. Esa persona manda `/start <código>` a este bot en un chat privado. El código sirve una sola vez y vence a los siete días.
help-subscribers =
    /subscribers lista quiénes usan esta instancia: número, rol, idioma, fecha de alta y si el bot todavía les puede escribir.
    Tocá ✕ al lado de un número para eliminar a esa persona y sus datos; el bot pregunta antes.
help-remove =
    `/remove <número>` elimina a una persona y todos sus datos (inventario, seguidos, configuración). El número es el que muestra /subscribers. No podés eliminarte a vos.
help-status =
    /status muestra la versión, contadores (suscriptores, historias, alertas en cola, escaneos pendientes) y la salud de cada fuente de datos: cuándo funcionó por última vez y por qué falla, si falla.
    Los admins también reciben un aviso cuando una fuente falla varias veces seguidas.
alias-help = ayuda, comandos, menu, menú
alias-upload = subir, archivo, lockfile, mandar
alias-inventory = inventario, paquetes, dependencias
alias-report = reporte, informe, vulnerabilidades, revisar
alias-watch = seguir, suscribir
alias-unwatch = dejar, desuscribir
alias-watching = seguidos, tecnologías, tecnologias
alias-rules = reglas, alertas, severidad, filtro, configuración, configuracion
alias-delivery = resumen, resúmenes, resumenes, horario, silencioso, entrega, cada hora, diario, instantáneo, instantaneo
alias-mutes = silencios, silenciar, silencio
alias-language = idioma
alias-about = acerca, versión, version, licencia
alias-invite = invitar, invitación, invitacion
alias-subscribers = suscriptores, usuarios, miembros
alias-status = estado, salud, fuentes

## Plain text

plain-text-hint = Respondo comandos y archivos. Tocá un botón de abajo, mandá un lockfile o mandá /help.
plain-text-suggest = “{ $text }” no es un comando. ¿Quisiste decir:

## /about

about-version = Versión: { $version }
about-license = Licencia: { $license }
about-source = Código fuente: { $url }

## /upload and uploads

upload-prompt = Mandá uno de estos archivos en este chat: { $files }. Se lee una vez y nunca se guarda; solo se conservan nombres de componentes y versiones.
upload-choose-header = 📦 Encontré { $total } paquetes
upload-choose-body = { $direct ->
    [one] Uno es dependencia directa de tu proyecto; el resto son dependencias de dependencias.
   *[other] { $direct } son dependencias directas de tu proyecto; el resto son dependencias de dependencias.
} Las vulnerabilidades suelen estar en estas últimas, así que conviene agregar todos. ¿Qué querés agregar?
upload-choose-all = ✓ Los { $total } (recomendado)
upload-choose-direct = Solo directas ({ $direct })
upload-choose-cancel = Cancelar
upload-cancelled = Subida cancelada; no se agregó nada.
upload-expired = Esa subida ya no está esperando; no se agregó nada. Mandá el archivo de nuevo.
upload-done = ✅ Inventario actualizado: { $added } nuevos, { $refreshed } ya conocidos.
upload-technologies = Tecnologías detectadas, ahora seguidas: { $technologies }.
upload-scan-soon = Los estoy revisando contra vulnerabilidades conocidas; el reporte llega enseguida.
upload-unsupported = No puedo leer { $file }. Archivos soportados: { $files }.
upload-too-large = El archivo pesa más de { $limit } MB.
upload-too-many = El archivo lista más de { $limit } componentes.
upload-timeout = Leer el archivo tardó demasiado. Probá con uno más chico.
upload-malformed = No se pudo leer { $file }; no parece un archivo válido de su tipo.
upload-bun-binary = El lockfile binario de Bun (bun.lockb) no está soportado. Bun 1.2 o posterior escribe el lockfile de texto bun.lock; con versiones anteriores corré `bun install --save-text-lockfile`. Después mandá bun.lock.

## /inventory

inventory-empty = Tu inventario está vacío. Mandá acá un lockfile o un package.json, o tocá ➕ Agregar para escribir un paquete.
inventory-header = 📦 { $count ->
    [one] Inventario · una entrada
   *[other] Inventario · { $count } entradas
}
inventory-no-version = (sin versión)
inventory-more = …y { $count } más.
inventory-usage = Tocá 🔎 Buscar para encontrar un paquete o ➕ Agregar para sumar uno; `/help inventory` explica el resto.
inventory-edit-hint = Tocá una entrada para quitarla.
inventory-find-header = { $count ->
    [one] Una entrada coincide con “{ $query }”:
   *[other] { $count } entradas coinciden con “{ $query }”:
}
inventory-find-none = Ninguna entrada coincide con “{ $query }”.
inventory-removed-entry = Se quitó { $entry }.
inventory-entry-gone = Esa entrada ya se había quitado.
inventory-clear-confirm = ¿Quitar las { $count } entradas de tu inventario? Vas a dejar de recibir alertas sobre ellas hasta que vuelvas a subir tus archivos.
inventory-added = Se agregó { $component } { $version }. Lo reviso ahora y te aviso si lo afecta alguna vulnerabilidad conocida.
inventory-invalid = No pude leer “{ $component }” como un paquete. Escribí el nombre y la versión, por ejemplo `lodash 4.17.21` o `@babel/core@7.24.0`.
inventory-removed = { $count ->
    [0] No coincidió nada; no se quitó ninguna entrada.
    [one] Se quitó una entrada.
   *[other] Se quitaron { $count } entradas.
}
inventory-cleared = Se vació tu inventario ({ $count } entradas quitadas).

## /report

report-header = 📋 Reporte · { $entries ->
    [one] una entrada del inventario revisada
   *[other] { $entries } entradas del inventario revisadas
}
report-none = Con tus reglas actuales, ninguna vulnerabilidad conocida afecta tu inventario.
report-count = { $count ->
    [one] Un problema conocido afecta tu inventario:
   *[other] { $count } problemas conocidos afectan tu inventario:
}
report-held-back = { $count ->
    [one] Otro más afecta tu inventario pero queda retenido por tu filtro, tus reglas o tus silencios.
   *[other] { $count } más afectan tu inventario pero quedan retenidos por tu filtro, tus reglas o tus silencios.
}
report-watched = Lo último de lo que seguís:
report-sources = Datos: { $sources }
report-sources-current = ✅ { $count ->
    [one] 1 fuente al día
   *[other] { $count } fuentes al día
  } (actualización más vieja: { $time })
report-sources-syncing = ⏳ en primera sincronización: { $names }
report-sources-failing = ⚠️ con fallas: { $names }
report-sources-more = y { $count } más
report-hint = Tocá un número para ver esa alerta tal como llegaría. Pedir el reporte no marca nada como enviado.
report-hint-empty = Pedir el reporte no marca nada como enviado.
report-usage = Mandá /report para revisar qué te afecta; `/help report` explica el resto.
report-preview = 👁 Vista previa desde /report:
count-critical = { $count ->
    [one] 1 crítica
   *[other] { $count } críticas
}
count-high = { $count ->
    [one] 1 alta
   *[other] { $count } altas
}
count-medium = { $count ->
    [one] 1 media
   *[other] { $count } medias
}
count-low = { $count ->
    [one] 1 baja
   *[other] { $count } bajas
}
count-unknown = { $count } sin calificar

## /watch, /unwatch, /watching

watch-added = Ahora seguís { $name }.
watch-already = Ya seguís { $name }.
watch-usage = Tocá una para seguirla, o mandá `/watch <nombre>`, por ejemplo `/watch Node.js` o `/watch Cisco`. Para una empresa o servicio, mandá `/watch org <nombre o dominio>`.
watch-all = Ya seguís todo lo del catálogo.
watch-unknown = “{ $query }” no está en el catálogo. Si es una empresa o servicio, mandá `/watch org <nombre o dominio>`.
watch-unknown-suggest = “{ $query }” no está en el catálogo. ¿Quisiste decir:
unwatch-removed = Ya no seguís { $name }.
unwatch-not-watched = No seguís { $name }.
watching-none = Todavía no seguís nada.
watching-header = 👀 { $count ->
    [one] Seguís una cosa:
   *[other] Seguís { $count } cosas:
}
watching-line = { $name }{ $origin ->
    [derived] {" "}· por tus archivos
   *[manual] {""}
}
watching-hint = Tocá ✕ para dejar de seguir algo.

## /rules

rules-header = 🔔 Qué alertas te llegan (tus reglas; decide la primera línea que aplica):
rules-header-default = 🔔 Qué alertas te llegan:
rules-usage = Elegí un filtro con los botones de abajo. `/help rules` explica cómo funciona.
rules-severity-set = ✅ Guardado.
rules-severity-off = ✅ Guardado: sin severidad mínima.
rules-severity-invalid = “{ $level }” no es un nivel. Usá critical, high, medium, low u off, por ejemplo `/rules severity high`.
rules-reset = ✅ Volviste a la configuración por defecto.
rules-kind-on = ✅ Las alertas de tipo { $kind } están prendidas.
rules-kind-off = ✅ Las alertas de tipo { $kind } están apagadas.
rules-kind-invalid = “{ $kind }” no es un tipo de alerta. Usá news, breach, attack, outage, vulnerability, exploit, malicious-package, release o bug, por ejemplo `/rules kind news off`.
button-kind-on = ✓ { $kind }
button-kind-off = ✗ { $kind }
level-critical = crítica
level-high = alta
level-medium = media
level-low = baja
level-unknown = sin calificar
cond-exploited = se sabe que está siendo explotada
cond-exploit-available = hay un exploit público
cond-kind = se reporta como { $kinds }
cond-entity = tiene que ver con { $name }
cond-component = afecta a { $name }
cond-source = viene de { $sources }
cond-epss = su EPSS es al menos { $epss }
cond-any = pase cualquier cosa
cond-and = {" "}y{" "}
cond-or = {" "}o{" "}
relevance-identity = aparece una identidad que seguís
relevance-exact-version = está afectada una versión de tu inventario
relevance-component = puede estar afectado un paquete de tu inventario (versión desconocida)
relevance-product = afecta un producto que seguís
relevance-organization = tiene que ver con una organización que seguís
relevance-technology = tiene que ver con una tecnología que seguís

## /language

language-current = Idioma actual: { $language }. Disponibles: { $available }.
language-usage = Tocá un idioma, o mandá `/language <código>`, por ejemplo `/language en`.
language-changed = Idioma cambiado a { $language }.
language-unknown = “{ $code }” no es un idioma disponible. Disponibles: { $available }.

## /invite

invite-created = Código de invitación: { $code }
invite-instructions = La persona manda /start { $code } a este bot en un chat privado. El código sirve una sola vez y vence el { $expires }.

## /subscribers

subscribers-header = { $count ->
    [one] Un suscriptor:
   *[other] { $count } suscriptores:
}
subscribers-line = #{ $id } · { $role } · { $language } · desde { $since }{ $active ->
    [no] {" "}· inactivo
   *[yes] {""}
}
role-admin = admin
role-member = miembro

## /remove

remove-usage = Mandá `/remove <número>`, con el número que muestra /subscribers.
remove-done = Se eliminó el suscriptor #{ $id } y sus datos.
remove-not-found = No existe el suscriptor #{ $id }.
remove-self = No podés eliminarte a vos mismo.

## Errors

error-permission-denied = Solo los admins pueden usar /{ $command }.
error-unknown-command = No existe el comando /{ $command }. Mandá /help para verlos todos.
error-unknown-command-suggest = No existe el comando /{ $command }. ¿Quisiste decir:
error-internal = Algo salió mal. Probá de nuevo más tarde.

## Notifications

severity-critical = CRÍTICA
severity-high = ALTA
severity-medium = MEDIA
severity-low = BAJA
severity-unknown = SEVERIDAD DESCONOCIDA
kind-vulnerability = Vulnerabilidad
kind-exploit = Exploit
kind-malicious-package = Paquete malicioso
kind-release = Versión de seguridad
kind-bug = Bug crítico
kind-breach = Filtración
kind-attack = Ataque
kind-outage = Caída
kind-news = Noticia
digest-header = Resumen: { $count ->
    [one] una historia
   *[other] { $count } historias
}
digest-severity = { $badge } { $severity } ({ $count })
digest-update-mark = 🔄 Actualización
digest-hint = Tocá un número para ver esa historia en detalle.
notice-header = { $badge } { $kind } · { $severity }
notice-update-header = 🔄 Actualización · { $badge } { $kind } · { $severity }
notice-exploited = 🔥 Se sabe que está siendo explotada.
notice-exploit-available = 💣 Hay un exploit público.
change-severity = La severidad subió a { $severity }.
change-exploited = Ahora se sabe que está siendo explotada.
change-exploit-available = Ahora hay un exploit público.
change-fix-available = Ahora hay una corrección.
reason-version-fixed = 📦 En tu inventario: { $component } { $version } → actualizá a { $fixed }.
reason-version = 📦 En tu inventario: { $component } { $version } (todavía sin corrección).
reason-component = 📦 En tu inventario: { $component } (versión desconocida).
reason-watch = 👀 Seguís { $name }.
reason-organization = 🏢 Tiene que ver con { $name }, una organización que seguís.
field-cvss = CVSS
field-epss = EPSS
notice-sources = { $count ->
    [one] Reportado por una fuente
   *[other] Reportado por { $count } fuentes
}
notice-link = Aviso
notice-link-report = Informe
action-mute-story = 🔕 Silenciar esto
action-mute-component = 🔕 Silenciar { $component }
action-no-longer-used = ✕ Ya no uso { $component } { $version }
action-mute-entity = 🔕 Silenciar { $name }

## /mutes

command-mutes = Las alertas que silenciaste, y cómo deshacerlo
mutes-none = No silenciaste nada. Para silenciar, tocá 🔕 en una alerta: podés silenciar esa alerta, un paquete o una tecnología, por 7 días, 30 días o para siempre.
mutes-header = 🔕 Tus silencios (tocá uno para quitarlo):
mutes-line = { $mute }
mutes-line-until = { $mute } hasta { $until }
mutes-usage = Tocá ✕ para quitar un silencio. Los silencios se crean con los botones 🔕 de las alertas; `/help mutes` lista los comandos.
mutes-added = 🔕 Silenciado: { $mute }.
mutes-added-until = 🔕 Silenciado: { $mute } hasta { $until }.
mutes-invalid = Ese silencio no es válido.
mutes-removed = Se quitó el silencio #{ $id }.
mutes-not-found = No existe el silencio #{ $id }.
mute-scope-story = “{ $value }”
mute-scope-entity = { $value }
mute-scope-component = { $value } (todas las versiones)
mute-scope-version = { $value }
action-details = ℹ️ Detalles
details-gone = Esa historia ya no está disponible.
details-identifiers = Identificadores:{" "}
details-sources = Fuentes: { $sources }
details-affected = Afectado: { $component } (corregido en { $fixed })
details-affected-unfixed = Afectado: { $component } (todavía sin corrección)
details-related = Relacionada: { $title }

## Initial scan

upload-scan-deferred = Los datos de vulnerabilidades todavía se están sincronizando por primera vez. El reporte del escaneo inicial llegará cuando termine.
scan-none = 🔎 Escaneo inicial de { $entries ->
    [one] una entrada
   *[other] { $entries } entradas
}: no hay problemas conocidos que no se te hayan avisado antes.
scan-header = 🔎 Escaneo inicial de { $entries ->
    [one] una entrada
   *[other] { $entries } entradas
}: { $count ->
    [one] un problema conocido que no se te había avisado
   *[other] { $count } problemas conocidos que no se te habían avisado
}
scan-more = …y { $count } más en el reporte completo.
scan-entry-fixed = { $component } { $version } → { $fixed }
scan-entry = { $component } { $version } (sin corrección)
scan-entry-unknown = { $component } (versión desconocida)

## /status

command-status = Estado de las fuentes y contadores de la instancia (admins)
status-header = Estado de la instancia
status-version = Versión { $version }, con el contenido incluido en el binario.
status-stats = Suscriptores: { $subscribers } · Historias: { $stories } · Eventos: { $events } · Notificaciones en cola: { $queued } · Escaneos pendientes: { $scans }
status-sources = Fuentes:
status-never = nunca
status-source-disabled = { $name }: deshabilitada
status-source-missing-secret = { $name }: no se ejecuta, falta el secreto { $secret }
status-source-first-sync = { $name }: primera sincronización pendiente o en curso
status-source-healthy = { $name }: último éxito { $success } · { $items } ítems
status-source-failing = { $name }: { $failures } ejecuciones fallidas seguidas, la última { $failed }: { $error } · último éxito { $success } · { $items } ítems
alert-source-failing = La fuente { $name } falló { $failures } veces seguidas. Último error: { $error }. Sigue reintentando con espera creciente; mandá /status para ver el detalle.

## Inicio (/start de un suscriptor)

home-header = 🏠 Tu resumen
home-summary = 📦 { $entries ->
    [one] un paquete
   *[other] { $entries } paquetes
} · 👀 { $watches ->
    [one] un seguimiento
   *[other] { $watches } seguimientos
} · 🔕 { $mutes ->
    [0] sin silencios
    [one] un silencio
   *[other] { $mutes } silencios
} · Filtro: { $filter }

## Preguntas (una respuesta escrita)

ask-inventory-add = Mandá el paquete y su versión, por ejemplo `lodash 4.17.21` o `@babel/core@7.24.0`.
ask-inventory-add-placeholder = lodash 4.17.21
ask-inventory-find = Mandá parte del nombre del paquete que buscás.
ask-inventory-find-placeholder = lodash
ask-watch = Mandá el nombre de lo que querés seguir: una tecnología, un proveedor, o `org <nombre o dominio>` para una empresa.
ask-watch-placeholder = Node.js

## Filtro (severidad mínima)

filter-all = todas las alertas
filter-critical = 🔴 solo críticas
filter-high = 🟠 alta o más
filter-medium = 🟡 media o más
filter-low = 🟢 baja o más
button-filter-all = Todas
button-filter-medium = 🟡 Media o más
button-filter-high = 🟠 Alta o más
button-filter-critical = 🔴 Solo críticas
rules-filter = Filtro: { $filter }. Se aplica encima de las líneas de arriba, salvo a las vulnerabilidades explotadas.
rules-impact = Hoy te llegarían { $shown } de los { $total } problemas conocidos de tu inventario.
rules-what-exploited = Se sabe que está siendo explotada
rules-what-exact-version = Una versión que usás está afectada
rules-what-component = Un paquete que usás puede estar afectado (versión desconocida)
rules-what-technology = Alertas de seguridad de una tecnología que seguís
rules-what-news = Noticias de algo que seguís
rules-what-identity = Una identidad que seguís aparece en una filtración
rules-what-product = Alertas de seguridad de un proveedor o producto que seguís
rules-what-organization = Algo que le pasa a una organización que seguís
rules-what-organization-incident = Una filtración o un ataque en una organización que seguís
rules-what-organization-outage = Una caída en una organización que seguís
rules-what-custom = Cuando { $conditions }
rules-line-always = { $what }: siempre
rules-line-from = { $what }: { $badge } { $level } o más
rules-line-ignore = { $what }: nunca

## Más botones

button-inventory-add = ➕ Agregar
button-inventory-find = 🔎 Buscar
button-all-inventory = 📦 Todo el inventario
button-watch-search = 🔎 Buscar
button-watch-as-org = 🏢 Seguir “{ $name }” como organización
button-report-held = 🙈 Retenidas ({ $count })
button-back-report = ◀ Reporte
button-remove-confirm = ✕ Sí, eliminar

## /report held

report-held-header = 🙈 Retenidas · { $count ->
    [one] un problema
   *[other] { $count } problemas
}
report-held-none = No hay nada retenido: te llega cada problema conocido de tu inventario.
report-held-hint = Estos afectan tu inventario pero no te avisan. Cambiá el filtro en /rules o quitá silencios en /mutes.
held-minimum = debajo de tu filtro
held-rule = fuera de tus reglas
held-mute = silenciada

## Detalles

details-cvss = CVSS { $version }: { $score }
details-epss = EPSS { $epss }
details-exploited = 🔥 se sabe que está siendo explotada

## /subscribers

subscribers-hint = Tocá ✕ al lado de un número para eliminar a esa persona.
subscribers-remove-confirm = ¿Eliminar al suscriptor #{ $id } y todos sus datos (inventario, seguidos, configuración)? No se puede deshacer.

mute-scope-story-id = alerta #{ $value }

## /history

command-history = Las alertas que recibiste y tu último escaneo inicial
help-history =
    /history lista lo que te mandó el bot, de lo más nuevo a lo más viejo: alertas, avisos de actualización y los problemas de cada escaneo inicial, con la fecha.
    Tocá un número para ver esa alerta de nuevo; “🔎 Último escaneo inicial” (`/history scan`) vuelve a mostrar el reporte de tu última subida o entrada manual.
    /report es distinto: revisa lo que te afecta ahora mismo, se haya mandado o no.
alias-history = historial, recibidas, enviadas, anteriores
history-header = 🕘 { $count ->
    [one] Lo que recibiste · una alerta
   *[other] Lo que recibiste · { $count } alertas
}
history-empty = Todavía nada. Las alertas y los reportes de escaneo inicial aparecen acá cuando se mandan.
history-hint = Tocá un número para ver esa alerta de nuevo.
history-kind-update = actualización
history-kind-scan = escaneo inicial
history-usage = Mandá /history para ver lo que recibiste; `/help history` explica el resto.
history-scan-header = 🔎 { $count ->
    [one] Tu último escaneo inicial, enviado el { $time } · un problema
   *[other] Tu último escaneo inicial, enviado el { $time } · { $count } problemas
}
history-scan-none = Ningún escaneo inicial te reportó nada todavía.
history-sent = 🕘 Enviada el { $time }:
home-last-alert = Última alerta: { $time }.
home-no-alerts = Todavía no hubo alertas.
button-history = 🕘 Historial
button-last-scan = 🔎 Último escaneo inicial
button-back-history = ◀ Historial
button-download-pdf = 📥 PDF
button-download-md = 📥 Markdown
report-file-ready = 📥 Tu reporte en { $format }.

## Archivos del reporte (sin emoji: el PDF usa las fuentes estándar)

export-title = Reporte de seguridad
export-generated = Generado el { $time } para { $entries ->
    [one] una entrada del inventario
   *[other] { $entries } entradas del inventario
}
export-filter = Filtro: { $level } o más, salvo vulnerabilidades explotadas
export-filter-none = Filtro: ninguno
export-section-affected = Problemas que afectan tu inventario
export-section-held = Retenidos por tu filtro, tus reglas o tus silencios
export-section-watched = Lo último de lo que seguís
export-none = Ninguno.
export-exploited = se sabe que está siendo explotada
export-sources = Datos: { $sources }
export-source-ok = { $name } actualizada el { $time }
export-source-syncing = { $name } en su primera sincronización
export-source-failing = { $name } con fallas

## Perfil del bot (se ve antes de /start; descripción de hasta 512 caracteres, corta de hasta 120)

bot-description = Un bot privado de alertas de seguridad. Mandale tus lockfiles y te avisa, sin ruido, de vulnerabilidades, exploits y paquetes maliciosos que afectan lo que usás. Esta instancia es privada: entrás con una invitación de su admin y después mandás /start con tu código.
bot-short-description = Alertas de vulnerabilidades que afectan lo que usás. Instancia privada: entrás con invitación.
button-copy-code = 📋 Copiar código

## /search

command-search = Buscar una vulnerabilidad por CVE, paquete o palabras
help-search =
    `/search <búsqueda>` encuentra historias que guarda el bot: por identificador (`/search CVE-2021-23337`, `/search GHSA-35jh-r3h4-6jhm`), por paquete (`/search lodash`) o por palabras del título.
    Cada resultado dice si te afecta, si tu configuración lo retiene, si es de algo que seguís o si no afecta tu inventario. Tocá un número para ver los detalles.
    El bot solo sabe lo que reportaron sus fuentes; que algo no aparezca no significa que sea seguro.
alias-search = buscar, busqueda, búsqueda, cve
search-usage = Mandá `/search <búsqueda>`: un CVE o GHSA, un paquete como `lodash` o palabras de un título.
search-header = 🔎 { $count ->
    [one] Un resultado para “{ $query }”:
   *[other] { $count } resultados para “{ $query }”:
}
search-none = Nada guardado coincide con “{ $query }”. El bot guarda lo que reportaron sus fuentes; probá con un CVE, un GHSA o el nombre de un paquete.
search-hint = Tocá un número para ver los detalles.
search-affects = ✅ te afecta
search-held = 🙈 te afecta, retenida por tu configuración
search-watched = 👀 de algo que seguís
search-not-affected = no afecta tu inventario
button-search = 🔎 Buscar
button-search-again = 🔎 Buscar otra vez
ask-search = Mandá un CVE, un GHSA, el nombre de un paquete o palabras de un título.
ask-search-placeholder = CVE-2021-23337

## /delivery

delivery-header = 📬 Cuándo te llega cada severidad (horas en { $zone }):
delivery-level = { $badge } { $level }: { $mode }
delivery-mode-instant = al instante
delivery-mode-hourly = un resumen por hora
delivery-mode-daily = un resumen diario a las { $time }
delivery-mode-off = apagado
delivery-quiet-none = 🌙 Sin horario silencioso.
delivery-quiet = 🌙 Horario silencioso: de { $from } a { $to }.
delivery-quiet-except = 🌙 Horario silencioso: de { $from } a { $to }, salvo { $except }.
delivery-usage = Tocá un modo abajo. `/help delivery` lista los comandos.
delivery-invalid = Esa configuración de entrega no es válida. Usá `/delivery <severidad> instant|hourly|daily HH:MM|off`, por ejemplo `/delivery medium daily 09:00`; `/delivery quiet HH:MM-HH:MM [except critical,high]`, `/delivery quiet off` o `/delivery reset`. Las severidades son critical, high, medium, low y unknown.
delivery-saved = ✅ Guardado.
delivery-rescheduled =
    { $count ->
        [one] Se reprogramó una alerta que ya estaba esperando.
       *[other] Se reprogramaron { $count } alertas que ya estaban esperando.
    }

## /timezone

command-timezone = Ver las horas en tu zona horaria
help-timezone =
    /timezone muestra tu zona horaria y la hora ahí. Todas las horas que te muestra el bot la usan: silencios, invitaciones, historial y actualización de los datos.
    Mandá `/timezone <ciudad o zona>`, por ejemplo `/timezone Buenos Aires` o `/timezone Europe/Madrid`; si coinciden varias zonas, tocá la tuya. `/timezone UTC` vuelve a UTC.
alias-timezone = hora, zona, horario
timezone-current = 🕐 Tu zona horaria: { $zone } · ahora { $now }
timezone-usage = Tocá “🔎 Buscar la mía” o mandá `/timezone <ciudad>`, por ejemplo `/timezone Madrid`.
timezone-set = ✅ Zona horaria: { $zone }.
timezone-choose = Varias zonas coinciden con “{ $query }”. Tocá la tuya:
timezone-unknown = Ninguna zona horaria coincide con “{ $query }”. Probá con una ciudad grande cerca tuyo, o con una zona como `Europe/Madrid`.
button-timezone-find = 🔎 Buscar la mía
ask-timezone = Mandá tu ciudad o tu zona horaria, por ejemplo Buenos Aires o Europe/Madrid.
ask-timezone-placeholder = Buenos Aires
