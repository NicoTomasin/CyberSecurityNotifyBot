# SPDX-License-Identifier: AGPL-3.0-or-later
# Spanish translation of locales/en/main.ftl.

language-name = Español

## Command descriptions shown by /help

command-start = Unirte a esta instancia con un código, o abrir el menú
command-help = Qué hace cada comando; /help <comando> para el detalle
command-about = Versión, licencia y código fuente
command-upload = Mandar un lockfile o package.json para armar tu inventario
command-inventory = Los paquetes que se revisan por vos: ver, buscar, agregar, quitar
command-report = Qué te afecta ahora mismo y cómo arreglarlo
command-watch = Recibir novedades de una tecnología, como Node.js
command-unwatch = Dejar de recibir novedades de una tecnología
command-watching = Las tecnologías de las que recibís novedades
command-rules = Elegir qué alertas te llegan (severidad mínima)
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
button-severity-off = Sin mínimo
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
start-home = 🏠 ¿Qué querés hacer? Tocá un botón, o mandá /help para ver todos los comandos.
onboarding =
    Qué guarda este bot sobre vos: tu ID de chat en esta plataforma, tu idioma, lo que seguís y el inventario que subís o agregás, reducido a nombres de componentes y versiones. Los archivos subidos nunca se guardan y el inventario no se agrupa por proyecto.
    Quien opera esta instancia puede leer esos datos. Empezá mandando un lockfile, o mandá /help.

## /help

help-header = ❓ Ayuda
help-intro = Tocá un comando de abajo para ver cómo se usa, o mandá `/help <comando>`.
help-line = /{ $command } — { $description }
help-group-stack = 📦 Tu inventario
help-group-alerts = 🔔 Alertas
help-group-watching = 👀 Tecnologías
help-group-bot = ⚙️ Este bot
help-group-admin = 🛡 Admins
help-unknown-topic = No hay ningún comando llamado “{ $topic }”.
help-detail-header = ℹ️ /{ $command } — { $description }
help-help =
    /help lista los comandos por tema. Tocá uno, o mandá `/help <comando>`, para leer cómo funciona.
    También podés mandar una palabra como `/help alertas`; se muestra el comando más parecido.
help-about =
    Muestra la versión que está corriendo, la licencia (AGPL-3.0-or-later) y dónde conseguir el código fuente de esta instancia.
help-upload =
    Mandá un archivo en este chat para armar tu inventario: package-lock.json, npm-shrinkwrap.json, pnpm-lock.yaml, bun.lock o package.json.
    El archivo se lee una vez y nunca se guarda; solo se conservan nombres de paquetes y versiones.
    Los lockfiles listan los paquetes que instalás directamente y los que esos traen; el bot te pregunta si agregar todos (recomendado) o solo los directos.
    Unos minutos después llega un primer reporte con las vulnerabilidades conocidas que afectan esas versiones. Desde ahí, las nuevas llegan como alertas.
help-inventory =
    Tu inventario es la lista de paquetes y versiones que el bot revisa por vos. Se llena cuando mandás un archivo, y nada se quita solo.
    /inventory lo muestra por páginas; “✕ Quitar entradas” convierte cada entrada en un botón para quitarla.
    `/inventory find <nombre>` busca entradas, por ejemplo `/inventory find lodash`.
    `/inventory add <paquete> <versión>` agrega una a mano, por ejemplo `/inventory add pkg:npm/lodash 4.17.21`.
    `/inventory remove <paquete>` quita todas las versiones de un paquete; `/inventory clear` vacía el inventario después de preguntarte.
    Las alertas también tienen un botón “✕ Ya no uso …” que quita esa versión.
help-report =
    /report revisa ahora mismo todo lo que se sabe que te afecta: vulnerabilidades de tu inventario, de la más grave a la menos, y lo último de las tecnologías que seguís.
    Cada línea dice qué versión tenés y qué versión lo arregla. Tocá un número para ver esa alerta tal como llegaría.
    También dice cuántos problemas quedan retenidos por tu configuración de /rules y tus silencios, y si las fuentes de datos están al día.
    El reporte no marca nada como enviado, así que podés pedirlo las veces que quieras.
help-watch =
    Seguir una tecnología te trae sus novedades: lanzamientos de seguridad y vulnerabilidades de la tecnología misma, aunque no hayas mandado ningún archivo.
    /watch muestra el catálogo; tocá una para seguirla, o mandá `/watch <nombre>`, por ejemplo `/watch Node.js`.
    Las tecnologías que aparecen en tus archivos se siguen solas.
help-unwatch =
    `/unwatch <nombre>` deja de traerte novedades de una tecnología, por ejemplo `/unwatch Bun`. También podés tocar ✕ en /watching.
help-watching =
    /watching lista las tecnologías de las que recibís novedades, por páginas. “por tus archivos” marca las que salieron de una subida.
    Tocá ✕ para dejar de seguir una, o “➕ Seguir más” para abrir el catálogo.
help-rules =
    /rules decide qué alertas te llegan. Cada alerta tiene una severidad: 🔴 crítica, 🟠 alta, 🟡 media, 🟢 baja, ⚪ sin calificar.
    Por defecto te llegan: las vulnerabilidades que se sabe que están siendo explotadas, siempre; los paquetes de tu inventario con la versión afectada, desde media; los paquetes cuya versión no se conoce, desde alta; las novedades de las tecnologías que seguís, desde alta.
    La severidad mínima sube ese piso para todo, salvo las vulnerabilidades explotadas. Elegila con los botones, o mandá `/rules severity high`; `/rules severity off` la quita.
    `/rules reset` vuelve a la configuración por defecto.
    /report muestra cuántos problemas retiene tu configuración.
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

inventory-empty = Tu inventario está vacío. Mandá acá un lockfile o un package.json, o agregá un paquete con `/inventory add <paquete> <versión>`.
inventory-header = 📦 { $count ->
    [one] Inventario · una entrada
   *[other] Inventario · { $count } entradas
}
inventory-no-version = (sin versión)
inventory-more = …y { $count } más.
inventory-usage = Buscá un paquete con `/inventory find <nombre>`; `/help inventory` explica el resto.
inventory-edit-hint = Tocá una entrada para quitarla.
inventory-find-header = { $count ->
    [one] Una entrada coincide con “{ $query }”. Tocala para quitarla:
   *[other] { $count } entradas coinciden con “{ $query }”. Tocá una para quitarla:
}
inventory-find-none = Ninguna entrada coincide con “{ $query }”.
inventory-removed-entry = Se quitó { $entry }.
inventory-entry-gone = Esa entrada ya se había quitado.
inventory-clear-confirm = ¿Quitar las { $count } entradas de tu inventario? Vas a dejar de recibir alertas sobre ellas hasta que vuelvas a subir tus archivos.
inventory-added = Se agregó { $component } { $version }.
inventory-invalid = “{ $component }” no es una URL de paquete como pkg:npm/lodash.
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
    [one] Otro más queda retenido por tus reglas, la severidad mínima o tus silencios.
   *[other] { $count } más quedan retenidos por tus reglas, la severidad mínima o tus silencios.
}
report-watched = Lo último de lo que seguís:
report-sources = Datos: { $sources }
report-source-ok = ✅ { $name } ({ $time })
report-source-syncing = ⏳ { $name } (primera sincronización)
report-source-failing = ⚠️ { $name } (con fallas; ver /status)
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
watch-usage = Tocá una tecnología para seguirla, o mandá `/watch <nombre>`, por ejemplo `/watch Node.js`.
watch-all = Ya seguís todo lo del catálogo.
watch-unknown = “{ $query }” no está en el catálogo.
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

rules-header = 🔔 Qué alertas te llegan (tu configuración; decide la primera línea que aplica):
rules-header-default = 🔔 Qué alertas te llegan (configuración por defecto):
rule-notify = Avisar cuando { $conditions }.
rule-notify-min = Avisar cuando { $conditions }, si es { $level } o más.
rule-ignore = Ignorar cuando { $conditions }.
rules-min-severity = Severidad mínima: { $level }. Las vulnerabilidades explotadas te llegan siempre.
rules-min-severity-none = Severidad mínima: ninguna.
rules-usage = Subí la severidad mínima con los botones de abajo. `/help rules` explica cómo funciona.
rules-severity-set = ✅ Guardado.
rules-severity-off = ✅ Guardado: sin severidad mínima.
rules-severity-invalid = “{ $level }” no es un nivel. Usá critical, high, medium, low u off, por ejemplo `/rules severity high`.
rules-reset = ✅ Volviste a la configuración por defecto.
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
field-cvss = CVSS
field-epss = EPSS
notice-sources = { $count ->
    [one] Reportado por una fuente
   *[other] Reportado por { $count } fuentes
}
notice-link = Aviso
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
mute-scope-story = historia #{ $value }
mute-scope-entity = { $value }
mute-scope-component = { $value } (todas las versiones)
mute-scope-version = { $value }
action-details = ℹ️ Detalles
details-gone = Esa historia ya no está disponible.
details-identifiers = Identificadores: { $ids }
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
status-source-first-sync = { $name }: primera sincronización pendiente o en curso
status-source-healthy = { $name }: último éxito { $success } · { $items } ítems
status-source-failing = { $name }: { $failures } ejecuciones fallidas seguidas, la última { $failed }: { $error } · último éxito { $success } · { $items } ítems
alert-source-failing = La fuente { $name } falló { $failures } veces seguidas. Último error: { $error }. Sigue reintentando con espera creciente; mandá /status para ver el detalle.
