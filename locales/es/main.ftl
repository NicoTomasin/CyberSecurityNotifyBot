# SPDX-License-Identifier: AGPL-3.0-or-later
# Spanish translation of locales/en/main.ftl.

language-name = Español

## Command descriptions shown by /help

command-start = Unirte a esta instancia con un código
command-help = Ver los comandos que podés usar
command-about = Licencia, versión y código fuente
command-upload = Cómo mandar un manifiesto o lockfile
command-inventory = Ver, agregar o quitar entradas del inventario
command-report = Revisar ahora todo lo que te afecta
command-watch = Seguir una tecnología
command-unwatch = Dejar de seguir algo
command-watching = Ver y cambiar lo que seguís
command-rules = Ver tus reglas y fijar una severidad mínima
command-language = Ver o cambiar el idioma del bot
command-invite = Crear un código de invitación para una persona (admins)
command-subscribers = Ver los suscriptores (admins)
command-remove = Eliminar un suscriptor y sus datos (admins)

## Buttons

button-upload = 📤 Subir un archivo
button-inventory = 📦 Inventario
button-report = 📋 Reporte
button-watching = 👀 Seguidos
button-rules = ⚙️ Reglas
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
button-rules-reset = ↺ Volver a las reglas por defecto
button-watch-more = ➕ Seguir más
button-browse-catalog = 📚 Ver el catálogo

## /start

start-admin = Ahora sos admin de esta instancia.
start-member = ¡Bienvenido! Te uniste a esta instancia.
start-already-registered = Ya estás registrado. Mandá /help para ver los comandos.
onboarding =
    Qué guarda este bot sobre vos: tu ID de chat en esta plataforma, tu idioma, lo que seguís y el inventario que subís o agregás, reducido a nombres de componentes y versiones. Los archivos subidos nunca se guardan y el inventario no se agrupa por proyecto.
    Quien opera esta instancia puede leer esos datos. Empezá mandando un lockfile, o mandá /help.

## /help

help-header = Comandos que podés usar:
help-line = /{ $command } — { $description }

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
upload-bun-binary = El lockfile binario de Bun (bun.lockb) no está soportado. Bun 1.2 o posterior escribe el lockfile de texto bun.lock; con versiones anteriores corré “bun install --save-text-lockfile”. Después mandá bun.lock.

## /inventory

inventory-empty = Tu inventario está vacío. Mandá un lockfile o usá /inventory add <purl> <versión>.
inventory-header = 📦 { $count ->
    [one] Inventario · una entrada
   *[other] Inventario · { $count } entradas
}
inventory-no-version = (sin versión)
inventory-more = …y { $count } más.
inventory-usage = Buscá entradas con /inventory find <nombre>. Agregá con /inventory add <purl> [versión].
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
report-hint = Tocá un número para ver esa notificación tal como llegaría. Este reporte ignora lo que ya se te mandó y no registra nada.
report-hint-empty = Este reporte ignora lo que ya se te mandó y no registra nada.
report-usage = Usá /report, /report page <número> o /report show <historia>.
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
watch-usage = Tocá una tecnología para seguirla, o mandá /watch <nombre>, por ejemplo /watch Node.js.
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

rules-header = ⚙️ Tus reglas, en orden; decide la primera que coincide:
rules-header-default = ⚙️ Tus reglas (las de por defecto), en orden; decide la primera que coincide:
rule-notify = Avisar cuando { $conditions }.
rule-notify-min = Avisar cuando { $conditions }, si es { $level } o más.
rule-ignore = Ignorar cuando { $conditions }.
rules-min-severity = Severidad mínima: { $level }. Las vulnerabilidades explotadas siempre se avisan.
rules-min-severity-none = No hay severidad mínima.
rules-usage = Elegí una severidad mínima abajo, o usá /rules severity <nivel> y /rules reset.
rules-severity-set = Severidad mínima: { $level }. Las vulnerabilidades explotadas se siguen avisando.
rules-severity-off = Se quitó la severidad mínima.
rules-severity-invalid = “{ $level }” no es un nivel. Usá critical, high, medium, low u off.
rules-reset = Tus reglas volvieron a las de por defecto.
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
language-usage = Tocá un idioma, o usá /language <código>, por ejemplo /language en.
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

remove-usage = Uso: /remove <número de suscriptor>, como aparece en /subscribers.
remove-done = Se eliminó el suscriptor #{ $id } y sus datos.
remove-not-found = No existe el suscriptor #{ $id }.
remove-self = No podés eliminarte a vos mismo.

## Errors

error-permission-denied = Solo los admins pueden usar /{ $command }.
error-unknown-command = Comando desconocido. Mandá /help para ver los comandos.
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

command-mutes = Ver, agregar y quitar silencios
mutes-none = No tenés silencios.
mutes-header = 🔕 Tus silencios (tocá uno para quitarlo):
mutes-line = { $mute }
mutes-line-until = { $mute } hasta { $until }
mutes-usage = Usá /mutes add story <id>, entity <id>, component <purl> o version <purl@versión>, con una duración opcional como 7d; /mutes remove <número>.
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

command-status = Estado de las fuentes y contadores de la instancia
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
