# rc-triage

Busca dependencias vulnerables en repositorios de GitHub con Trivy.

Estado: fases (a) a (e): escaneo de un repositorio o de todos los configurados, resultados
consolidados en JSON y CSV, reportes en Markdown y HTML, comparación con la ejecución anterior,
ejecución diaria con GitHub Actions, issues de GitHub y un correo al día.

## Guía desde cero

Al terminar esta guía, GitHub Actions (el servicio de GitHub que ejecuta tareas automáticas)
escanea tus repositorios una vez al día, mantiene una issue en cada repositorio afectado y te envía
un correo. Se configura con secretos y una variable de GitHub, sin modificar el código; solo cambiar
la hora de envío requiere editar el flujo.

Necesitas:

- `git` en tu equipo, para copiar el proyecto, actualizarlo y cambiar la hora de envío.
- Una cuenta de GitHub.
- Una cuenta de [Resend](https://resend.com), el servicio que envía el correo, y un dominio de
  correo tuyo que puedas verificar en él.

### 1. Crea tu copia privada

El **repositorio central** es tu copia de este proyecto: en él se ejecuta el flujo (la tarea
automática) y en él quedan los reportes. Tiene que ser privado. Un fork no sirve, porque el fork de
un repositorio público es público y la herramienta se detiene si el repositorio no es privado.

1. En GitHub, crea un repositorio privado y vacío: sin README, `.gitignore` ni licencia.
2. Copia el proyecto a ese repositorio:

   ```bash
   git clone --origin upstream --single-branch --branch main https://github.com/rogercastaneda/rc-triage-base.git rc-triage
   cd rc-triage
   git remote add origin <URL de tu repositorio privado>
   git push -u origin main
   ```

   `upstream` es el nombre con el que `git` recuerda el repositorio compartido y `origin`, el de tu
   copia. `--single-branch` hace que solo se traiga la rama `main`.
3. Comprueba que `main` es la rama por defecto de tu repositorio: GitHub solo programa y ofrece
   ejecutar a mano los flujos de esa rama.

El flujo queda programado desde ese momento. Si le toca ejecutarse antes de que termines la guía,
falla sin escanear nada, porque todavía no existe la variable del paso 6.

### 2. Trae las mejoras posteriores

Cuando quieras actualizar tu copia, desde su carpeta y en la rama `main`:

```bash
git fetch upstream
git log -p HEAD..upstream/main   # lo que vas a traer
git merge upstream/main
git push origin main
```

Revisa los cambios antes de unirlos: ese código se ejecutará con tus tokens. Si cambiaste la hora de
envío ([paso 7](#7-elige-la-zona-horaria-y-la-hora-de-envío)) y la mejora toca la misma línea, `git`
avisa de un conflicto: conserva tu línea `cron` y termina la unión. Tu configuración no está en los
archivos, así que no se sobrescribe. Si la mejora cambia `config.example.yaml`, revisa si tienes que
actualizar tu variable.

### 3. Crea un token por cuenta dueña

Un **dueño** es cada usuario u organización de GitHub que tiene repositorios que quieres revisar.
Necesitas un token (una clave de acceso) *fine-grained* por dueño, y el flujo admite hasta cinco.

Cada dueño crea el suyo desde su propia cuenta: según la documentación de GitHub, un token
*fine-grained* no puede acceder a los repositorios en los que solo eres colaborador y que pertenecen
a otra cuenta. Para esos repositorios, el token lo tiene que crear su dueño.

Para cada dueño:

1. Inicia sesión en GitHub con la cuenta dueña de los repositorios.
2. Abre el menú de tu foto de perfil → Settings → Developer settings → Personal access tokens →
   Fine-grained tokens → Generate new token.
3. Escribe un nombre y elige el vencimiento (*Expiration*). Anota la fecha.
4. En *Resource owner*, elige esa cuenta.
5. En *Repository access*, elige *Only select repositories* y marca los repositorios que quieres
   revisar. Serán los que selecciones en `include`.
6. En *Permissions*, añade estos permisos de repositorio y ningún otro:

   | Permiso | Valor | Para qué |
   |---|---|---|
   | Contents | Read-only | Clonar el repositorio |
   | Metadata | Read-only (obligatorio) | Listar los repositorios y comprobar que son privados |
   | Issues | Read and write | Crear la etiqueta y mantener la issue |

7. Pulsa *Generate token* y copia el valor: GitHub no lo vuelve a mostrar.

Ten en cuenta:

- La cuenta que crea el token figura como autora de las issues.
- Quien no administre el repositorio central tiene que entregar su token, por un canal seguro, a
  quien sí lo haga. Nunca escribas un token en un archivo ni en la variable del paso 6.
- Un token sin `Issues: Read and write` sirve para escanear, pero no para las issues: el paso de las
  issues falla cuando GitHub le niega el acceso.
- Cada repositorio en el que quieras una issue debe ser privado y tener las issues activadas
  (Settings → General → Features de ese repositorio). La etiqueta `rc-triage` la crea el flujo.

### 4. Guarda los tokens como secretos

En tu repositorio central, en Settings → Secrets and variables → Actions, crea un secreto del
repositorio por cada token, con los nombres `TOKEN_1`, `TOKEN_2`, `TOKEN_3`, `TOKEN_4` y `TOKEN_5`.
Crea solo los que necesites y apunta qué dueño va en cada uno: lo escribirás en el paso 6. El valor
de un secreto no se puede volver a leer.

Guarda todos los tokens antes de la primera ejecución. Un dueño sin token en la línea base (la
primera ejecución, con la que se comparan las siguientes) tendrá después todos sus hallazgos como
nuevos.

Opcional, si ya tienes un secreto con otro nombre: crea una variable del repositorio llamada
`TOKEN_1_SECRET` cuyo valor sea ese nombre, por ejemplo `TOKEN_DE_EJEMPLO`, y la casilla 1 leerá
ese secreto en lugar de `TOKEN_1`. Lo mismo vale con `TOKEN_2_SECRET` a `TOKEN_5_SECRET`. En la
configuración, `token_env` sigue siendo `TOKEN_1` a `TOKEN_5`.

El flujo calcula el nombre de cada secreto al ejecutarse, también si no creas esas variables. Por
eso es posible que GitHub entregue al ejecutor (la máquina que corre el flujo) todos los secretos
del repositorio, aunque cada paso solo recibe los que declara en `env`. En este proyecto no se ha
comprobado.

### 5. Configura Resend

1. Crea tu cuenta en Resend.
2. Añade tu dominio y verifícalo siguiendo las indicaciones de Resend. La dirección del remitente
   tiene que ser de ese dominio.
3. Crea una [clave](https://resend.com/api-keys) con permiso solo de envío (*sending access*), para
   ese dominio.
4. Guárdala en tu repositorio central como secreto del repositorio `RESEND_API_KEY`. Mientras
   contenga `PENDIENTE` o esté vacío, el paso del correo falla siempre que falte enviar el correo
   del día.

El token con el que se publican los reportes lo crea GitHub en cada ejecución: no tienes que
configurarlo.

### 6. Crea la variable `RC_TRIAGE_CONFIG`

Toda la configuración es un texto en formato YAML que se guarda en una variable del repositorio.

1. Copia el contenido de [`config.example.yaml`](config.example.yaml) en un editor.
2. Cambia los valores ficticios: en `owners`, el `name` de cada dueño, su `token_env` (el secreto
   del paso 4) y sus repositorios en `include`; en `notifications`, `sender`, `recipients` y
   `timezone`. Borra los dueños que no uses. El significado de cada clave está en
   [Configuración](#configuración).
3. En tu repositorio central, en Settings → Secrets and variables → Actions, en el apartado de
   variables (*Variables*), crea una variable del repositorio llamada `RC_TRIAGE_CONFIG` y pega el
   texto completo como valor.

Tiene que ser una variable, no un secreto. Su valor no se oculta: aparece en el registro de las
ejecuciones, así que no escribas en ella ningún token ni clave.

### 7. Elige la zona horaria y la hora de envío

La **zona horaria** es `notifications.timezone`, un nombre de la base de datos IANA escrito con sus
mayúsculas (`UTC`, `America/Bogota`, `Europe/Madrid`). Sin la clave es `UTC`. Decide cuándo empieza
un día, y sale como máximo un [correo](#correo) por día.

La **hora de envío** es la línea `cron` de `.github/workflows/rc-triage.yml`:

```yaml
    - cron: "43 14 * * *"
```

Los dos primeros números son el minuto y la hora, siempre en UTC: ese valor significa las 14:43 UTC
todos los días. El correo llega después, cuando termina el escaneo. Para cambiarla:

1. Pasa a UTC la hora local que quieres. Por ejemplo, las 08:17 en una zona UTC-5 son las 13:17 UTC:
   `"17 13 * * *"`.
2. Cambia solo esos dos números. Evita el minuto 0, porque GitHub retrasa más las ejecuciones
   programadas al comienzo de cada hora, y deja los tres asteriscos.
3. Haz commit y push a `main`.

Ten en cuenta:

- La hora del `cron` no sigue el horario de verano: en una zona que lo tenga, la hora local de envío
  cambia una hora parte del año.
- Elige una hora lejos de la medianoche de tu zona. Una ejecución retrasada que pase de medianoche
  cuenta como del día siguiente.
- Si cambias `timezone` cuando ya hay correos enviados, ese día puede salir un correo de más o
  ninguno, o fallar el paso del correo si Resend recibió en las últimas 24 horas otro distinto con
  la misma fecha (ver [envíos duplicados](#envíos-duplicados)).

### 8. Haz la primera ejecución a mano

En tu repositorio central: Actions → `rc-triage` → Run workflow → rama `main`. Debes ver esto:

- El paso `Preparar la configuración` es correcto. Si la variable falta o no es válida, la ejecución
  falla en ese paso con el motivo y no se escanea nada: corrígela y ejecuta otra vez.
- Una advertencia de línea base y, al terminar, una rama `reports` con los
  [reportes](#leer-los-reportes).
- En el resumen de la ejecución, ningún repositorio fallido. Un dueño que figure como `dueño/*` en
  `failed` suele indicar que su secreto está vacío o su token no es válido; un repositorio fallido,
  que su token no llega a él.
- Una issue en cada repositorio privado con [hallazgos accionables](#avisos-issues-y-correo).
- El correo del día, con un primer resumen. Mira también la carpeta de correo no deseado.

A partir de ahí el flujo se ejecuta solo cada día. Otra ejecución el mismo día actualiza reportes e
issues, pero no envía otro correo. Ver [resultado de una ejecución](#resultado-de-una-ejecución).

### 9. Ajusta las notificaciones de GitHub

Quien siga (*watch*) un repositorio puede recibir notificaciones de GitHub cuando rc-triage crea o
actualiza su issue. Si te basta con el correo diario, cambia la opción *Watch* de cada repositorio
afectado para no recibirlas y pide lo mismo a quienes lo sigan.

### 10. Renueva los tokens vencidos

Cuando un token vence o se revoca, su dueño aparece como `dueño/*` en `failed` con un error HTTP
401, sus hallazgos quedan `not_updated` y sus issues quedan como estaban. La ejecución no falla por
eso: muestra una advertencia y el correo destaca el fallo.

1. El dueño genera un token nuevo como en el [paso 3](#3-crea-un-token-por-cuenta-dueña).
2. Actualiza el mismo secreto con el valor nuevo.
3. Ejecuta el flujo a mano.

### 11. Añade un dueño o un repositorio

Un repositorio de un dueño que ya está:

1. Añádelo a los repositorios del token de su dueño (*Repository access*).
2. Si quieres su issue, comprueba que es privado y tiene las issues activadas.
3. Añádelo a su `include` en la variable `RC_TRIAGE_CONFIG`, salvo que ya lo seleccione un patrón.

Un dueño nuevo:

1. Crea su token ([paso 3](#3-crea-un-token-por-cuenta-dueña)).
2. Guárdalo en un secreto libre entre `TOKEN_1` y `TOKEN_5`.
3. Añade en `owners`, dentro de la variable, un elemento con su `name` y ese `token_env`.

No hay que tocar el flujo. Admite cinco tokens como máximo; como cada token *fine-grained* es de un
solo dueño, son cinco dueños. Para quitar un dueño, borra su elemento de `owners` y su secreto. El
cambio se aplica en la siguiente ejecución.

## Requisitos

- `git`
- [`uv`](https://docs.astral.sh/uv/)
- Python 3.12 o superior
- [`trivy`](https://trivy.dev/), probado con la versión 0.76.2
- Un token de GitHub en una variable de entorno, o `gh` con sesión iniciada

Estos requisitos son para ejecutarlo en tu equipo. El flujo de
[GitHub Actions](#ejecución-automática-en-github) instala sus propias herramientas y no los
necesita.

## Instalación

Desde la carpeta del proyecto:

```bash
uv sync
uv run rc-triage --help
```

La única dependencia de ejecución es PyYAML.

## Uso

`run` y `notify` leen por defecto `config.yaml`, que es local y `git` lo ignora. Créalo desde la
carpeta del proyecto y cambia sus valores ficticios por los tuyos:

```bash
cp config.example.yaml config.yaml
```

### Todos los repositorios configurados: `run`

```bash
uv run rc-triage run
uv run rc-triage run --config otra.yaml --output-dir resultados
```

| Opción | Efecto | Por defecto |
|---|---|---|
| `--config` | Archivo de configuración | `config.yaml` |
| `--output-dir` | Carpeta de resultados | `out` |
| `--unattended` | [Modo desatendido](#tokens), para ejecutarlo sin una persona delante | Desactivado |

Las rutas son relativas a la carpeta desde la que ejecutas el comando. El comando hace esto:

1. Lee el `findings.json` de la carpeta de resultados, si existe, para compararlo al final. Si
   existe y no se puede leer o interpretar, se detiene aquí con el código 2.
2. Descarga la base de datos de Trivy, una sola vez, en la caché de Trivy.
3. Lista con la API de GitHub los repositorios que alcanza cada token: propios, como colaborador y
   de organizaciones.
4. Clona cada repositorio seleccionado sin historial en una carpeta temporal y lo escanea, con
   hasta `concurrency` repositorios en paralelo.
5. Compara con la ejecución anterior y escribe `findings.csv`, `repositories.csv`, `report.md`,
   `report.html` y, en último lugar, `findings.json`.

El avance sale por la salida de errores y al final se imprime un resumen. En ese resumen las
columnas de severidad cuentan solo producción, `DESARROLLO` cuenta los hallazgos de desarrollo y un
guion indica que no se analizó nada. La tabla solo cuenta lo detectado en esta ejecución; debajo
aparecen los hallazgos nuevos, resueltos y sin actualizar.

### Un repositorio: `scan`

```bash
uv run rc-triage scan dueño/nombre
uv run rc-triage scan dueño/nombre --branch main
```

| Opción | Efecto | Por defecto |
|---|---|---|
| `--branch` | Rama a escanear | Rama por defecto del repositorio |
| `--output-dir` | Carpeta de resultados | `out` |
| `--token-env` | Variable con el token de GitHub | `GITHUB_TOKEN` |

`scan` no lee `config.yaml`. Escribe `<dueño>__<nombre>.json` en la carpeta de resultados.

### Vista previa de los avisos: `notify`

```bash
uv run rc-triage notify
uv run rc-triage notify --output-dir resultados --preview-dir resultados/vista-2
uv run rc-triage notify --state notifications.json --date 2026-12-02
```

| Opción | Efecto | Por defecto |
|---|---|---|
| `--output-dir` | Carpeta con el `findings.json` de un `run` | `out` |
| `--preview-dir` | Carpeta donde escribir; debe estar vacía o no existir | `preview`, dentro de la de resultados |
| `--config` | Archivo de configuración, con `notifications` | `config.yaml` |
| `--state` | Un `notifications.json` con lo que informó el último correo | Ninguno: es el primer correo |
| `--date` | Día del correo, `AAAA-MM-DD` | Hoy en `notifications.timezone` |
| `--repository` | Repositorio central para los enlaces a los reportes | `dueno/repositorio-central` |

No llama a GitHub ni a Resend, no necesita tokens ni claves y no tiene ninguna opción para enviar:
eso solo lo hace el [flujo](#ejecución-automática-en-github). Escribe:

| Archivo | Contenido |
|---|---|
| `issues/<dueño>__<nombre>.md` | Cuerpo de la issue que iría en cada repositorio afectado |
| `issues.txt` | Archivo, título y tamaño de cada una |
| `email.txt`, `email.html` | El correo, solo si el estado no indica que el de ese día ya se envió |
| `notifications.json` | Lo que quedaría registrado tras enviarlo, solo si hay correo; sirve como `--state` |

Sigue las mismas reglas del [correo](#correo) que el flujo. Si el estado tiene la fecha pedida, no
escribe el correo y lo dice. Como no consulta las [issues](#issues) existentes, muestra como nuevas
todas las de repositorios afectados, no dice cuáles se actualizarían, reabrirían o cerrarían y el
correo no enlaza ninguna. Tampoco comprueba que cada repositorio sea privado y tenga las issues
activadas. Los repositorios cuyo análisis falló no tienen archivo: la salida los nombra, porque su
issue quedaría como está.

## Configuración

La configuración es el mismo texto en los dos sitios: en tu equipo, el archivo `config.yaml`; en
GitHub Actions, la variable del repositorio `RC_TRIAGE_CONFIG`
([paso 6](#6-crea-la-variable-rc_triage_config)). Cambiar uno no cambia el otro.
[`config.example.yaml`](config.example.yaml) es el punto de partida, y este ejemplo usa además las
claves opcionales:

```yaml
concurrency: 4
exclude_archived: true
exclude_forks: true
severity_min: MEDIUM

notifications:
  severity_min: HIGH
  assignee: mi-usuario
  sender: avisos@mi-dominio.com
  recipients:
    - yo@example.com
  timezone: Europe/Madrid

owners:
  - name: mi-usuario
    token_env: TOKEN_1
    include:
      - tienda
      - api-*
    exclude:
      - "*-legacy"
    branches:
      tienda: develop
```

Claves generales:

| Clave | Valor | Por defecto |
|---|---|---|
| `owners` | Lista de dueños, con al menos uno | Obligatoria |
| `concurrency` | Entero de 1 a 16: repositorios en paralelo | `4` |
| `exclude_archived` | `true` o `false`: omite los repositorios archivados | `true` |
| `exclude_forks` | `true` o `false`: omite los forks | `true` |
| `severity_min` | `LOW`, `MEDIUM`, `HIGH` o `CRITICAL`: severidad mínima que listan los reportes | `MEDIUM` |
| `notifications` | [Avisos](#avisos-issues-y-correo). Sin ella, `run` funciona y los avisos fallan; el flujo la exige | Ninguna |

Claves de `notifications`:

| Clave | Valor | Por defecto |
|---|---|---|
| `sender` | Dirección del remitente, en un dominio verificado en Resend. Solo la dirección | Obligatoria |
| `recipients` | Lista de 1 a 50 direcciones | Obligatoria |
| `assignee` | Usuario de GitHub al que se asignan las issues; necesita acceso a cada repositorio | Nadie |
| `severity_min` | `LOW`, `MEDIUM`, `HIGH` o `CRITICAL`: severidad mínima de un hallazgo accionable. Es independiente de la de los reportes | `HIGH` |
| `timezone` | Zona horaria IANA, con sus mayúsculas (`UTC`, `Europe/Madrid`): su día natural es el día de un [correo](#correo) | `UTC` |

Claves de cada elemento de `owners`:

| Clave | Valor | Por defecto |
|---|---|---|
| `name` | Usuario u organización de GitHub. No se puede repetir, sin distinguir mayúsculas | Obligatoria |
| `token_env` | Nombre de la variable de entorno con el token del dueño, para escanear sus repositorios y escribir sus issues (mayúsculas, dígitos y `_`, sin empezar por dígito). Nunca el token. En el flujo solo se admiten `TOKEN_1` a `TOKEN_5`, así que hay que indicarlo | `GITHUB_TOKEN` |
| `include` | Lista de nombres o patrones (`*`, `?`, `[abc]`). Con `[]` no se selecciona nada | `["*"]` |
| `exclude` | Lista de nombres o patrones. Tiene prioridad sobre `include` | `[]` |
| `branches` | Mapa de nombre exacto de repositorio a rama. El valor se pasa a `git clone --branch` | Rama por defecto |

Los nombres y patrones se escriben sin el dueño y no distinguen mayúsculas. Una clave desconocida
es un error.

Solo se seleccionan los repositorios cuyo dueño es `name` y que aparecen en el listado del token.
Un repositorio público de terceros no aparece en ese listado: usa `scan`.

Lo que no se escanea deja rastro:

| Caso | Dónde queda |
|---|---|
| No se pudo listar con el token de un dueño | Repositorio `dueño/*` con estado `failed` |
| Un nombre literal de `include` no aparece en el listado y no está en `exclude` | Repositorio `dueño/nombre` con estado `failed` |
| Un patrón de `include` no coincide con ningún repositorio del listado | Aviso |
| Un repositorio seleccionado se omite por archivado o por ser fork | Aviso |
| Hay una rama configurada para un repositorio que no se selecciona | Aviso |

Lo que descartas con `exclude`, o no incluyes en `include`, no aparece en los resultados.

## Tokens

1. Se usa el valor de la variable indicada en `token_env` (`run`) o en `--token-env` (`scan`).
2. Si está vacía, se pide el token a la sesión activa con `gh auth token`. Esto también ocurre en
   `run` para cada dueño cuya variable falte, así que ese dueño se consulta con tu sesión de `gh`.
3. Si no hay ninguno, `run` marca el dueño como `failed` y `scan` clona sin autenticación, lo que
   solo sirve para repositorios públicos.

El token necesita poder listar los repositorios y leer su contenido. En el flujo, además, escribe
las [issues](#issues) de los repositorios de su dueño, así que necesita `Issues: Read and write`
(ver [crear los tokens](#3-crea-un-token-por-cuenta-dueña)). El paso de las issues solo lee la
variable: nunca usa `gh`.

En tu equipo `token_env` puede ser cualquier nombre. En el flujo es `TOKEN_1` a `TOKEN_5`, y cada
una recibe el [secreto](#4-guarda-los-tokens-como-secretos) correspondiente.

El modo desatendido (`run --unattended`) cambia los pasos 2 y 3. Se activa solo con esa opción,
nunca según el entorno:

- No se usa `gh`.
- Si la variable de un dueño está vacía, no existe o contiene `PENDIENTE`, ese dueño queda como
  `failed`, con un motivo que nombra la variable y no muestra su valor. Los demás se escanean.

## Resultados

`run` sobrescribe estos archivos y no escribe uno por repositorio:

| Archivo | Contenido |
|---|---|
| `findings.json` | Conjunto de datos completo y base de la siguiente comparación |
| `findings.csv` | Hallazgos |
| `repositories.csv` | Estado de cada repositorio |
| `report.md` | Reporte en Markdown |
| `report.html` | Reporte en un único archivo HTML, con filtros |

`scan` sobrescribe `<dueño>__<nombre>.json`. Las fechas están en UTC y en formato ISO 8601.

### Estados

| Estado | Significado |
|---|---|
| `ok` | Se analizó al menos un archivo de dependencias y no se detectó ninguno pendiente. Revisa las limitaciones |
| `partial` | Se analizó algo, pero lo que figura en `uncovered_manifests` quedó sin analizar o analizado en parte. No significa que esté limpio |
| `no_coverage` | No se analizó ningún archivo de dependencias. No significa que esté limpio |
| `failed` | No se analizó: falló el listado, el acceso, el clonado o el escaneo, o se superó un límite de tiempo. El motivo está en `error` |

En `uncovered_manifests` aparece:

- Un manifiesto sin un lockfile compatible analizado en su carpeta o en una superior:
  `package.json`, `composer.json`, `pyproject.toml`, `Pipfile`, `Cargo.toml`, `Gemfile`,
  `pubspec.yaml`, `Podfile`, `build.gradle` y `build.gradle.kts`.
- Un archivo de dependencias presente que Trivy no analizó, porque no lo pudo leer, no lo admite o
  no encontró dependencias: `package-lock.json`, `npm-shrinkwrap.json`, `pnpm-lock.yaml`,
  `yarn.lock`, `bun.lock`, `bun.lockb`, `composer.lock`, `poetry.lock`, `uv.lock`, `pdm.lock`,
  `pylock.toml`, `Pipfile.lock`, `requirements*.txt`, `Cargo.lock`, `Gemfile.lock`,
  `pubspec.lock`, `Podfile.lock`, `*gradle.lockfile`, `go.mod`, `packages.lock.json`,
  `packages.config`, `mix.lock`, `Package.resolved` y `conan.lock`.
- Aunque se hayan analizado, todo `pom.xml`, `Pipfile.lock` y `packages.config`, porque pueden
  faltar dependencias (ver limitaciones).
- `.gitmodules`, porque los submódulos no se clonan.

No se revisan para esta lista las rutas dentro de `node_modules` o `vendor`.

### Comparación con la ejecución anterior

La comparación usa el `findings.json` de la misma carpeta de resultados. Dos hallazgos son el mismo
si coinciden `repo` (sin distinguir mayúsculas), `lockfile`, `package` y `vulnerability_id`. La
versión instalada no cuenta: actualizar a una versión que sigue siendo vulnerable no resuelve ni
crea un hallazgo. Tampoco cuentan la severidad ni `dev`.

| Estado del hallazgo | Cuándo |
|---|---|
| `new` | No estaba en la ejecución anterior |
| `existing` | Ya estaba, o no hay ejecución anterior (línea base) |
| `not_updated` | Estaba, no aparece ahora y no se puede afirmar que se haya resuelto. Se conserva con sus datos y su fecha originales |

Un hallazgo que ya no aparece:

| Situación de su repositorio | Resultado |
|---|---|
| Estado `ok` y se escaneó la rama en la que se vio | Resuelto |
| Estado `failed`, `partial` o `no_coverage` | `not_updated` |
| No se pudo listar su dueño (`dueño/*` en `failed`) | `not_updated`, y los repositorios ya conocidos del dueño figuran como `failed` |
| Se escaneó otra rama | `not_updated` |
| No está en los resultados: lo quitaste de la configuración, lo omite un filtro o no aparece en el listado | No cuenta como resuelto ni se conserva. El repositorio figura en `removed_repositories` |

Consecuencias:

- Un hallazgo `not_updated` sigue así todas las ejecuciones que haga falta. Deja de estarlo cuando
  vuelve a aparecer, cuando un escaneo completo de su rama ya no lo ve, o cuando su repositorio
  sale de los resultados.
- La rama que se compara es la del hallazgo, no la de la ejecución anterior. Si cambias de rama para
  siempre (por ejemplo, de `master` a `main`), lo que no exista en la rama nueva se queda como
  `not_updated` hasta que quites el repositorio durante una ejecución o borres esas entradas del
  JSON.
- Un repositorio `partial` no resuelve hallazgos. Los que contienen `.gitmodules`, `pom.xml`,
  `Pipfile.lock` o `packages.config` siempre son `partial`.
- Un repositorio que aparece por primera vez, o que vuelve después de haber salido de los
  resultados, tiene sus hallazgos como `new`.
- Un hallazgo de desarrollo que pasa a producción no es `new`.
- Cada carpeta de resultados guarda su propia historia. Ejecutar otra configuración sobre `out`
  descarta los repositorios que no incluya: usa `--output-dir` para las pruebas.

### Reportes

`report.md` y `report.html` contienen: los repositorios sin análisis completo, los avisos, los
totales por severidad, los diez repositorios más afectados, los hallazgos de producción y de
desarrollo por separado (primero los que tienen corrección), los resueltos, los repositorios que
dejaron de analizarse y el estado de todos los repositorios.

- `severity_min` solo afecta a las listas de hallazgos y de resueltos, y el reporte indica cuántos
  oculta. Los totales y los conteos por repositorio incluyen todo. `UNKNOWN` nunca se oculta.
- Los totales incluyen los hallazgos `not_updated`.
- En un repositorio que no está en estado `ok`, un conteo en cero se muestra como un guion.
- Los enlaces solo se crean para direcciones `http` y `https`.
- La tabla del HTML se filtra por severidad, repositorio, entorno y hallazgos nuevos. Sin
  JavaScript se ven todos los hallazgos, sin filtros.
- El HTML es un solo archivo que no carga recursos externos. Ábrelo en el navegador.

### `findings.json`

| Campo | Contenido |
|---|---|
| `generated_at` | Fecha de la ejecución |
| `scanner` | `version` de Trivy y `db_updated_at` de su base de datos |
| `summary` | `repositories`, `statuses` (cantidad por estado), `findings` y `production_findings` |
| `comparison` | `baseline`, `previous_generated_at` (`null` en la línea base), las cantidades `new`, `not_updated` y `resolved`, y `removed_repositories` con `repo` y `findings` |
| `repositories` | Un elemento por repositorio, ordenados por nombre |
| `findings` | Hallazgos, incluidos los `not_updated`: primero producción, luego con corrección, luego mayor severidad |
| `resolved` | Hallazgos resueltos respecto a la ejecución anterior, con los datos que tenían y sin `state`. No pasan a la siguiente ejecución |
| `notices` | Avisos con `repo` y `reason` |

El formato anterior, sin `comparison`, `resolved` ni `state`, sirve como ejecución anterior.

Cada elemento de `repositories` tiene:

| Campo | Contenido |
|---|---|
| `repo` | `dueño/nombre`, o `dueño/*` si falló el listado |
| `status` | `ok`, `partial`, `no_coverage` o `failed` |
| `scanned_at` | Fecha del escaneo, la misma para toda la ejecución |
| `branch`, `commit` | Lo escaneado. Con `failed`, `commit` va vacío y `branch` solo tiene la rama pedida, si la había |
| `targets` | Archivos analizados: `lockfile`, `ecosystem`, `packages` y `dev_packages` |
| `uncovered_manifests` | Rutas sin analizar o analizadas en parte |
| `error` | Motivo del fallo; vacío en los demás estados |

Cada elemento de `findings`, y cada fila del CSV, tiene en este orden:

| Campo | Contenido |
|---|---|
| `repo` | `dueño/nombre` |
| `branch` | Rama escaneada |
| `lockfile` | Ruta del archivo analizado |
| `ecosystem` | Tipo según Trivy (`npm`, `pnpm`, `composer`, `uv`, etc.) |
| `package` | Paquete afectado |
| `installed_version` | Versión instalada |
| `fixed_version` | Versiones corregidas tal como las informa Trivy; puede ir vacío |
| `has_fix` | Hay versión corregida, o Trivy marca el hallazgo como `fixed` |
| `vulnerability_id` | Identificador, por ejemplo un CVE |
| `vendor_ids` | Otros identificadores, como GHSA |
| `severity` | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW` o `UNKNOWN` |
| `title` | Título; puede ir vacío |
| `url` | Enlace de referencia; puede ir vacío |
| `dev` | Dependencia de desarrollo según Trivy |
| `scanned_at` | Fecha del escaneo en el que se vio por última vez |
| `state` | `new`, `existing` o `not_updated`. Solo en `findings.json` y `findings.csv` de `run` |

Si pides una etiqueta con `branches`, `branch` guarda su nombre.

### `findings.csv`

Una fila por hallazgo. `vendor_ids` va separado por espacios y los booleanos como `true` o `false`.
Se antepone un apóstrofo a las celdas que una hoja de cálculo podría tratar como fórmula.

El CSV solo contiene hallazgos: un repositorio sin ellos no tiene filas. Revisa siempre
`repositories.csv` antes de dar un repositorio por limpio.

### `repositories.csv`

Una fila por repositorio, con estas columnas: `repo`, `status`, `branch`, `commit`, `scanned_at`,
`findings`, `production_findings`, `new_findings`, `not_updated_findings`, `uncovered_manifests`
(separadas por `; `) y `error`.

`findings`, `production_findings` y `new_findings` cuentan lo detectado en esta ejecución;
`not_updated_findings`, lo conservado de ejecuciones anteriores. Si el estado no es `ok`, los tres
primeros quedan vacíos en lugar de cero.

### Resultado de `scan`

Un solo objeto con los campos de un elemento de `repositories`, más `findings` y `scanner`
(`null` si el estado es `failed`).

## Avisos: issues y correo

Las issues y el correo cuentan solo los hallazgos **accionables**: dependencia de producción
(`dev: false`), severidad igual o superior a `notifications.severity_min` y con corrección.
`UNKNOWN` nunca lo es. El correo los llama pendientes. No se avisa de un paquete que solo tiene una
versión más nueva. En Rust, las dependencias de desarrollo cuentan como producción (ver
[limitaciones](#limitaciones)). Los hallazgos `not_updated` siguen contando.

Dos hallazgos son el mismo con el criterio de la
[comparación](#comparación-con-la-ejecución-anterior). Si hay varias copias instaladas, basta con
que una sea accionable. Las issues y el correo cuentan cada hallazgo una sola vez; los reportes
cuentan una fila por copia instalada, así que sus cifras pueden ser mayores.

### Issues

Hay una issue por repositorio afectado, en ese mismo repositorio, con la etiqueta `rc-triage` y el
título `Dependencias vulnerables en <nombre> (<dueño>)`. Se escribe con el token de su dueño
(`token_env`), que figura como autor, y quien siga (*watch*) el repositorio puede recibir
notificaciones de GitHub. El cuerpo agrupa por paquete: archivo, versiones instaladas,
identificadores con su severidad y versiones corregidas, y enlaza los reportes publicados en el
repositorio central; para abrirlos hace falta acceso a ese repositorio. La etiqueta se crea en cada
repositorio cuando hace falta.

Antes de escribir se comprueba cada repositorio:

| Caso | Qué pasa | El paso |
|---|---|---|
| Su análisis falló, o no se pudo listar su dueño (`dueño/*`) | No se consulta y su issue queda como estaba. El correo ya informa el fallo | Advierte |
| No es privado (público o interno) | No se abre ni se edita ninguna issue: publicaría sus vulnerabilidades. El correo sigue informando sus pendientes y fallos | Advierte |
| Tiene las issues desactivadas | No se escribe | Advierte |
| No se puede confirmar que sea privado | No se escribe | Falla |
| No se pueden listar todas sus issues | No se crea ni se edita nada en él | Falla |
| No se puede crear la etiqueta o escribir la issue | Queda para la siguiente ejecución | Falla |
| La variable del token está vacía, no existe o contiene `PENDIENTE` | No se consulta | Falla |

El problema de un repositorio no detiene a los demás (para los límites de uso, ver
[límites](#límites-de-tiempo-y-de-la-api)). Cada fallo se informa con el nombre del repositorio. Si
GitHub niega el acceso (HTTP 401, 403 o 404) o la variable no tiene un token, el mensaje dice qué
variable necesita `Issues: Read and write`, nunca su valor.

En los repositorios que pasan la comprobación:

| Situación del repositorio | Qué pasa con su issue |
|---|---|
| Tiene accionables y no hay issue | Se crea y, si configuras `assignee`, se le asigna |
| Tiene accionables y la issue está abierta | Se actualiza si cambió; si no, no se escribe nada |
| Tiene accionables y la issue está cerrada | Se reabre la misma, aunque la hayas cerrado tú |
| Sin accionables y estado `ok` | Se cierra como completada |
| Sin accionables y estado `partial` o `no_coverage` | Sigue abierta y lo dice |

La issue de un repositorio que no está en los resultados (lo quitaste o lo omite un filtro) no se
consulta ni se toca.

- La issue se reconoce por una marca oculta, `<!-- rc-triage:repo=dueño/nombre -->`, en la primera
  línea. Con la etiqueta puesta basta con que esté en una línea propia; sin la etiqueta, solo vale
  la primera línea. Si borras la marca, se creará otra issue. Los pull requests nunca se toman por
  la issue.
- Si dos issues de un repositorio llevan su marca, no se toca ninguna y el paso falla.
- El título, el texto y la etiqueta `rc-triage` los mantiene el flujo: lo que escribas se
  sobrescribe. Los comentarios, otras etiquetas y los cambios de asignación se respetan; el
  usuario de `assignee` solo se vuelve a añadir al reabrir.
- Todo texto de terceros (paquetes, versiones, identificadores, rutas y ramas) va como código, así
  que no menciona a nadie, no enlaza otros repositorios y no inserta formato.
- El cuerpo no pasa de 65 000 bytes (GitHub admite 65 536). Si no cabe, se omiten paquetes enteros,
  empezando por los menos severos, y la issue dice cuántos.
- Antes de hacer público un repositorio, borra su issue: se publicaría con él y el flujo ya no
  podría editarla ni cerrarla.
- Las issues sobre otros repositorios que una versión anterior creó en el repositorio central no se
  tocan: ciérralas a mano.

### Correo

Sale un correo al día, y solo uno. El día es el día natural en la zona horaria de
`notifications.timezone` (`UTC` si no la indicas), con su horario de verano si lo tiene. Si la
configuración no se puede leer, no hay día y no se envía nada.

| Situación | Qué pasa |
|---|---|
| El correo del día aún no se envió | Se envía, aunque nada haya cambiado. Vale igual para una ejecución manual |
| El correo del día ya se envió | No se envía nada ni se guarda nada |
| No hay estado de los avisos (la primera vez) | El correo es un primer resumen, sin nuevos ni resueltos |

El correo (texto y HTML, con las mismas frases) contiene:

- Un asunto que empieza por `rc-triage <fecha>:`, dice cuántos repositorios hay por actualizar y
  añade los hallazgos nuevos, los resueltos y los fallos cuando los hay. Solo dice `todo al día` si
  todos los repositorios se analizaron con estado `ok` y no queda nada pendiente. Sin nada
  pendiente y con repositorios parciales o sin cobertura, dice cuántos son.
- Una frase que define qué cuenta como pendiente.
- Primero, los repositorios y dueños que fallaron, con su motivo y marcando los nuevos. Un dueño que
  no se pudo listar figura una sola vez, como `dueño/*`.
- Los totales. Cuando los hay, añade cuántos hallazgos ya no son accionables y cuántos pendientes
  están sin actualizar.
- Después de los totales, cuando algún repositorio tiene hallazgos resueltos y nada pendiente, una
  frase que lo nombra con la cantidad de resueltos y hasta tres nombres de paquete.
- Una tabla solo con los repositorios que tienen pendientes: nombre, estado, pendientes por
  severidad, nuevos y resueltos, con hasta tres nombres de paquete. Primero los que tienen
  novedades y luego el resto, en cada grupo según sus nuevos y la severidad de sus pendientes. El
  primer resumen no tiene las columnas de nuevos y resueltos. Sin nada pendiente no hay tabla.
- En cada fila, el enlace a la issue de ese repositorio cuando el paso de las issues la encontró
  abierta, la creó o la reabrió. No lo tienen los repositorios fallidos, los que no son privados ni
  los que tienen las issues desactivadas. Para abrirlo hace falta acceso a ese repositorio.
- Cuando hay repositorios parciales o sin cobertura, estén o no en la tabla, cuántos son y la
  advertencia de que no figurar con hallazgos no significa que estén limpios.
- Enlaces a los reportes publicados en el repositorio central.

| Estado en la tabla | Cuándo |
|---|---|
| `Por actualizar` | Estado `ok` |
| `Por actualizar (análisis parcial)` | Estado `partial` |
| `Por actualizar (sin analizar)` | Estado `failed` o `no_coverage` |

En un repositorio que no está en estado `ok`, un cero en nuevos o resueltos se muestra como un
guion.

Los cambios se calculan respecto al último correo, no a la ejecución anterior:

| Hallazgo | Cuándo |
|---|---|
| Nuevo | Es accionable y no estaba en el último correo |
| Resuelto | Estaba, ya no figura en los datos y su repositorio está en la ejecución con estado `ok` |
| Ya no accionable | Estaba y sigue en los datos sin ser accionable (sin corrección, menor severidad, solo desarrollo o umbral más alto), o su repositorio ya no está en la ejecución |
| Sin comprobar | Estaba, hoy no es accionable y no se puede saber qué pasó con él: todas sus filas están `not_updated`, falta en un repositorio `failed`, `partial` o `no_coverage`, o su repositorio quedó oculto tras un dueño que falló. No se cuenta y se sigue recordando |

- Uno que desaparece y vuelve entre dos correos no es nuevo. Lo resuelto en una ejecución que no
  envió correo se cuenta en el siguiente.
- Un repositorio o dueño que falla y no estaba en el último correo se marca como nuevo. Un fallo ya
  informado de un repositorio oculto tras su dueño se sigue recordando.

### Estado de los avisos

`notifications.json`, en la rama `reports`, guarda lo que informó el último correo que Resend aceptó
(los hallazgos pendientes y los fallos, más lo que sigue sin comprobar) y la fecha de ese envío en
la zona horaria configurada entonces (`sent_on`).

- Solo se escribe después de que Resend acepte el correo. Una ejecución que no envía, o un envío
  que falla, no escribe nada: no puede borrar lo que el siguiente correo debe informar.
- Un archivo del formato anterior (`version` 1, sin fecha) se lee como el último informe y sin
  correo enviado hoy. El siguiente envío lo reemplaza con la `version` 2.
- Si el archivo no existe, es la primera vez. Si existe y no se puede leer o interpretar, también
  por tener una versión desconocida, el paso del correo falla sin enviar nada: revierte el commit
  que lo dañó. Si lo borras, el siguiente correo vuelve a ser un primer resumen.

### Envíos duplicados

Cada petición a Resend lleva una cabecera
[`Idempotency-Key`](https://resend.com/docs/dashboard/emails/idempotency-keys) que depende solo del
día del correo, por ejemplo `rc-triage/daily/2026-12-02`. Resend la recuerda 24 horas, así que no envía
un segundo correo el mismo día aunque el estado del primero no se haya guardado. En ese caso, otra
ejecución del mismo día:

| Correo que produce | Resultado |
|---|---|
| Idéntico al primero | Resend responde como la primera vez, sin enviar otro, y el estado se guarda |
| Distinto (cambiaron los hallazgos, un motivo de fallo o los enlaces a las issues) | Resend lo rechaza con HTTP 409 (`invalid_idempotent_request`). El paso falla, dice que Resend ya recibió un correo distinto con la clave de hoy y que no se envió nada, y no guarda el estado |

Al día siguiente la clave es otra. El correo se compara con el último estado guardado, así que puede
repetir novedades.

## Códigos de salida

| Código | `run` | `scan` |
|---|---|---|
| 0 | Ningún repositorio `failed`. Puede haber `partial`, `no_coverage` o avisos | `ok`, `partial` o `no_coverage` |
| 1 | Al menos un repositorio `failed` | `failed`, también si Trivy no pudo prepararse |
| 2 | Argumentos o configuración no válidos, `findings.json` anterior ilegible, o Trivy no pudo prepararse | Argumentos o nombre de repositorio no válidos |

Un error no previsto termina con traza y código 1, salvo que en `run` ocurra al escanear un
repositorio, que entonces queda como `failed`. Con `run --unattended` ese error termina con el
código 3, para que no se confunda con un repositorio fallido. Con el código 2 no se escriben
resultados, y los archivos de una ejecución anterior siguen ahí: comprueba `generated_at` o
`scanned_at`.

En el flujo, el paso del escaneo no falla por el código 1 de `run`: ver
[resultado de una ejecución](#resultado-de-una-ejecución).

`notify` termina con 0 si escribió la vista previa y con 2 si los argumentos, la configuración, el
`findings.json` o el estado no son válidos, o la carpeta de destino no está vacía.

Si `findings.json` existe pero no se puede leer, no se escanea ni se modifica nada. Revísalo o
muévelo a otro sitio: la siguiente ejecución será entonces una línea base. Si falla la escritura de
algún resultado, `findings.json` conserva la ejecución anterior, aunque otros archivos pueden haber
cambiado.

## Ejecución automática en GitHub

El flujo `.github/workflows/rc-triage.yml` se ejecuta una vez al día, según su línea `cron` (de
origen, a las 14:43 UTC; ver [cómo cambiarla](#7-elige-la-zona-horaria-y-la-hora-de-envío)), y
también a mano. GitHub puede retrasar las ejecuciones programadas. Para prepararlo, sigue la
[guía desde cero](#guía-desde-cero). Cada ejecución hace esto:

1. Instala `uv` y Trivy desde sus publicaciones oficiales, tras comprobar la suma sha256 fijada en
   `src/rc_triage/core/releases.py`, y las dependencias de `uv.lock` sin modificarlo.
2. Comprueba que el repositorio central es privado y trae el `findings.json` de la rama `reports`.
3. Valida la variable `RC_TRIAGE_CONFIG` y la escribe en un archivo temporal, que leen los pasos
   siguientes.
4. Restaura la base de datos de Trivy de la caché y escanea en modo desatendido.
5. Vuelve a comprobar que el repositorio es privado, publica los reportes en la rama `reports` y
   guarda la base de datos en la caché.
6. Si publicó, actualiza la [issue de cada repositorio afectado](#issues) con el token de su
   dueño, tras comprobar que ese repositorio es privado.
7. Si publicó y el correo del día aún no se envió, lo envía, aunque el paso de las issues haya
   fallado.
8. Si Resend aceptó el correo, guarda el estado de los avisos en la rama `reports`.

El flujo ejecuta un comando por paso, `python -m rc_triage.ci fetch`, `config`, `scan`, `publish`,
`issues`, `email` y `state`, para que cada uno reciba solo sus credenciales. Los tres últimos exigen
`--apply`: sin esa opción no hacen nada fuera del equipo. Para probar en local usa
[`notify`](#vista-previa-de-los-avisos-notify).

### Configuración y credenciales del flujo

| En el repositorio central | Tipo | Paso que lo recibe |
|---|---|---|
| `RC_TRIAGE_CONFIG` | Variable | `Preparar la configuración` |
| `TOKEN_1` a `TOKEN_5`, o los que nombren las variables `TOKEN_<n>_SECRET` | Secretos | `Escanear` y `Actualizar las issues` |
| `RESEND_API_KEY` | Secreto | `Enviar el correo` |

El token con el que se publican los reportes y el estado lo crea GitHub en cada ejecución. El flujo
pide para él solo `contents: write`. Las issues se escriben con los tokens de los dueños.

El paso `Preparar la configuración` falla, sin escanear ni publicar nada, si la variable:

- No existe o está vacía.
- No es YAML válido o no cumple las reglas de [configuración](#configuración).
- No tiene la sección `notifications`.
- Tiene algún dueño sin `token_env` o con uno distinto de `TOKEN_1` a `TOKEN_5`.

No comprueba los tokens ni la clave: una casilla sin secreto deja a su dueño como `failed` en el
escaneo. Los secretos que no uses pueden faltar.

Con `assignee`, ese usuario debe tener acceso a cada repositorio: si GitHub no le puede asignar una
issue, el paso de las issues lo advierte.

### Ejecutar a mano

En el repositorio: Actions → `rc-triage` → Run workflow → rama `main`. Nunca hay dos ejecuciones a
la vez: una segunda espera a que termine la primera, y GitHub solo mantiene una en espera.

Si el correo del día aún no salió, una ejecución manual lo envía, y las siguientes del mismo día
según `notifications.timezone`, también la programada, no envían ninguno.

### Resultado de una ejecución

| Código del escaneo | Se publica | El paso del escaneo |
|---|---|---|
| 0 | Sí | Correcto. Si hay repositorios `partial` o `no_coverage`, muestra una advertencia |
| 1 | Sí | Correcto, con una advertencia: algún repositorio quedó como `failed`. El correo lo destaca |
| 2 | No | Fallido: configuración o ejecución anterior no válidas, o Trivy no pudo prepararse |
| Cualquier otro | No | Fallido |

Tampoco se publica nada si falla un paso anterior, como el de la configuración, o si se superan los
30 minutos de límite.

Cuando no se publica, tampoco hay issues ni correo. Cuando se publica:

| Falla | Consecuencia |
|---|---|
| Las issues de algún repositorio | Los reportes quedan publicados, los demás repositorios se procesan, el correo se intenta igual y la ejecución queda como fallida. Lo pendiente se hace en la siguiente |
| El correo | Los reportes y las issues quedan como están, la ejecución falla y no se guarda el estado. Otra ejecución del mismo día lo vuelve a intentar; el correo de otro día se compara con el último aceptado |
| Guardar el estado | La ejecución falla. Ver [envíos duplicados](#envíos-duplicados) |

El paso de las issues tiene un límite de 10 minutos y el del correo, de 5. Un repositorio con el
análisis fallido, que no es privado o que tiene las issues desactivadas solo produce una
[advertencia](#issues) en ese paso.

El resumen de la ejecución (la página de esa ejecución en Actions) muestra los conteos, los
repositorios sin análisis completo, los fallidos y si se publicó. El resumen y el registro nombran
tus repositorios.

### Leer los reportes

Los reportes están en la rama `reports`, que no comparte historia con `main`:

| Archivo | Cómo leerlo |
|---|---|
| `README.md` | Copia de `report.md`: GitHub lo muestra al abrir la rama |
| `report.html` | Descárgalo y ábrelo en el navegador |
| `findings.csv`, `repositories.csv` | Descárgalos o míralos en GitHub |
| `findings.json` | Base de la siguiente comparación |
| `notifications.json` | [Estado de los avisos](#estado-de-los-avisos) |

Para traerlos a tu equipo, desde un clon del repositorio central:

```bash
git fetch origin reports
mkdir -p out
git show origin/reports:report.html > out/reporte.html
open out/reporte.html   # en Linux, xdg-open
git log origin/reports  # un commit por publicación y otro por cada correo enviado
```

### La rama `reports`

La crea la primera publicación. Antes de cada escaneo:

| Situación | Resultado |
|---|---|
| La rama no existe | Línea base, con una advertencia |
| No se puede consultar o descargar | La ejecución se detiene sin publicar |
| Existe, pero falta `findings.json` o no es válido | La ejecución se detiene sin publicar |

- No edites la rama a mano. Si quedó dañada, revierte en ella el commit que la dañó.
- Si la borras, la siguiente ejecución es una línea base y se pierde la historia.
- La publicación se rechaza si la rama cambió después de traerla. Vuelve a ejecutar el flujo.
- No la protejas con reglas que impidan a GitHub Actions escribir en ella.

### Caché de la base de datos

Cada escaneo que se puede publicar guarda la base de datos de Trivy en la caché de Actions, y la
siguiente ejecución restaura la más reciente. Trivy la descarga de nuevo cuando está vencida, unas
24 horas después de publicarse. Por eso la ejecución diaria normalmente la descarga otra vez: la
caché ahorra la descarga sobre todo cuando repites una ejecución el mismo día. Puedes borrar las
entradas `trivy-db-*` en Actions → Caches.

### Actualizar las versiones fijadas

Antes de actualizar, revisa los avisos de seguridad del proyecto. Trivy sufrió un ataque a su
cadena de suministro en marzo de 2026
([GHSA-69fq-xp46-6x23](https://github.com/advisories/GHSA-69fq-xp46-6x23)); por eso no se usan
`trivy-action` ni `setup-trivy`.

| Qué | Dónde | De dónde sale el valor |
|---|---|---|
| Trivy | `core/releases.py` | `trivy_<versión>_checksums.txt` de la publicación, línea `Linux-64bit.tar.gz` |
| `uv` | `core/releases.py` | `uv-x86_64-unknown-linux-gnu.tar.gz.sha256` de la publicación |
| Acciones | El flujo, en cada `uses:` | El commit de la etiqueta de la versión |
| Imagen del ejecutor y su Python | `runs-on` del flujo | Etiqueta fija, `ubuntu-24.04` |
| PyYAML y demás dependencias | `uv.lock` | `uv lock --upgrade-package pyyaml` |

Para Trivy y `uv`, cambia la versión, la dirección y la suma. Compara además la suma con el campo
`digest` del archivo en la API:

```bash
curl -s https://api.github.com/repos/aquasecurity/trivy/releases/tags/v0.76.2 \
  | grep -A40 '"name": "trivy_0.76.2_Linux-64bit.tar.gz"' | grep '"digest"' | head -1
uv run python -m rc_triage.install_tools "$(mktemp -d)"   # descarga y comprueba ambas sumas
```

La suma comprueba que la descarga no cambió desde que la fijaste, no quién la publicó: la firma de
la publicación no se verifica. Prueba una versión nueva de Trivy en tu equipo con `uv run pytest`
antes de subirla. Usa en local la misma versión de `uv` que fijas.

Para una acción, usa la línea que termina en `^{}` si aparece y, si no, la otra. Actualiza también
el comentario con la versión:

```bash
git ls-remote https://github.com/actions/checkout 'refs/tags/v7.0.1' 'refs/tags/v7.0.1^{}'
```

## Límites de tiempo y de la API

| Paso | Límite |
|---|---|
| `git clone` | 5 minutos |
| Descarga de la base de datos de Trivy | 10 minutos |
| Escaneo de un repositorio con Trivy | 10 minutos |
| Cada petición a la API de GitHub, `gh auth token` y cada consulta local de `git` | 30 segundos |

El listado de la API es secuencial y se hace antes de escanear. Ante un límite de uso, se hacen
hasta 3 intentos si la espera indicada no supera los 120 segundos; en caso contrario, el dueño
queda como `failed` y los demás continúan.

Los repositorios se procesan de uno en uno: en cada uno se consulta si es privado y se listan todas
sus issues y pull requests, de 100 en 100. Antes de cada escritura hay un segundo de pausa. Ante un
límite de uso se espera lo que indique GitHub o, si no lo indica, 60 y después 120 segundos. Si la
espera supera los 120 segundos o falla el tercer intento, se deja de usar ese token: sus
repositorios quedan pendientes para la siguiente ejecución, los de otros tokens continúan y el paso
falla. Una escritura sin respuesta no se repite: la siguiente ejecución encuentra la issue si llegó
a crearse.

El envío a Resend hace hasta 3 intentos ante errores de red, HTTP 5xx, el límite de peticiones por
segundo o una petición idéntica aún en curso. No se reintenta un límite diario o mensual, ni el
rechazo de un [correo distinto con la clave del día](#envíos-duplicados).

## Pruebas

```bash
uv run pytest
uv run pytest --ignore=tests/integration   # sin git ni trivy reales
```

Las pruebas de `tests/integration` usan `git` y `trivy` reales y se omiten si falta la herramienta
que necesitan. La primera ejecución descarga la base de datos de Trivy. Comprueban que el clon no
crea enlaces simbólicos ni guarda el token, que ni el repositorio escaneado ni las variables
`TRIVY_*` pueden ocultar hallazgos, que el repositorio escaneado no puede hacer que Trivy contacte
con sus servidores, que se incluyen las dependencias de desarrollo de Rust y que la rama `reports`
se trae y se publica sin perder historia.

Las pruebas no leen tu `config.yaml`. Las de `tests/test_config.py` y `tests/test_config_step.py`
usan `config.example.yaml` y esperan sus valores; si lo cambias, actualízalas. Puedes cambiar la
hora del `cron` sin tocar las pruebas, siempre que siga habiendo una sola ejecución diaria fuera del
minuto 0.

Ninguna prueba llama a GitHub ni a Resend.

### Probar la fase (e)

En tu equipo, sin tokens ni claves, con un `config.yaml` que tenga la sección `notifications` (ver
[Uso](#uso)):

1. Pruebas de la fase:

   ```bash
   uv run pytest tests/test_day.py tests/test_alerts.py tests/test_issue_plan.py \
     tests/test_issue_body.py tests/test_email_message.py tests/test_notification_files.py \
     tests/test_senders.py tests/test_issues_step.py tests/test_notify.py \
     tests/test_workflow.py tests/integration/test_reports_branch.py
   ```

2. Vista previa con tus resultados (`out/` está excluida de git):

   ```bash
   uv run rc-triage notify --output-dir out --preview-dir out/prueba-e \
     --repository tu-usuario/tu-repositorio-central
   open out/prueba-e/email.html   # en Linux, xdg-open
   ```

   Revisa `email.txt`, que la tabla tenga solo los repositorios con pendientes (si no hay ninguno,
   no hay tabla) y los archivos de `out/prueba-e/issues/`. La salida dice para qué repositorio es
   cada issue y nombra los que fallaron.

3. Otra ejecución el mismo día. Debe decir que no se enviaría ningún correo, porque el del día ya se
   envió:

   ```bash
   uv run rc-triage notify --output-dir out --preview-dir out/prueba-e2 \
     --state out/prueba-e/notifications.json
   ```

4. El correo de otro día. Vale cualquier fecha distinta de la del paso 2, que sugiere la del día
   siguiente. Debe anunciar 0 nuevos y 0 resueltos:

   ```bash
   uv run rc-triage notify --output-dir out --preview-dir out/prueba-e3 \
     --state out/prueba-e/notifications.json --date 2030-01-01
   ```

5. Borra un elemento de `findings` en `out/prueba-e/notifications.json` y repite el paso 4 con otra
   carpeta: el correo anuncia 1 hallazgo nuevo.
6. Escribe `{` como único contenido de ese archivo y repite: termina con el código 2.

En GitHub, que es lo único que comprueba las llamadas reales:

1. Completa la [guía desde cero](#guía-desde-cero) y ejecuta el flujo a mano. Debe crear una issue
   en cada repositorio privado afectado, con la etiqueta `rc-triage` y como autor la cuenta de su
   token, y ninguna nueva en el repositorio central; llegar el correo del día con una tabla solo de
   los repositorios con pendientes (mira también la carpeta de correo no deseado) y quedar en la
   rama `reports` un `notifications.json` con `version` 2 y la fecha de hoy en
   `notifications.timezone`. Es un primer resumen solo si la rama no tenía ese archivo.
2. Abre una issue: ningún nombre de paquete debe ser una mención ni un enlace. Abre en el correo el
   enlace de un repositorio de la tabla: debe llevar a la issue de ese repositorio.
3. Ejecuta otra vez el mismo día. Sin cambios en los hallazgos, el resumen indica las issues sin
   cambios y que el correo del día ya se envió; no llega ninguno, ninguna issue figura como editada
   ni duplicada y el estado no suma un commit.
4. Cierra una issue a mano y ejecuta: se reabre la misma, sin crear otra.
5. Para forzar una novedad, borra en la rama `reports` un elemento de `findings` de
   `notifications.json`. El correo del día siguiente anuncia 1 hallazgo nuevo.
6. Opcional, en un día con el correo ya enviado: repite la edición del paso 5 y cambia además
   `sent_on` por una fecha anterior. La ejecución falla en el correo, porque Resend ya recibió uno
   distinto con la clave de hoy; no llega nada y el estado queda como lo dejaste.
7. Opcional, en un día sin el correo enviado: guarda `PENDIENTE` en `RESEND_API_KEY` y ejecuta. La
   ejecución falla en el correo, con los reportes publicados y las issues al día. Restaura la clave
   y ejecuta otra vez: llega el correo del día.
8. Opcional: desactiva las issues de un repositorio y ejecuta. El paso de las issues termina
   correcto con una advertencia que lo nombra. Vuelve a activarlas.
9. Opcional: usa en un secreto un token sin el permiso de issues y ejecuta. El paso de las issues
   falla y nombra la variable (`TOKEN_1` a `TOKEN_5`); los repositorios de los demás dueños se
   procesan igual. Restaura el token.
10. Revisa el registro: no debe mostrar ningún token ni la clave.
11. Cuando compruebes las issues nuevas, cierra a mano las antiguas del repositorio central. La
    siguiente ejecución no las toca.

### Probar la fase (d)

En tu equipo, antes de subir nada:

1. Pruebas de la fase. Usan un repositorio *bare* (sin carpeta de trabajo) temporal como remoto, sin
   red ni tokens:

   ```bash
   uv run pytest tests/test_workflow.py tests/test_ci.py tests/test_config.py \
     tests/test_config_step.py tests/test_unattended.py tests/test_environment.py \
     tests/test_releases.py tests/integration/test_reports_branch.py
   ```

2. Revisión del flujo, en entornos desechables:

   ```bash
   uv run --no-project --with actionlint-py --with shellcheck-py \
     actionlint .github/workflows/rc-triage.yml
   uv run --no-project --with zizmor \
     zizmor --offline --persona=pedantic .github/workflows/rc-triage.yml
   ```

3. Descargas fijadas. En macOS se comprueban las sumas, pero los ejecutables son de Linux y no se
   pueden usar:

   ```bash
   uv run python -m rc_triage.install_tools "$(mktemp -d)"
   ```

4. El paso de la configuración, con el ejemplo como valor de la variable:

   ```bash
   RC_TRIAGE_CONFIG="$(cat config.example.yaml)" \
     uv run python -m rc_triage.ci config --output out/prueba-d/config.yaml
   ```

   Debe terminar con el código 0, informar de 2 dueños y la zona `UTC` y escribir el archivo. Con la
   variable vacía debe terminar con el código 1, una anotación `::error` que la nombra y sin escribir
   nada:

   ```bash
   RC_TRIAGE_CONFIG= uv run python -m rc_triage.ci config --output out/prueba-d/vacia.yaml
   ```

5. El paso de escaneo sin ningún token. No contacta con la API ni clona nada; solo puede descargar
   la base de datos de Trivy:

   ```bash
   TOKEN_1=PENDIENTE TOKEN_2= \
     uv run python -m rc_triage.ci scan --config out/prueba-d/config.yaml \
     --output-dir out/prueba-d
   ```

   Debe terminar con el código 0, mostrar un dueño fallido por cada variable, nombrándola, y una
   advertencia (`::warning`) con los que fallaron.

Lo que solo se puede comprobar en GitHub:

1. Ejecuta el flujo a mano. La primera vez advierte de la línea base, crea la rama `reports` con
   seis archivos (siete cuando se guarda el estado de los avisos) y muestra el reporte al abrirla.
2. Ejecútalo otra vez. El paso `Traer la ejecución anterior` indica con cuál compara, la rama suma
   un commit y el paso de la caché restaura una entrada `trivy-db-*`.
3. Revisa el registro: no debe mostrar ningún token.
4. Opcional: guarda `PENDIENTE` en un secreto y ejecuta. La ejecución termina correcta con una
   advertencia, publica y los hallazgos de ese dueño quedan `not_updated`. Si el correo del día no
   había salido, destaca el fallo. Después tendrás que volver a pegar su token.
5. Opcional: en la rama `reports`, sustituye `findings.json` por `{` y ejecuta. Debe detenerse al
   traer la ejecución anterior. Revierte ese commit.
6. Opcional: cambia en `RC_TRIAGE_CONFIG` un `token_env` por `TOKEN_6` y ejecuta. Debe fallar en
   `Preparar la configuración`, nombrar los cinco admitidos y no escanear nada. Restaura el valor.

### Probar la fase (c)

Sin red ni tokens:

```bash
uv run pytest tests/test_compare.py tests/test_previous.py tests/test_report.py \
  tests/test_escaping.py tests/test_main.py
```

Con un escaneo real, usa el `out/prueba.yaml` descrito en la fase (b) y una carpeta nueva:

```bash
uv run rc-triage run --config out/prueba.yaml --output-dir out/prueba-c
open out/prueba-c/report.html   # en Linux, xdg-open
```

1. La primera ejecución dice que es la línea base y no marca nada como nuevo.
2. Repite el comando: 0 nuevos y 0 resueltos, salvo que haya cambiado la base de datos de Trivy o
   el repositorio.
3. Ejecuta con `TOKEN_PRUEBA=invalido` delante: `tu-usuario/*` y tus repositorios figuran como
   `failed`, sus hallazgos quedan `not_updated` y hay 0 resueltos. Repítelo: se conservan.
4. Vuelve a ejecutar con un token válido: dejan de estar `not_updated` y no aparecen como nuevos.
5. Edita `out/prueba-c/findings.json`: en un elemento de `findings`, cambia `vulnerability_id` por
   un valor inventado. Al ejecutar, el hallazgo original figura como nuevo y el inventado como
   resuelto, siempre que el repositorio esté en estado `ok` y ningún otro elemento comparta el
   identificador original, el paquete y el archivo.
6. Escribe `{` como único contenido de ese archivo y ejecuta: debe terminar con el código 2, antes
   de escanear, y dejar el archivo como estaba.
7. Cambia `severity_min` en `out/prueba.yaml`: cambian las listas de los reportes y la cantidad de
   hallazgos ocultos, no las filas de `findings.csv`.

### Probar la fase (b)

Usa un archivo y una carpeta aparte para no sobrescribir `out/findings.json`. Crea
`out/prueba.yaml` (`out/` está excluida de git) con un repositorio tuyo y uno inexistente:

```yaml
owners:
  - name: tu-usuario
    token_env: TOKEN_PRUEBA
    include:
      - uno-de-tus-repositorios
      - no-existe
      - nada-*
```

```bash
uv run rc-triage run --config out/prueba.yaml --output-dir out/prueba
```

Con `TOKEN_PRUEBA` o una sesión de `gh` válidos debes ver el primer repositorio escaneado,
`tu-usuario/no-existe` como `failed`, un aviso por `nada-*` y el código de salida 1.

Para probar un token rechazado:

```bash
TOKEN_PRUEBA=invalido uv run rc-triage run --config out/prueba.yaml --output-dir out/prueba
```

Debes ver `tu-usuario/*` como `failed` con un error HTTP 401.

Para ver hallazgos reales, escanea un repositorio público vulnerable a propósito:

```bash
uv run rc-triage scan OWASP/NodeGoat --output-dir out/prueba
```

## Limitaciones

Cobertura. Un estado `ok` no garantiza que se haya revisado todo:

- En un `requirements.txt` analizado, las líneas sin versión exacta se ignoran sin marcar
  `partial`.
- No se detectan como pendientes los manifiestos de otros ecosistemas (por ejemplo `*.csproj`,
  `Package.swift`, `mix.exs` o `setup.py`) ni requisitos con otros nombres
  (`requirements/base.txt`).
- Un `package.json` ajeno al workspace se da por cubierto si hay un lockfile compatible analizado
  en una carpeta superior.
- No se analizan binarios, archivos `.jar` ni la imagen base de los `Dockerfile`.
- Maven se analiza sin contactar con repositorios remotos, así que pueden faltar dependencias y
  versiones. Además, Trivy omite las dependencias con `scope` `test`.
- En `Pipfile.lock`, Trivy omite la sección `develop`.
- En `packages.config` (NuGet), Trivy omite las marcadas con `developmentDependency="true"`.

Puede aparecer `partial` de más: un lockfile sin dependencias, o un archivo de texto cuyo nombre
encaje en `requirements*.txt`, cuenta como pendiente.

Dependencias de desarrollo:

- En Rust se incluyen, pero figuran como producción (`dev: false`).
- Fuera de npm, yarn, pnpm, bun, composer, uv y poetry, `dev: false` no garantiza que la
  dependencia sea de producción.

Operación:

- Las variables `TRIVY_*` no tienen efecto, salvo `TRIVY_CACHE_DIR`, que cambia la carpeta de la
  caché de Trivy; usa una ruta absoluta. Tampoco puedes cambiar con ellas, por ejemplo, el
  repositorio del que se descarga la base de datos.
- Al listar repositorios, un límite secundario de la API que responda HTTP 403 sin cabeceras de
  espera no se reintenta.
- Si una clave se repite en el YAML, gana la última sin avisar.
- Las zonas horarias salen de la base de datos del sistema. En un sistema que no la tenga, como
  Windows según la documentación de Python, solo se admite `UTC`.
- Si `scan` termina por un error no previsto, el JSON anterior de ese repositorio no se actualiza.
- Al superar un límite de tiempo se termina el proceso lanzado, pero no necesariamente sus
  subprocesos.
- Un dueño cuyo nombre contiene `_` (por ejemplo, cuentas gestionadas de empresa) no se puede
  configurar ni escanear, y sus repositorios se descartan del listado sin aviso.

GitHub Actions:

- El flujo admite cinco tokens de dueños, `TOKEN_1` a `TOKEN_5`. Para más hay que modificar el
  flujo y `core/workflow_config.py`.
- Cada publicación añade un commit a la rama `reports`, que crece con el tiempo.
- GitHub recorta la vista de un `README.md` muy grande (a partir de unos 500 KiB). El archivo
  completo sigue en la rama.

Avisos:

- La issue de un repositorio que sale de los resultados queda abierta: ciérrala a mano.
- Mientras un repositorio falle, no sea privado o tenga las issues desactivadas, su issue queda como
  estaba y el correo no la enlaza.
- Si renombras un repositorio o cambias su dueño, se crea en él una issue nueva y la anterior queda
  abierta: ciérrala a mano.
- Resend confirma que aceptó el correo, no que llegó.
- Si GitHub retrasa u omite la ejecución programada, el correo del día llega tarde o no llega.
- Un repositorio que deja de aparecer en el listado sin figurar como fallido (por ejemplo, uno
  incluido por un patrón al que el token pierde el acceso) cuenta como fuera de la ejecución: no
  está en la tabla y sus hallazgos pasan a ya no accionables.
- Algunos programas de correo convierten en enlace un nombre de paquete que parezca una dirección.

Reportes:

- Algunos visores de Markdown, como GitHub, convierten en enlace una dirección web o de correo
  escrita como texto, por ejemplo dentro de un título.
- `report.html` lista cada hallazgo en la propia página: con muchos miles, el navegador tarda más en
  abrirlo y filtrarlo.

## Seguridad

- El token llega a `git` por variables de entorno y a la API en una cabecera que no se reenvía en
  redirecciones. No aparece en argumentos, URL, `.git/config` ni resultados.
- Trivy no recibe `GITHUB_TOKEN`, `GH_TOKEN`, `TOKEN_1` a `TOKEN_5` ni las demás variables de token
  en uso: todas las de `token_env` con `run`, y la de `--token-env` con `scan`. Tampoco las
  `TRIVY_*`, salvo `TRIVY_CACHE_DIR`, para que ninguna pueda ocultar hallazgos. Sí recibe el resto
  del entorno.
- El clon es temporal, sin enlaces simbólicos ni submódulos, y no se instala ni ejecuta nada de su
  contenido.
- Se ignoran el `trivy.yaml` y el `.trivyignore` del repositorio escaneado, y Trivy se ejecuta con
  `--offline-scan` para que un `pom.xml` no pueda dirigirlo a otros servidores.
- Todo texto de terceros se escapa en los reportes. El HTML no inserta datos dentro del script y
  declara una política de contenido que bloquea recursos externos y cualquier otro script.
- `out/` contiene el inventario de dependencias de tus repositorios y está excluida de git. Los
  reportes incluyen esos mismos datos: compártelos solo con quien pueda verlos.
- En GitHub Actions, los tokens de los dueños solo llegan a los pasos del escaneo y de las issues;
  el token del flujo, solo a los pasos que traen y publican la rama `reports` y guardan el estado; y
  `RESEND_API_KEY`, solo al paso del correo. La descarga del código usa el token del flujo para leer
  el repositorio privado y no lo guarda.
- El flujo calcula el nombre de los secretos de los dueños (`TOKEN_<n>_SECRET` o `TOKEN_<n>`), y
  eso puede hacer que GitHub entregue al ejecutor todos los secretos del repositorio (sin comprobar
  en este proyecto; ver [paso 4](#4-guarda-los-tokens-como-secretos)). No guardes en el repositorio
  central secretos que el flujo no necesite.
- La configuración llega desde `RC_TRIAGE_CONFIG` solo al paso que la prepara. El registro de ese
  paso muestra su valor, con los destinatarios y los repositorios, por eso va después de comprobar
  que el repositorio central es privado. La configuración no lleva tokens ni claves.
- Nada se publica si el repositorio central no es privado. Los pasos de las issues y del correo no
  reciben el token del flujo: solo se ejecutan si en esa misma ejecución se publicó, lo que exige
  esa comprobación.
- Cada token se usa solo con los repositorios de su dueño. Una issue solo se abre o se edita en un
  repositorio que GitHub confirma como privado, justo antes y con ese token.
- Las llamadas del paso de las issues y la que envía el correo no siguen redirecciones. El token y
  la clave van en una cabecera, nunca en argumentos, direcciones, errores, archivos ni mensajes.
- El correo y las issues nombran tus repositorios: revisa quién recibe el correo. Quien tenga acceso
  a un repositorio afectado ve su issue, cuyos enlaces a los reportes nombran el repositorio central.
- Las acciones están fijadas por el SHA de su commit, y `uv` y Trivy por la suma de su descarga. El
  proyecto no se empaqueta en el flujo, así que solo se instala lo que fija `uv.lock`.
- Quien tenga acceso de lectura al repositorio central puede ver los reportes, el resumen y los
  registros, también sobre repositorios de otros dueños.
