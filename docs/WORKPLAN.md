# SELO — Plan de trabajo por sesiones

> Documento vivo. Traduce [`ROADMAP.md`](./ROADMAP.md) en tareas pequeñas para avanzar
> **tú y yo, paso a paso**. Al empezar cada sesión se lee este archivo; al terminarla se
> actualiza el estado y se commitea.

---

## 1. Cómo trabajamos

- **Sesiones cortas:** cada sesión resuelve 1–2 tareas concretas con un resultado que se
  puede ver o probar. Nada de bloques de semanas sin entregable.
- **Reparto:**
  - **Yo (OpenCode):** investigo, escribo documentos y código, ejecuto comandos en tu Mac
    y dejo cada cambio commiteado.
  - **Tú:** decides producto y prioridades, apruebas instalaciones, pruebas visualmente lo
    que sea de usuario y me dices si algo no encaja.
- **Cierre de sesión:** marco las casillas aquí y en `ROADMAP.md`, hago commit con
  Conventional Commits y push a `main`. (El push lo hago yo con el proxy DoH local; si
  fallara, te doy el comando exacto.)
- **Puertas:** lo que requiera instalar software o tocar tu sistema te lo pido antes, con
  el comando exacto. Las decisiones abiertas de [`PLAN.md`](./PLAN.md) §12 no se asumen en
  silencio: se preguntan o se registran en un ADR.
- **Si algo no sale:** no se fuerza; se documenta el fallo y decidimos alternativa.

---

## 2. Estado (2026-12-28)

- [x] Documentación SELO v0.3 publicada en `https://github.com/FernandoFGF/selo` (`main` en
      `1065ae1`): README, PLAN, ARCHITECTURE, MIGRATION, ROADMAP, THREAT_MODEL, AGENTS,
      ADR-0001..0004, spec/rfcs índice.
- [ ] **Fase 0 — Fundaciones** (en curso).
- [x] **Spike Blood** (cerrado 2026-12-28: S1–S3 hechas, S4 cancelada, decisión S5).
      Resultado: **NO GO** para Blood en SELO v1; se sigue con Rust + Tauri 2
      ([`docs/adr/0002-anexo-spike-blood.md`](./adr/0002-anexo-spike-blood.md)).
      Notas: [`spikes/blood/NOTAS.md`](../spikes/blood/NOTAS.md).

**Entorno de tu Mac:**

- Apple M4, macOS 26.5.1, Xcode Command Line Tools 21.0.0, Python 3.14.
- **Instalado:** Blood 0.0.25 en `~/.blood` (solo para el spike, ya cerrado).
  **Instalado:** Rust estable **1.101.0** vía rustup en `~/.cargo`/`~/.rustup`, sin
  modificar el perfil (usar `. "$HOME/.cargo/env"`). **Instalado:** Node LTS **v26.15.1**
  y `pnpm` **12.31.0** en `~/.local/node` (tarball oficial verificado por SHA-256; usar
  `export PATH="$HOME/.local/node/bin:$PATH"`). **Docker:** OrbStack 2.3.2 (instalado por
  el usuario, verificado); `infra/docker-compose.yml` corriendo con Postgres sano en
  `:5432` y RustFS/S3 sano en `:9000` (MinIO comunitario retirado upstream en 2026).
  `brew` sí está. Nota: en mi shell, `rustup` no valida el certificado de
  `static.rust-lang.org` a través del proxy DoH; se instaló desde un espejo HTTP local
  con los hashes del canal verificados. Si un `rustup update` falla por TLS, repetir eso.
  El toolchain `stable` local está enlazado como `1.101.0-aarch64-apple-darwin` para que
  `rust-toolchain.toml` del repo resuelva sin descargar.
- Red del agente: el DNS directo no funciona en mi shell; uso un proxy DoH local temporal
  (1.1.1.1) para `git`, descargas y API de GitHub. No cambia la configuración del sistema.

---

## 3. Qué es el spike de Blood y por qué lo hacemos

Un **spike** es un experimento con tiempo límite para reducir una incertidumbre. Tú
prefieres **Blood** si es viable, así que el ADR-0002 decidió:

- Construir el núcleo, el relay y la app en **Rust + Tauri 2** (macOS, Linux y Windows).
- **No descartar Blood:** dedicarle **1 semana / 5 sesiones** para medir con hechos dónde
  podría aportar valor sin riesgo (herramienta, CLI, componente de UI o WASM aislado).

**Preguntas que debe responder el spike:**

1. ¿Instala y funciona bien en tu Mac (macOS arm64) y qué tal es la experiencia?
2. ¿Qué cubre de lo que SELO necesita? Formatos (CBOR/JSON), CLI, tests/propiedad, HTTP,
   SQL, UI nativa, WASM y cripto (aunque sea sin auditar).
3. ¿Se puede aislar e interoperar con Rust (FFI/WASM) sin puentes inseguros?
4. ¿Qué madurez real tiene para un proyecto a 5 años (versión, Windows, comunidad,
   cambios incompatibles)?

**Criterio de decisión (ADR-0002):** cualquiera de estos abre la puerta a usar Blood en
más partes: estabilidad 1.0 con compatibilidad, UI nativa y empaquetado firmado en las
tres plataformas, cripto/TLS auditadas o interoperabilidad segura con crates auditadas,
ecosistema suficiente.

**Resultado esperado:** anexo `docs/adr/0002-anexo-spike-blood.md` con evidencia y una de
tres recomendaciones: **NO GO / esperar a 1.0** (lo más probable para el núcleo),
**GO periférico** (un módulo aislado concreto) o **GO amplio** (improbable hoy).
El núcleo criptográfico no se toca durante el spike.

---

## 4. Cola de tareas

### Spike Blood (Fase 0) — 5 sesiones

- [x] **S1 — Instalar y verificar la toolchain.** (2026-12-28)
  - [x] Descargar el instalador oficial de `v0.0.25`, revisarlo y ejecutarlo (previa
    autorización) para `macos-arm64`; comprobar `blood --version` → `0.0.25`.
  - [x] Leer `blood guide`, `blood guide packages`, `ui` y `traps`; notas en
    `spikes/blood/NOTAS.md`.
  - *Hecho cuando:* `blood --version` responde `0.0.25` y hay notas iniciales. ✅

- [x] **S2 — Primer proyecto Blood aplicado a SELO.** (2026-12-28)
  - [x] `blood new` en `spikes/blood/selo-lab/` y probado `check`, `test`, `build`, `run`
    con medidas en `NOTAS.md` (check ~0.2 s, build ~0.8 s, binario 683 KB).
  - [x] Mini-CLI `selo-lab` (`grant`, `classify`, `alias`) con `@derive(std.Json)` y
    `@derive(cli.Command)`, `Alias` y `Grant` de laboratorio, 9 tests y test de propiedad
    (200 seeds en verde).
  - *Hecho cuando:* el proyecto compila, pasa los tests y ejecuta el CLI. ✅

- [x] **S3 — Cobertura para SELO.** (2026-12-28)
  - [x] Inventario de `std`/paquetes en `NOTAS.md` (tabla con fuentes): CBOR/CDE (no
    dCBOR), cripto, HTTP/1.1/2, TLS 1.3, SQL/Postgres, CLI, empaquetado y UI.
  - [x] `coverage-lab/` con 11 tests en verde: vectores RFC de Ed25519, X25519,
    ChaCha20-Poly1305, Argon2id, HKDF-SHA512, SHA-2 y CBOR determinista; documentado lo
    que falta (HPKE, XChaCha20-Poly1305, BIP39, dCBOR) y lo no auditado.
  - *Hecho cuando:* tabla de cobertura en `NOTAS.md` con fuentes y comandos usados. ✅

- [x] **S4 — UI nativa y WASM.** (cancelada 2026-12-28 por decisión del responsable:
  cerrar el spike tras S3 y pasar a Rust; no se probó `pkg/ui`).

- [x] **S5 — Evaluación y decisión.** (2026-12-28)
  - [x] Matriz contra los criterios del ADR-0002 en
    [`docs/adr/0002-anexo-spike-blood.md`](./adr/0002-anexo-spike-blood.md): Blood es
    pre-alpha, su cripto/TLS no está auditada y faltan HPKE, XChaCha20-Poly1305, BIP39
    y dCBOR conforme.
  - [x] Decisión registrada: **NO GO** para Blood en SELO v1; se sigue con Rust + Tauri 2.
  - *Hecho cuando:* anexo publicado y decisión registrada. ✅

### Después del spike — cierre de Fase 0 (borrador)

- [ ] **S6 — Documentos de comunidad:** `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`,
      `SECURITY.md`, `GOVERNANCE.md`.
- [x] **S7 — Entorno de desarrollo** (2026-12-28; se adelantó a S6 tras cerrar el spike):
  - [x] Rust 1.101.0 estable instalado con rustup (`--no-modify-path`) y verificado:
    `rustc`, `cargo`, `rustfmt`, `clippy` y un proyecto hola mundo (`cargo run`, `fmt --check`).
  - [x] Node LTS v26.15.1 (tarball oficial, SHA-256 verificado) en `~/.local/node` y
    `pnpm` 12.31.0 vía npm (Corepack ya no viene en Node 26); humo con `pnpm install` en verde.
  - [x] Prerequisites de Tauri en macOS: Xcode CLT 21.0.0 + Rust ya presentes; no hace
    falta instalar nada más hasta crear la app (S13).
  - *Hecho cuando:* versiones verificadas. ✅
- [x] **S8 — Workspace Rust + CI base.** (2026-12-28)
  - [x] Workspace Cargo (resolver 3, edition 2024) con crates vacíos `selo-core`,
    `selo-proto`, `selo-relay`, `selo-client` y `selo-cli`; `unsafe_code = "forbid"` en
    los lints del workspace.
  - [x] `rust-toolchain.toml` fijado a 1.101.0 (rustfmt + clippy), `deny.toml` validado
    con cargo-deny 0.22.3 y GitHub Actions (`.github/workflows/ci.yml`): `fmt --check`,
    `clippy -D warnings`, `test`, `cargo deny check`, `cargo audit`.
  - [x] Verificado en local: fmt, clippy y test en verde; `cargo deny check` ok
    (advisories/bans/licenses/sources) y `cargo audit` sin vulnerabilidades (0 deps).
  - *Hecho cuando:* workspace vacío compila y la CI base está definida. ✅ (La primera
    corrida de GitHub Actions se confirma tras el push.)
- [x] **S9 — RFC-0001 Identidad, dispositivos y alias.** (2026-12-28, borrador en inglés)
  - [x] [`docs/spec/0001-identity-devices-and-aliases.md`](./spec/0001-identity-devices-and-aliases.md):
    semilla raíz/BIP39, derivación HKDF-SHA512 por alias, direcciones base32, objetos
    firmados `DeviceCert` y `AliasPolicy` con campos exactos, descubrimiento, rotación,
    recuperación, vectores requeridos y preguntas abiertas.
  - *Hecho cuando:* borrador publicado e indexado en `docs/spec/README.md`. ✅

- [x] **S10 — RFC-0002 Permisos, revocaciones y canonicalización.** (2026-12-28, borrador en inglés)
  - [x] [`docs/spec/0002-permissions-revocations-and-canonicalization.md`](./spec/0002-permissions-revocations-and-canonicalization.md):
    perfil dCBOR v1 (CDE + restricciones dCBOR, validación por re-codificación), contextos
    de firma, `Grant` con cupo/rate/validación, atestación DNS `_selo`, delegación a
    puente, `Revocation`, códigos de error y vectores requeridos.
  - *Hecho cuando:* borrador publicado e indexado en `docs/spec/README.md`. ✅

- [x] **S11 — RFC-0003 Sobre, HPKE y adjuntos.** (2026-12-28, borrador en inglés)
  - [x] [`docs/spec/0003-envelope-hpke-and-attachments.md`](./spec/0003-envelope-hpke-and-attachments.md):
    formato `Envelope` exacto (cabecera clara, `recipients` HPKE por dispositivo, payload
    cifrado), suite HPKE fijada e info/AAD, firma del remitente, procedencia legacy,
    blobs cifrados con claves en el payload, clasificación y retención, vectores requeridos.
  - *Hecho cuando:* borrador publicado e indexado en `docs/spec/README.md`. ✅

- [x] **S12 — RFC-0004 API del relay y admisión.** (2026-12-28, borrador en inglés)
  - [x] [`docs/spec/0004-relay-api-and-admission.md`](./spec/0004-relay-api-and-admission.md):
    endpoints v1 completos, perfil RFC 9421 (roles OwnerAlias/OwnerDevice/Grantee,
    nonces y frescura), pipeline de entrega con idempotencia y cupo atómico, retos PoW
    de uso único, interfaz `AdmissionProvider` y extensión sin dinero en el relay de
    referencia, ciclo de vida/TTL, tabla de errores tipados y vectores requeridos.
  - *Hecho cuando:* borrador publicado e indexado en `docs/spec/README.md`. ✅
    **RFC-0001..0004 redactados** (queda el opcional RFC-0005 de postage, fuera de la app oficial).
- [x] **S13 — Arranque de Fase 1.** (2026-12-29)
  - [x] Scaffold oficial `create-tauri-app` (react-ts, Tauri 2, pnpm) en `apps/desktop/`
    como crate Rust propio (`[workspace]` vacío, fuera del workspace raíz); `pnpm install`
    con lockfile; Vitest con test de humo en verde; `pnpm build` (tsc + Vite) en verde.
  - [x] Job `ui` en `.github/workflows/ci.yml` (pnpm + Node desde `.nvmrc`,
    `pnpm install --frozen-lockfile`, `pnpm test`, `pnpm build`).
  - [x] Build nativo macOS: binario release compilado con Cargo (3,9 MB, 76 s) y
    `SELO.app` montado y firmado ad-hoc. Limitación del entorno del agente: el bundler
    oficial de Tauri y la apertura de ventana fallan en mi sandbox (FSEvents/WindowServer
    no disponibles); la verificación visual/`pnpm tauri build` queda para tu terminal.
  - *Hecho cuando:* scaffold compila, pasa tests y hay build de prueba. ✅ (con la
    limitación de sandbox anotada arriba)
- [x] **S14 — Prototipo visual navegable (datos simulados).** (2026-12-29)
  - [x] Pantallas en `apps/desktop/src/` (sin red ni cripto): onboarding con kit de
    recuperación simulado, bandeja de 4 espacios (Personal/Documentos/Comercial/Cuarentena),
    lector con insignias y adjunto, redacción bajo permiso, alias (crear/deshabilitar),
    permisos (sellar/revocar simulado), cuarentena (aceptar a una categoría/bloquear/borrar)
    y ajustes/migración (maqueta, idioma ES/EN, tema claro/oscuro).
  - [x] Interacciones de estado locales verificadas por `pnpm test` + `pnpm build`.
  - *Hecho cuando:* prototipo navegable con datos simulados compila y pasa tests. ✅

- [x] **S15 — Fase 2 (rodaja 1): vectores + `selo-core`.** (2026-12-29)
  - [x] Vectores independientes en `tests/vectors/rfc0001-identity.json` y
    `rfc0002-canonical-grants.json` (generados con Python/HMAC/curvas puras y contrastados
    con RFC 8032/7748 antes de crearlos; semilla raíz de pruebas marcada como tal).
  - [x] `selo-core`: base32 canónico de `AliasId`, identidad raíz y derivación de alias
    HKDF-SHA512 con Ed25519/X25519 (dalek 3.x), codec dCBOR estricto v1 y `Grant`
    firmado/verificable con `grant_id` — 9 tests en verde; errores tipados `thiserror`.
  - [x] Puertas en verde: fmt, clippy `-D warnings`, test workspace, `cargo deny check`
    (incl. `Unicode-3.0` en la allowlist) y `cargo audit` sin vulnerabilidades
    (subida a dalek 3 / curve25519-dalek 5.1.1 por RUSTSEC-2026-0620).
  - *Hecho cuando:* vectores RFC-0001/0002 en verde en `selo-core`. ✅ Siguiente rodaja:
    `DeviceCert`/`AliasPolicy`/`Revocation` y vectores RFC-0003/0004.

- [x] **S16 — Fase 2 (rodaja 2): objetos de identidad y sobre HPKE.** (2026-12-29)
  - [x] Vectores ampliados: `device_cert` y `alias_policy` en RFC-0001, `revocation` en
    RFC-0002 y nuevo `tests/vectors/rfc0003-envelope.json` (sobre completo y blob,
    generados con HPKE/ChaCha/XChaCha puros en Python y validados contra RFC 9180 A.2.1
    y RFC 8439 §2.8.2 antes de generarlos).
  - [x] `selo-core`: `DeviceCert`/`AliasPolicy`/`Revocation` firmados y verificables
    (`objects`); `Envelope` con cabecera clara, payload, wraps HPKE por dispositivo
    (suite RFC-0003 fijada, info/AAD normativos), firma del remitente y blobs cifrados
    por contenido (`envelope`). Aperturas cruzadas Python→Rust en verde.
  - [x] Puertas en verde: fmt, clippy `-D warnings`, tests (14 en `selo-core`),
    `cargo deny check` y `cargo audit` sobre 66 dependencias.
  - *Hecho cuando:* objetos RFC-0001/0002 firmados y sobre RFC-0003 sellan/abren contra
    vectores independientes. ✅ Siguiente rodaja: BIP39, atestación `_selo`, respaldo
    Argon2id y vectores RFC-0004.

- [x] **S17 — Fase 2 (rodaja 3): BIP39, atestación, respaldo y vectores RFC-0004.** (2026-12-29)
  - [x] BIP39 en `selo-core`: entropía→mnemónico 24 palabras, semilla por frase+passphrase
    y recuperación de entropía, con casos independientes en `tests/vectors/` (incl. el
    vector oficial de entropía cero). Corregido en el camino un error de conteo de bits
    iniciales en PoW cazado por los vectores.
  - [x] Atestación `_selo`: parseo estricto del TXT v1 y comprobación de coincidencia
    clave/relay (rotación solapada incluida).
  - [x] Respaldo cifrado `SELOBAK1`: Argon2id + XChaCha20-Poly1305 con AAD de cabecera y
    topes de parámetros antes de derivar; golden en vectores RFC-0004.
  - [x] RFC-0004: base de firma RFC 9421 del perfil SELO y PoW (digest, validez y búsqueda)
    contra vectores independientes. Puertas en verde (23 tests en `selo-core`, deny con
    `CC0-1.0` añadida para `bip39`, audit sin vulnerabilidades sobre 75 dependencias).
  - *Hecho cuando:* BIP39/atestación/respaldo/RFC-0004 verificados contra vectores. ✅
    Siguiente rodaja: property tests + fuzz de parsers y CLI `selo-dev` offline.

- [x] **S18 — Fase 2 (cierre): property/fuzz + CLI `selo-dev`.** (2026-12-29)
  - [x] `Grant::to_bytes/from_bytes` (wire completo y parseo estricto) para completar el CLI.
  - [x] Property tests (`proptest` en `selo-core`): bytes arbitrarios nunca panican y todo
    lo aceptado re-codifica idéntico; base32 canónico; round-trips de valores hoja.
  - [x] Fuzz targets (`fuzz/`, `cargo-fuzz` + nightly instalado vía espejo local por el
    TLS del proxy): `dcbor_decode`, `base32_decode`, `attestation_parse`,
    `envelope_from_bytes` — build ASAN y 1.000 ejecuciones por target sin crashes.
  - [x] CLI `selo-dev` (`selo-cli`, clap): `identity new/restore`, `alias new`,
    `grant issue/verify`, `envelope seal/open` (offline, passphrase por `SELO_PASSPHRASE`).
    Demo extremo a extremo ejecutada: A crea identidad+alias y emite permiso a B,
    B sella un sobre con adjunto, A lo abre verificando firma y hash del blob. ✅
  - *Hecho cuando:* parsers endurecidos con property/fuzz y demo local entre dos
    identidades funciona. ✅ **Fase 2 cerrada** (criterio de salida cumplido).

- [x] **S19 — Fase 3 (rodaja 1): `selod` esqueleto + compose.** (2026-12-29)
  - [x] Parseo wire en `selo-core` para `DeviceCert`/`AliasPolicy`/`Revocation`
    (`to_bytes`/`from_bytes` estrictos) y `Category::from_wire_str`.
  - [x] `infra/docker-compose.yml` (Postgres 17 + MinIO, healthchecks; sintaxis
    validada — Docker no está instalado en este Mac, queda para validarlo contigo).
  - [x] Binario `selod` (axum/tokio, estado en memoria): `GET /.well-known/selo`,
    `GET /healthz`, `POST /v1/aliases`, `GET|POST /v1/aliases/{id}/policy` (serial
    monótono), `POST /grants` y `/revocations` (verificación de firma del objeto,
    idempotencia) y `GET /usage`. Sin autenticación RFC 9421 todavía (siguiente rodaja).
  - [x] Tests de integración HTTP (oneshot): descubrimiento, ciclo de vida de alias/
    política con conflicto de serial, grant+revocación+usage; smoke test real con
    `curl` contra el servidor en `127.0.0.1:18099`.
  - *Hecho cuando:* `selod` compila, pasa tests de API y responde en local. ✅

- [x] **S20 — Fase 3 (rodaja 2): auth RFC 9421 + mensajes.** (2026-12-29)
  - [x] Autenticación RFC 9421 en `selo-relay` (`auth`): componentes cubiertos exactos del
    perfil, frescura ±300 s, nonces de un solo uso, `Content-Digest` SHA-256 y roles
    OwnerAlias/OwnerDevice/Grantee aplicados en cada endpoint.
  - [x] `POST /v1/messages` con el pipeline de RFC-0004: parseo estricto, alias activa,
    tamaños, idempotencia antes de gastar cupo/prueba, validación de grant (firma,
    vigencia con skew, categoría, revocación), firma del remitente, cuota atómica por
    periodo + rate móvil, clasificación (categoría, delegación legacy con firma de
    procedencia y umbral SPF/DKIM/DMARC, o Cuarentena) y errores tipados.
  - [x] Admisión: `POST /admission/challenge` (PoW de un solo uso), `grants_only` y
    `extension` → `extension_required` (sin proveedores instalados en el esqueleto).
  - [x] `GET /inbox` paginado (dCBOR, `since`/`limit`), `GET /events` long-poll básico,
    `POST/GET /v1/blobs/{id}` con autorización por uploader/dueño. Todo en memoria:
    la persistencia Postgres/S3 y la atestación DNS de grantees `domain`/`bridge`
    quedan para la siguiente rodaja (requiere Docker, no instalado aún).
  - [x] Tests de integración: flujo grant→mensaje con reintento idempotente y cuota
    agotada (429), request sin firmar (401), PoW válido/reutilizado, blobs con/sin auth.
    Puertas en verde (33 tests en total, deny/audit sobre 173 dependencias).
  - *Hecho cuando:* un sobre con permiso entra por HTTP firmado y otro sin firma/PoW
    se rechaza, con tests. ✅

- [x] **S21 — Fase 3 (rodaja 3): Docker + persistencia Postgres.** (2026-12-29)
  - [x] OrbStack 2.3.2 instalado por el usuario y verificado (`docker` 29.10.2,
    Compose v5.8.1). `infra/docker-compose.yml` levantado: Postgres 17 sano y
    RustFS (S3) sano en `:9000/health` — MinIO comunitario desapareció de Docker
    Hub/Quay en 2026 (repo archivado), así que el servicio S3 usa RustFS.
  - [x] Persistencia Postgres con sqlx: migraciones versionadas en `migrations/`
    (runner idempotente propio, sin el feature `macros` de sqlx para no arrastrar
    drivers SQLite/MySQL con vulnerabilidades), hidratación al arrancar y
    write-through transaccional en alias/grants/revocaciones/retos/mensajes/uso/blobs.
    Sin `SELO_DATABASE_URL`, `selod` sigue en memoria para tests.
  - [x] Test de persistencia contra Postgres real (roundtrip con estado nuevo
    hidratado desde la BD) en local y job `relay-db` en CI con servicio Postgres.
  - *Hecho cuando:* el relay persiste en Postgres y se rehidrata tras reiniciar. ✅
    Siguiente: blobs a S3 (RustFS), retención/janitor, SSE y atestación DNS.

- [x] **S22 — Fase 3 (rodaja 4): blobs a S3 + retención/janitor.** (2026-12-29)
  - [x] Cliente S3 mínimo propio (`selo-relay/src/s3.rs`, SigV4 + HTTP/1.1, sin SDK):
    `ensure_bucket`/`put`/`get`/`delete`, con su firma contrastada contra un valor de
    referencia calculado independientemente. Con `SELO_S3_ENDPOINT`, los blobs se
    guardan en RustFS (metadatos en Postgres, ciphertext vacío en la fila).
  - [x] Janitor (`run_janitor`, bucle de 60 s en `selod`): borra mensajes entregados
    (progreso de todos los dispositivos destinatarios en la política vigente) o
    caducados (TTL por defecto 30 días o `expires_at` del sobre), blobs huérfanos
    caducados y no referenciados, retos vencidos y timestamps de rate antiguos — en
    memoria, Postgres y S3.
  - [x] Tests: roundtrip S3 real contra RustFS del compose (gateado por
    `SELO_TEST_S3_ENDPOINT`, también en el job `relay-db` de CI) y janitor con
    mensaje caducado. Puertas en verde (37 tests en total).
  - *Hecho cuando:* blobs viven en S3 y la retención borra lo entregado/caducado. ✅
    Siguiente: streaming SSE, atestación DNS `_selo` y trait `AdmissionProvider`.

- [x] **S23 — Fase 3 (rodaja 5): SSE, DNS `_selo` y `AdmissionProvider`.** (2026-12-29)
  - [x] Trait `AdmissionProvider` en `selo-relay/src/admission.rs`: proveedores
    `grants` y `contact_requests` extraídos del handler con la misma semántica
    (cuota/challenge devueltos como resultado para persistir); selección por `kind`.
  - [x] Atestación DNS en el relay: resolución `_selo.<dominio>` TXT con
    `hickory-resolver` (configuración del sistema) antes de decidir; los grantees
    `domain`/`bridge` solo entregan si alguna registro atestigua clave+relay.
    En tests se inyectan registros vía `set_test_txt_records`.
  - [x] `GET /events?stream=1`: streaming SSE real (`text/event-stream`, heartbeat 15 s)
    sobre el mismo estado; el long-poll JSON sigue siendo el comportamiento por defecto.
  - [x] Tests: grantee de dominio con/sin atestación (202 vs 403) y SSE por TCP real
    recibiendo el evento del mensaje. Puertas en verde (39 tests, deny/audit sobre
    317 dependencias).
  - *Hecho cuando:* admisión tipada con atestación DNS y eventos en streaming. ✅
    Siguiente: rate limiting/límites, config TOML + imagen Docker de `selod`,
    logs/métricas y tests de integración ampliados.

- [x] **S24 — Fase 3 (rodaja 6): rate limiting, logs, timeouts y métricas.** (2026-12-29)
  - [x] Rate limiting por ventanas deslizantes en memoria: IP en registro (10/min),
    retos (10/min IP, 30/min alias) y mensajes (60/min IP, 120/min clave,
    10/min IP en contact requests), blobs por clave (120/min); exceso → `429
    rate_limited` con cabecera `Retry-After` y `details.retry_after`.
  - [x] Endurecimiento HTTP: límite de cuerpo 1 MiB (existente), `TimeoutLayer` de
    30 s y `TraceLayer` (tower-http).
  - [x] Logs estructurados JSON sin contenido/asunto/sender (tracing-subscriber,
    `SELO_LOG`, evento de aceptación con alias truncado) y `GET /metrics` con
    contadores agregados (`selo_http_responses_total{code}`, mensajes aceptados/
    rechazados) — sin etiquetas por alias.
  - [x] Tests: el 11º reto por minuto devuelve 429 y `/metrics` expone el contador
    `code="429"`. Puertas en verde (40 tests, deny/audit sobre 329 dependencias).
  - *Hecho cuando:* abuso básico acotado por IP/clave/alias y operación observable
    sin filtrar contenido. ✅ Siguiente: config TOML + imagen Docker de `selod`,
    servicio en el compose y guía de auto-hospedaje (cierre de Fase 3).

- [x] **S25 — Fase 3 (cierre): config, imagen Docker, tests y demo.** (2026-12-29)
  - [x] Configuración TOML de `selod` (`SELO_CONFIG`) con overrides por entorno campo
    a campo (dominio, bind, BD, S3, TTL, log); sin BD sigue en memoria para tests.
  - [x] Imagen Docker multi-stage (`infra/Dockerfile.selod`) construida y servicio
    `selod` en el compose (espera a Postgres/S3 sanos); stack completo verificado:
    `selod` de Docker responde en `:8080` con persistencia y S3 activos.
  - [x] Tests de escenarios restantes: permiso caducado y revocado al entregar,
    categoría retirada por nueva política, firma inválida, replay de nonce y
    cuerpo >1 MiB.
  - [x] Demo visible `scripts/demo-relay.py` ejecutada contra el `selod` de Docker:
    dos identidades CLI, permiso, sobre HPKE con blob en S3 entregado y abierto por
    el destinatario (firma y hash verificados) y revocación que bloquea el siguiente
    envío. Guía en [`SELF_HOSTING.md`](./SELF_HOSTING.md).
  - *Hecho cuando:* Fase 3 operativa de punta a punta y reproducible por el usuario. ✅
    Siguiente: Fase 4 (integrar la app con `selo-client`/IPC real, sync contra `selod`).

- [x] **S26 — Fase 4 (rodaja 1): `selo-client` + IPC real en la app.** (2026-12-29)
  - [x] `selo-client` deja de estar vacío: identidad (crear con entropía OS,
    desbloquear desde el blob `SELOBAK1` —mismo formato que la CLI—, derivar alias,
    política inicial), emisión de grants y sellado/apertura de sobre entre identidades,
    con tests (roundtrip de identidad y flujo sellar→abrir entre dos identidades).
  - [x] Comandos Tauri reales (`identity_create/unlock`, `alias_create`, `grant_issue`,
    `session_snapshot`) con estado de sesión en Rust; la pantalla de onboarding crea y
    desbloquea identidades de verdad (mnemónico + backup en texto para guardarlos), y
    alias/permisos reales aparecen sobre los ejemplos simulados.
  - [x] Verificado: `pnpm test`/`pnpm build`, binario Tauri compilado y clippy del crate
    `selo-desktop`, más puertas del workspace (45 tests, deny/audit en verde). La
    ventana no se abre desde el sandbox del agente (WindowServer no disponible):
    probarlo con `pnpm tauri dev` en el Mac del usuario.
  - *Hecho cuando:* la app crea una identidad real por IPC y emite alias/permisos
    firmados con `selo-client`. ✅ Siguiente: sync HTTP contra `selod` (registro de
    alias, inbox/events, envío) sustituyendo los datos simulados restantes.

- [x] **S27 — Incorporación de revisión externa (docs).** (2026-12-29)
  - [x] [`docs/NOTAS-REVISION-EXTERNA.md`](./NOTAS-REVISION-EXTERNA.md): qué ya estaba
    en el diseño, qué se acepta como brecha (recuperación UX, sin FS/PCS en v1,
    metadatos, límites de la revocación y del PoW) y posicionamiento adoptado.
  - [x] Actualizados README (estado real implementado vs. aspiracional y lema),
    MIGRATION (direcciones gateway por servicio, rechazo/descarte configurable,
    conservación del MIME original, extensión de navegador P2), THREAT_MODEL
    (T6 bis, T8) y ROADMAP Fase 6B (recepción SMTP temprana como hito).
  - *Hecho cuando:* los apuntes quedan en el proyecto y enlazados. ✅

- [x] **S28 — Fase 4 (rodaja 2): sync HTTP contra `selod`.** (2026-12-29)
  - [x] `selo-client::sync::RelayClient` (reqwest + rustls, sin proxies de entorno):
    firma RFC 9421 de cada petición, registro/publicación de política, grants y
    revocaciones, subida/descarga de blobs, envío con/sin PoW, inbox paginado y
    long-poll de eventos. Errores tipados con código del relay.
  - [x] Test de integración HTTP real (TCP loopback contra `selod` en memoria):
    dos identidades intercambian un sobre con adjunto, el destinatario lo abre y
    descarga el blob, y tras revocar el envío rebota `grant_revoked`.
  - [x] Comandos Tauri `relay_register_alias`, `relay_send`, `relay_fetch_inbox` y
    paneles reales en Compose (enviar vía relay) e Inbox (fetch & open) de la app,
    con los ejemplos simulados separados y etiquetados. Esquema público del relay
    configurable (`SELO_PUBLIC_SCHEME` / `X-Forwarded-Proto`) para `@target-uri`.
  - *Hecho cuando:* la librería cliente habla con `selod` de punta a punta y la app
    puede enviar/recibir mensajes reales. ✅ Siguiente: keystore del SO + almacén
    local cifrado en `selo-client`, y eventos SSE desde la app.

- [x] **S29 — Fase 4 (rodaja 3): keystore del SO + almacén local cifrado.** (2026-12-29)
  - [x] `selo-client::keystore`: trait `Keystore` con memoria (tests) y sistema
    (`keyring`: Keychain/Credential Manager/Secret Service); la clave del almacén y
    el backup de identidad viven ahí (`provision_identity`).
  - [x] `selo-client::store`: SQLite SQLCipher (rusqlite `bundled-sqlcipher`) con
    clave desde el keystore; tablas de alias, grants (documento firmado) y mensajes
    abiertos (con adjuntos descifrados), con tests de roundtrip y clave errónea.
  - [x] App: comandos `identity_create_keystore`/`identity_unlock_keystore` (con
    auto-unlock al arrancar si ya hay identidad), persistencia de alias/grants al
    crearlos y de mensajes+adjuntos al abrirlos desde el relay; el backup pegado
    queda como vía avanzada. Puertas en verde (49 tests, deny/audit sobre 363
    dependencias; `blessing`/`WTFPL` de SQLite/libtomcrypt en la allowlist).
  - *Hecho cuando:* la identidad sobrevive reinicios sin secretos en texto plano
    en la UI, con el almacén cifrado. ✅ Siguiente: eventos SSE en la app y
    sustitución de los datos simulados restantes (bandeja/lectura reales).

- [x] **S30 — Fase 4 (rodaja 4): app solo-real, clasificación al abrir y revocación.** (2026-12-29)
  - [x] Eliminados todos los datos simulados de la UI (`data.ts` y pantallas de
    ejemplo): al abrir, la app muestra únicamente identidad/alias/permisos/
    bandeja reales (vacía si aún no hay nada), con el orden de uso explicado.
  - [x] Clasificación local al abrir un mensaje del relay: `contact_request` y
    procedencia `legacy_bridge` → Cuarentena; con grant, categoría del permiso
    (personal/documents/commercial) → espacio correspondiente.
  - [x] Revocación desde la app: comando `relay_revoke_grant` (firma y publica la
    revocación en el relay) + tabla `revocations` en el almacén local para
    reflejar el estado tras reiniciar.
  - [x] Fixes de las pruebas manuales tras S29: args camelCase en IPC del relay,
    auto-unlock desde el keystore al arrancar, ids base32 válidos en ejemplos
    (ya retirados), recuperación desde las 24 palabras
    (`provision_identity_from_mnemonic`) y ajustes persistidos en `localStorage`.
    Puertas en verde (48 tests Rust + 1 frontend, deny/audit sobre 363 deps).
  - *Hecho cuando:* abrir la app muestra solo funcionalidad real y un mensaje
    abierto cae en su espacio correcto. ✅ Siguiente: eventos SSE en la app
    (actualización sin pulsar Fetch) y bandeja persistente desde el almacén.

- [x] **S31 — Fase 4 (rodaja 5): onboarding simple de cuenta + recuperación del almacén.** (2026-12-29)
  - [x] Error «file is not a database» al crear la identidad: el `store.db`
    existente estaba cifrado con otra clave (dos primeras aperturas en carrera
    generaron dos claves). Ahora `provision_*` archiva el fichero ilegible
    como `store.db.invalid-<ts>` (nunca lo borra) y crea un almacén nuevo con
    la clave actual del keystore; la identidad se desbloquea igual. Las
    provisiones en Tauri se serializan con un lock para que no haya carreras.
  - [x] Onboarding rediseñado según uso real: botón principal **Create account**
    (guarda en el keystore del SO; al reabrir, la cuenta aparece sola y
    desbloqueada). Fuera el flujo avanzado de passphrase/backup de la UI.
  - [x] Palabras de recuperación visibles **una sola vez**: se muestran solo al
    crear la cuenta, con aviso, y el botón «I’ve saved them» las borra de la
    pantalla para siempre; solo hacen falta para restaurar tras perder la
    sesión o en otro dispositivo (panel separado, que también las limpia).
  - *Hecho cuando:* crear cuenta no exige pegar secretos y el error de almacén
    ilegible se recupera sin tocar el código. ✅ Siguiente: SSE en la app y
    bandeja persistente desde el almacén.

- [x] **S32 — Fase 4 (rodaja 6): sesión persistente de verdad + cerrar sesión.** (2026-12-29)
  - [x] Causa de «no se guarda mi cuenta»: la copia de la identidad en el
    keystore se cifraba con una frase derivada de la clave del almacén (otra
    entrada); si se desincronizaban, la identidad no se podía leer. Ahora la
    identidad se guarda en el keystore como entrada v1 independiente de la
    clave del almacén (el SO es la protección en reposo), con migración
    automática del formato legado cuando aún es legible.
  - [x] Un legado ilegible ya no se sustituye en silencio: error claro que
    apunta a restaurar con las palabras (la frase es la autoridad y permite
    re-guardar) o a olvidar la sesión en este dispositivo.
  - [x] **Close session on this device** (`identity_forget` + `forget_identity`):
    borra identidad y clave del keystore y limpia la sesión en memoria; la
    cuenta vuelve a mostrarse solo tras crear/restaurar de nuevo.
  - [x] Al arrancar, tras el auto-unlock se relee el snapshot: los alias y
    permisos del almacén cifrado reaparecen (antes la lista salía vacía), y un
    fallo de desbloqueo distinto de «sin cuenta guardada» se muestra en vez
    de tragárselo en silencio. 50 tests Rust + 1 frontend en verde.
  - *Hecho cuando:* crear cuenta una vez basta hasta cerrar sesión, como en
    cualquier app de correo. ✅ Siguiente: SSE en la app y bandeja persistente.

- [x] **S33 — Fase 4 (rodaja 7): pantalla de acceso y usuario en la esquina.** (2026-12-29)
  - [x] Eliminada la pestaña de Onboarding. Al abrir: breve «Opening your
    saved session…»; si hay cuenta guardada en el keystore, entra directa a
    la app; si no, **pantalla de acceso** a pantalla completa con dos caminos
    típicos: **Create a new account** o **Enter with your 24 recovery words**.
  - [x] Tras crear cuenta, pantalla única de palabras de recuperación (una
    sola vez; al confirmar se borran y se entra en la app).
  - [x] Usuario en la **esquina superior derecha**: chip con avatar que abre
    un desplegable con la cuenta guardada (identity_id, dispositivo y claves
    públicas) y **Close session**. Al cerrar sesión, la app vuelve a la
    pantalla de acceso y el keystore queda vacío, así que no entra sola.
  - [x] La pantalla de acceso conserva la salida de emergencia «Forget the
    saved session on this device» para cuentas guardadas ilegibles.
  - *Hecho cuando:* abrir SELO sin cuenta pide crearla o tus 24 palabras, con
    cuenta guardada entra solo, y cerrar sesión devuelve a esa pantalla.
    ✅ Siguiente: SSE en la app y bandeja persistente.

- [x] **S34 — Fase 4 (rodaja 8): pantalla de acceso grande y sin recorte.** (2026-12-29)
  - [x] La pantalla de acceso salía recortada en ventanas bajas (centrado flex
    con desbordamiento): ahora es columna con scroll y tarjeta centrada con
    `margin:auto` (centra si cabe, sube arriba si no), más grande (660px,
    tipografía mayor) y ventana inicial de 1100×780 (mín. 760×560).
  - [x] Fuera el botón «Unlock saved account» de la pantalla de acceso: era
    redundante y confuso (el desbloqueo de la cuenta guardada ya es
    automático al abrir). Quedan los dos caminos claros: crear cuenta nueva
    o restaurar con las 24 palabras.
  - *Hecho cuando:* la pantalla de inicio se ve entera y grande, con solo
    crear/restaurar. ✅ Siguiente: SSE en la app y bandeja persistente.

- [x] **S35 — Fase 4 (rodaja 9): altura sí, anchura no.** (2026-12-29)
  - [x] Corrección sobre S34: la ventana vuelve a 800 de ancho (tarjeta de
    acceso estrecha, 520px) y crece solo en alto: 800×920 (mín. 720×640), para
    que la pantalla de inicio se vea entera sin ensanchar.
  - *Hecho cuando:* el inicio se ve completo en una ventana alta y estrecha.
    ✅ Siguiente: SSE en la app y bandeja persistente.

- [x] **S36 — Fase 4 (rodaja 10): relay URL loopback, avisos que caducan y ajustes duraderos.** (2026-12-29)
  - [x] Error «https://127.0.0.1:8080»: la URL guardada llevaba `https://` y
    `selod` local es HTTP. Ahora `RelayClient` normaliza (loopback siempre
    `http://`, esquema opcional) y la UI normaliza al guardar; el error de
    conexión dice «could not connect… is selod running there?».
  - [x] Los avisos/errores ya no se acumulan: componente `Banner` con ✕ y
    caducidad automática a los 6 s.
  - [x] Ajustes persistentes de verdad: además de `localStorage`, se guardan
    en `settings.json` (carpeta de datos de la app) vía
    `app_settings_load/save` y se cargan al abrir, antes de desbloquear; el
    relay URL, idioma y tema oscuro sobreviven a cada sesión.
  - *Hecho cuando:* guardar ajustes basta para reabrir y verlos, sin errores
    pegados ni `https://` en loopback. ✅ Siguiente: SSE y bandeja persistente.

- [x] **S37 — Fase 4 (rodaja 11): la sesión guardada sobrevive de verdad.** (2026-12-29)
  - [x] Diagnóstico en la máquina del usuario: cinco `store.db.invalid-*`
    archivados — cada recompilación de desarrollo cambia la identidad de
    firma ad-hoc del binario y macOS deja de ver los ítems del Keychain de la
    compilación anterior («no entry»), así que cada arranque creaba identidad
    y clave nuevas en silencio.
  - [x] `SystemKeystore::with_fallback_dir`: ficheros privados (0600) en
    `app-data/keystore/` como respaldo autoritativo si existen, Keychain como
    espejo best-effort y fuente de migración (backfill al leer). La sesión
    ya persiste entre recompilaciones; test de roundtrip del fallback.
  - [x] `settings.json` también se guarda al cargar los ajustes (antes solo
    al cambiarlos), con lo que relay/tema/idioma quedan fijados desde el
    primer arranque que los usa.
  - *Hecho cuando:* crear cuenta una vez y reabrir entra directo a esa cuenta
    hasta cerrar sesión, recompile lo que se recompiles. ✅ Siguiente: SSE.

- [x] **S38 — Fase 4 (rodaja 12): fuera el 401 al registrar y borrar alias.** (2026-12-29)
  - [x] Causa del `401 authentication_failed` al registrar: el relay
    reconstruía `@target-uri` con esquema `https` por defecto, pero `selod`
    sirve HTTP plano y el cliente firma `http://…` (los tests lo ocultaban
    fijando el esquema a mano). Default del relay ahora `http` (detrás de un
    terminador TLS: `X-Forwarded-Proto` o `SELO_PUBLIC_SCHEME=https`, ya
    soportado); compose lo fija explícito y la demo firma contra su URL real.
    Los tests del relay que simulan un relay público TLS fijan `https` en su
    helper de estado.
  - [x] Borrado de alias de punta a punta: endpoint `DELETE /v1/aliases/{id}`
    firmado con la clave del alias (cascada en Postgres, blobs huérfanos para
    el janitor), `RelayClient::delete_alias`, `LocalStore::delete_alias`
    (alias + grants/revocaciones/mensajes locales) y botón **Delete** en la
    app (confirma antes; si el relay rechaza, no se borra nada local).
  - [x] Verificado: workspace en verde (52 Rust + 1 frontend) y demo
    `scripts/demo-relay.py` contra el `selod` de Docker reconstruido
    (registro 201, flujo completo OK).
  - *Hecho cuando:* registrar un alias desde la app no devuelve 401 y un
    alias se puede eliminar. ✅ Siguiente: SSE en la app.

- [x] **S39 — Fase 4 (rodaja 13): bandeja típica por buzones + redactar normal.** (2026-12-29)
  - [x] Al entrar, la primera pantalla es el **Inbox general** (suma de todos
    los alias), con los buzones en la barra lateral: Inbox (all), uno por
    alias (Shopping, Documents, Importante… con su dirección y contador) y
    Quarantine. Cada mensaje lleva insignia de alias y de espacio.
  - [x] Botón **Compose** arriba en la barra lateral y redactar típico:
    De (tu alias) / Para alias / Permiso (automático si existe) / Asunto /
    Mensaje; las claves manuales quedan tras «Advanced». Enviar a un alias
    propio ya no exige pegar hex: usa tu propio dispositivo.
  - [x] Crear alias en un clic desde la barra lateral (`+ Add`); eliminar
    alias desde Aliases o desde la cabecera del buzón con confirmación en
    dos pasos **en la interfaz** (el `window.confirm` anterior no se mostraba
    en la webview y el borrado parecía no funcionar). El borrado siempre
    limpia el dispositivo y avisa si el relay no pudo borrar su copia.
  - [x] Los mensajes abiertos se persisten con alias/espacio/tipo/verificado
    (columnas nuevas con migración) y el snapshot inicial los carga, así el
    Inbox general se ve al abrir sin re-descargar.
  - *Hecho cuando:* la app abre en tu bandeja con tus buzones, redactas como
    en cualquier cliente y crear/eliminar alias es inmediato. ✅ Siguiente: SSE.

- [x] **S40 — Fase 4 (rodaja 14): el alias crea su buzón, sin «new mailbox».** (2026-12-29)
  - [x] Fuera el concepto «New mailbox» de la UI: la barra lateral se titula
    «Your aliases», el alta rápida es «New alias, e.g. Shopping» y al crear
    un alias su buzón aparece solo en la lista (Inbox (all) suma todos).
  - *Hecho cuando:* crear un alias basta para tener su buzón en la barra
    lateral. ✅ Siguiente: SSE en la app.

> El detalle de fases posteriores está en [`ROADMAP.md`](./ROADMAP.md). Este orden puede
> cambiar según lo que decidamos al cerrar cada sesión.

---

## 5. Decisiones abiertas que necesito de ti (cuando toque)

| Tema | Para cuándo | Estado |
| --- | --- | --- |
| ¿Autorizas instalar Blood 0.0.25 en tu Mac? | S1 | hecho (2026-12-28) |
| Licencia: ¿Apache-2.0 para todo o AGPL-3.0 solo para relay/app? | antes de contribuciones externas | pendiente |
| Relay público alpha: ¿lo alojamos nosotros o solo auto-hospedado? | F2–F3 | pendiente |
| Dedicación (horas/semana) y equipo | para ajustar calendario | pendiente |
| UI: React (propuesto) o Svelte | inicio F1 | pendiente |
| Público inicial e idiomas (¿ES/EN desde el prototipo?) | inicio F1 | pendiente |

---

## 6. Registro de sesiones

| Fecha | Sesión | Resultado | Commit |
| --- | --- | --- | --- |
| 2026-12-28 | S0 | Plan de trabajo creado y publicado; siguiente: S1 (instalar Blood) | `b7d0d89` |
| 2026-12-28 | S1 | Blood 0.0.25 instalado en `~/.blood` y verificado; notas en `spikes/blood/NOTAS.md`; siguiente: S2 (primer proyecto) | `6584d1c` |
| 2026-12-28 | S2 | Mini-CLI `selo-lab` creado en `spikes/blood/selo-lab/` (JSON, subcomandos, 9 tests, propiedad); siguiente: S3 (cobertura) | `01c8323` |
| 2026-12-28 | S3 | Inventario de cobertura y `coverage-lab` (CBOR CDE + vectores cripto RFC; 11 tests); faltan HPKE/XChaCha20/BIP39/dCBOR; siguiente: S4 (UI/WASM) | `cfec8da` |
| 2026-12-28 | S5 | Spike cerrado: S4 cancelada y decisión **NO GO** para Blood (anexo ADR-0002); se pasa a Rust; siguiente: S7 (entorno Rust) | `c0c56a9` |
| 2026-12-28 | S7 | Rust 1.101.0 instalado con rustup y verificado (hola mundo en verde); siguiente: Node LTS + pnpm (pedir autorización) | `2ecc9e3` |
| 2026-12-28 | S7 | Node LTS v26.15.1 + pnpm 12.31.0 instalados en `~/.local/node` y verificados; **S7 cerrada**; siguiente: S8 (workspace Rust + CI) | `bf527d2` |
| 2026-12-28 | S8 | Workspace Rust creado (5 crates vacías, toolchain 1.101.0, `deny.toml`, CI); fmt/clippy/test/deny/audit en verde en local; siguiente: S9 (RFC-0001) | `bb54fe5` |
| 2026-12-28 | S9 | RFC-0001 (identidad, dispositivos y alias) redactado como borrador en `docs/spec/`; siguiente: S10 (RFC-0002, dCBOR/permisos) | `647ac28` |
| 2026-12-28 | S10 | RFC-0002 (perfil dCBOR v1, `Grant`/`Revocation`, DNS `_selo`) redactado como borrador; siguiente: S11 (RFC-0003, sobre/HPKE) | `86c24f9` |
| 2026-12-28 | S11 | RFC-0003 (sobre, HPKE por dispositivo, payload, blobs y procedencia legacy) redactado como borrador; siguiente: S12 (RFC-0004, API del relay) | `d319b2a` |
| 2026-12-28 | S12 | RFC-0004 (API del relay, RFC 9421, PoW, extensión de admisión) redactado como borrador — **spec base completa (0001–0004)**; siguiente: S13 (scaffold Tauri, Fase 1) | `fd1692b` |
| 2026-12-29 | S13 | Scaffold Tauri 2 + React en `apps/desktop` con Vitest, CI de UI y binario release macOS compilado (bundler/ventana no verificables en el sandbox del agente); siguiente: S14 (prototipo visual) | `a753abb` |
| 2026-12-29 | S14 | Prototipo visual navegable con datos simulados (onboarding, bandeja, lector, redacción, alias, permisos, cuarentena, ajustes); siguiente: Fase 2 (núcleo `selo-core` con vectores RFC-0001/0002) | `7c8b938` |
| 2026-12-29 | S15 | Fase 2 rodaja 1: vectores RFC-0001/0002 + `selo-core` (derivación de alias, dCBOR estricto, `Grant` firmado); 9 tests y deny/audit en verde; siguiente: `DeviceCert`/`AliasPolicy`/`Revocation` + Envelope | `2c624cb` |
| 2026-12-29 | S16 | Fase 2 rodaja 2: `DeviceCert`/`AliasPolicy`/`Revocation` y Envelope HPKE con vectores RFC-0003 (Python↔Rust); 14 tests y deny/audit en verde; siguiente: BIP39, DNS `_selo`, respaldo Argon2id | `c5f00cb` |
| 2026-12-29 | S17 | Fase 2 rodaja 3: BIP39, atestación `_selo`, respaldo Argon2id `SELOBAK1` y vectores RFC-0004 (RFC 9421 + PoW); 23 tests y deny/audit en verde; siguiente: property/fuzz + CLI `selo-dev` | `7288f3e` |
| 2026-12-29 | S18 | Fase 2 cierre: proptest + 4 fuzz targets (1.000 runs c/u sin crashes) + CLI `selo-dev` con demo A→B completa; siguiente: Fase 3 (relay MVP `selod`) | `06ccdf8` |
| 2026-12-29 | S19 | Fase 3 rodaja 1: `selod` (axum) con descubrimiento/política/grants/revocaciones/usage en memoria + `docker-compose.yml` (Postgres/MinIO, sin validar con Docker: no instalado); siguiente: persistencia Postgres + auth RFC 9421 | `ca76898` |
| 2026-12-29 | S20 | Fase 3 rodaja 2: auth RFC 9421 con roles + `POST /v1/messages` (admisión PoW/grants, cuota atómica, idempotencia, clasificación legacy), inbox/events y blobs en memoria; siguiente: persistencia Postgres/S3 (requiere instalar Docker) | `4de8c80` |
| 2026-12-29 | S21 | Fase 3 rodaja 3: Docker verificado (OrbStack), compose levantado (Postgres + RustFS S3; MinIO retirado upstream en 2026) y persistencia Postgres (sqlx, migraciones, hidratación + write-through); siguiente: blobs a S3, retención/janitor, SSE, DNS `_selo` | `7ac84dc` |
| 2026-12-29 | S22 | Fase 3 rodaja 4: blobs a S3 (cliente SigV4 propio contra RustFS real) + janitor de retención (entregados/caducados, huérfanos, retos); siguiente: SSE en streaming, DNS `_selo`, `AdmissionProvider` | `9ab8543` |
| 2026-12-29 | S23 | Fase 3 rodaja 5: trait `AdmissionProvider` (grants/contact_requests), atestación DNS `_selo` con hickory y SSE en streaming (`?stream=1`); siguiente: rate limiting, config/imagen Docker, logs/métricas | `e89fb4f` |
| 2026-12-29 | S24 | Fase 3 rodaja 6: rate limiting por IP/clave/alias, timeouts, logs JSON sin contenido y `/metrics` con contadores agregados; siguiente: config TOML + imagen Docker `selod` y guía de auto-hospedaje | `24ddf5a` |
| 2026-12-29 | S25 | Fase 3 cierre: config TOML de `selod`, imagen Docker + servicio en compose, tests de escenarios (caducado/revocado/categoría/firma/replay/oversize) y demo extremo a extremo contra el `selod` de Docker; siguiente: Fase 4 (app integrada) | `ab6a92d` |
| 2026-12-29 | S26 | Fase 4 rodaja 1: `selo-client` real (identidad/alias/grants/sobre) y comandos IPC Tauri cableados en onboarding/alias/permisos; siguiente: sync HTTP contra `selod` | `3f5a785` |
| 2026-12-29 | S27 | Notas de revisión externa incorporadas al proyecto (pasarela SMTP como P0, direcciones gateway por servicio, honestidad FS/UX de recuperación, posicionamiento «soberano dentro, compatible fuera»); siguiente: sync HTTP contra `selod` | `0b35b43` |
| 2026-12-29 | S28 | Fase 4 rodaja 2: sync HTTP en `selo-client` (RFC 9421, registro/grants/blobs/envío/inbox) con test real contra `selod` y paneles reales en la app; siguiente: keystore del SO + almacén local cifrado | `dd37011` |
| 2026-12-29 | S29 | Fase 4 rodaja 3: keystore del SO (`keyring`) + almacén local SQLCipher (alias/grants/mensajes persistentes, auto-unlock en la app); siguiente: SSE en la app y bandeja real persistente | `3c6640d` |
| 2026-12-29 | S30 | Fase 4 rodaja 4: app solo-real sin datos simulados, clasificación por espacios al abrir (grant→categoría, legacy/contact→Cuarentena) y revocación desde la app; incluye fixes de las pruebas manuales (camelCase IPC, auto-unlock, restauración por mnemónico, ajustes persistidos); siguiente: SSE en la app y bandeja persistente | `0aadafe` |
| 2026-12-29 | S31 | Fase 4 rodaja 5: onboarding de cuenta simple (crear → guardada en keystore → reabrir sin escribir nada; palabras visibles una vez y borradas) + recuperación automática del almacén ilegible (archivado, provisiones serializadas); siguiente: SSE en la app y bandeja persistente | `1c0ab8e` |
| 2026-12-29 | S32 | Fase 4 rodaja 6: sesión persistente real — identidad en keystore independiente de la clave del almacén (migración legado, error claro si es ilegible, restauración por frase como autoridad), «cerrar sesión en este dispositivo» y recarga de alias tras el auto-unlock; siguiente: SSE en la app y bandeja persistente | `327dfd0` |
| 2026-12-29 | S33 | Fase 4 rodaja 7: pantalla de acceso al abrir (crear cuenta o 24 palabras; entra sola si hay sesión guardada), palabras visibles una vez tras crear, usuario en la esquina superior con desplegable y cierre de sesión que vuelve a la pantalla de acceso; fuera la pestaña de Onboarding; siguiente: SSE en la app y bandeja persistente | `72dfffa` |
| 2026-12-29 | S34 | Fase 4 rodaja 8: pantalla de acceso más grande y sin recorte (scroll + ventana 1100×780) y fuera el botón redundante «Unlock saved account» (el desbloqueo guardado es automático; quedan crear o restaurar con palabras); siguiente: SSE en la app y bandeja persistente | `638d316` |
| 2026-12-29 | S35 | Fase 4 rodaja 9: corrección de S34 — altura sí, anchura no: ventana 800×920 y tarjeta de acceso estrecha (520px); siguiente: SSE en la app y bandeja persistente | `4768678` |
| 2026-12-29 | S36 | Fase 4 rodaja 10: URL de relay loopback normalizada a http (cliente + UI, error de conexión claro), avisos con ✕ y caducidad de 6 s, y ajustes (relay/tema/idioma) persistidos en `settings.json` de la app además de localStorage; siguiente: SSE en la app y bandeja persistente | `45b1cb5` |
| 2026-12-29 | S37 | Fase 4 rodaja 11: la sesión guardada sobrevive de verdad — respaldo privado (0600) en app-data para el keystore (las recompilaciones dev anulaban los ítems del Keychain por cambio de identidad ad-hoc) y guardado de `settings.json` también al cargar; siguiente: SSE en la app y bandeja persistente | `07de3eb` |
| 2026-12-29 | S38 | Fase 4 rodaja 12: fuera el 401 al registrar (esquema por defecto del relay `http`, compose/demo coherentes, tests TLS explícitos) y borrado de alias de punta a punta (DELETE firmado, cliente, almacén local, botón Delete con confirmación); demo E2E contra Docker reconstruido en verde; siguiente: SSE en la app | `64b7168` |
| 2026-12-29 | S39 | Fase 4 rodaja 13: bandeja típica — Inbox general persistente con buzones por alias en la barra lateral (+Quarantine), botón Compose con UI clásica (De/Para/Permiso/Asunto/Mensaje, claves tras Avanzado), alta de alias en un clic y borrado con confirmación en interfaz (el confirm nativo no funcionaba en la webview); siguiente: SSE en la app | `357e6a7` |
| 2026-12-29 | S40 | Fase 4 rodaja 14: fuera «new mailbox» — la barra lateral es «Your aliases», el alta es «New alias» y crear un alias crea su buzón automáticamente; siguiente: SSE en la app | — |
