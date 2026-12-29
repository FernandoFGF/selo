# SELO — Roadmap de ejecución

> Detalle operativo del plan ([`PLAN.md`](./PLAN.md)). Tiempos en semanas (S) o meses (M)
> para **1 desarrollador a tiempo completo**. Con 2–3 personas, solapar fases y comprimir
> ~40 %. A tiempo parcial, multiplicar por ~2.
>
> Convención: cada tarea es un PR pequeño con tests. Una fase se cierra cuando su
> **criterio de salida** se cumple de forma demostrable.
>
> **Prioridad del producto:** app visual en macOS, Linux y Windows. **Pagos:** fuera de la
> ruta crítica (track opcional al final).

---

## Fase 0 — Fundaciones · S1–S3

**Objetivo:** repositorio listo, decisiones registradas, especificación v0.1, spike de
Blood.

- [ ] `git init` y commit inicial con `README.md`, `AGENTS.md`, `manifest.md`, `docs/`,
      `LICENSE` (Apache-2.0), `.gitignore`; remoto `FernandoFGF/selo`.
- [ ] Documentos de comunidad: `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`,
      `GOVERNANCE.md` (borradores).
- [ ] CI (GitHub Actions): `cargo fmt --check`, `cargo clippy -D warnings`, `cargo test`,
      `cargo deny check`, `cargo audit`, Vitest del frontend, build Tauri en matriz
      macOS/Linux/Windows.
- [ ] ADRs 0001–0004 (ya redactados) revisados y aceptados; plantillas en `docs/adr/`.
- [ ] `docs/spec/` borradores RFC-0001..0004 en inglés:
      - RFC-0001 Identidad, dispositivos y alias (borrador ✅ S9).
      - RFC-0002 Permisos, revocaciones y canonicalización (dCBOR, contextos de firma) (borrador ✅ S10).
      - RFC-0003 Sobre, HPKE y adjuntos (borrador ✅ S11).
      - RFC-0004 API del relay y admisión (`grants_only`, `contact_requests`, extensión) (borrador ✅ S12).
- [x] **Spike Blood (cerrado 2026-12-28):** toolchain (✅ S1), mini-CLI `selo-lab` (✅ S2) e
      inventario `coverage-lab` —CBOR CDE (no dCBOR) y vectores cripto; faltan HPKE,
      XChaCha20-Poly1305, BIP39 y dCBOR, y la cripto/TLS no está auditada— (✅ S3); UI/WASM
      cancelada (S4) y decisión **NO GO** en el anexo del ADR-0002 (✅ S5). Se continúa con
      **Rust + Tauri 2**. Notas en `spikes/blood/NOTAS.md`, seguimiento en
      [`WORKPLAN.md`](./WORKPLAN.md).
- [x] `rust-toolchain.toml` (1.101.0) y workspace Rust con CI base (S8, 2026-12-28).
- [x] `infra/docker-compose.yml` (Postgres + RustFS/S3) (S19–S21, validado corriendo
      con OrbStack; MinIO comunitario retirado upstream en 2026).

**Criterio de salida:** CI verde con workspace vacío; spec v0.1 revisable; anexo del spike
Blood escrito; decisiones abiertas de §12 de PLAN.md respondidas o registradas.

---

## Fase 1 — Prototipo visual navegable · S2–S5

**Objetivo:** una app Tauri 2 que se abre en macOS, Linux y Windows y permite **ver y
tocar** el producto con datos simulados (sin cripto ni red todavía).

- [x] Scaffold Tauri 2 + React + Vite + TypeScript en `apps/desktop`; Vitest (S13).
- [ ] IPC tipado (`tauri-specta`); lint/format de UI (comandos IPC reales con
      `selo-client` ✅ S26; `tauri-specta` pendiente).
- [ ] Diseño visual base: layout, tipografía, modo claro/oscuro, iconografía, ES/EN
      (layout y tema claro/oscuro básicos ✅ S14; sync real con el relay ✅ S28).
- [x] Pantallas con datos simulados (prototipo S14, sin red ni cripto):
  - [x] Onboarding (crear identidad → proteger → kit de recuperación → primer alias).
  - [x] Bandeja con 4 espacios (Personal, Documentos, Comercial, Cuarentena) y contadores.
  - [x] Lector de mensaje con insignias de remitente.
  - [x] Redacción (con permiso / solicitud de contacto).
  - [x] Alias (lista, crear, etiquetar, copiar, desactivar).
  - [x] Permisos (lista, uso/cuota, caducidad, revocar, crear por propósito; ejemplo RS
    compras / ofertas).
  - [x] Cuarentena (aceptar, bloquear, reportar, eliminar).
  - [x] Ajustes y Migración (maqueta).
- [ ] Builds de prueba para macOS, Linux y Windows (aunque no estén firmados todavía).
- [ ] Sesión de validación de UX con 3–5 personas; lista de fricciones priorizada.

**Criterio de salida:** prototipo instalable que se abre en los tres sistemas; un usuario
externo completa el flujo "crear alias → crear permiso → ver mensaje en Documentos →
revocar" con datos de ejemplo sin explicación previa.

---

## Fase 2 — Núcleo SELO · S3–S9

**Objetivo:** `selo-core` completo, verificado con vectores, usable desde una CLI offline.

- [ ] Tipos e IDs (`IdentityId`, `AliasId`, `DeviceId`, `GrantId`, `MessageId`) con prefijos
      base32; parseo estricto; tests negativos. (`AliasId` ✅ S15; resto pendiente.)
- [ ] Canonicalización dCBOR y contextos de firma `selo/.../v1`. (Codec dCBOR estricto y
      contexto `grant` ✅ S15.)
- [x] Semilla raíz, BIP39 (24 palabras), derivación de alias (`HKDF-SHA512`), `DeviceCert`,
      `AliasPolicy` (S15–S17).
- [ ] `Grant`: construcción, firma, verificación, vigencia, categoría, restricciones,
      `grant_id` = hash canónico; tests de manipulación de cada campo. (Implementado y
      verificado con vectores ✅ S15; manipulación exhaustiva por campo, pendiente.)
- [x] `Revocation`: firma y verificación (S16; la idempotencia es semántica de
      almacenamiento del relay, Fase 3).
- [x] Attestation de dominio `_selo.<dominio>` (S17: parseo TXT estricto y verificación
      de coincidencia clave/relay, incl. rotación solapada; resolución DNS en cliente
      y relay ✅ S23).
- [x] `Envelope`: cabecera clara, cifrado de contenido, envoltura HPKE por dispositivo,
      firma, apertura; `ContactRequest` como `kind` (S16; admisión PoW en Fase 3).
- [x] Respaldo cifrado (Argon2id + XChaCha20-Poly1305) (S17, formato `SELOBAK1` con
      topes de parámetros; la derivación de claves del almacén local va en `selo-client`).
- [x] Property tests (`proptest`) y fuzz targets (`cargo-fuzz`) de los parsers
      (dCBOR, base32, atestación, envelope) (S18).
- [x] CLI `selo-dev`: `identity new/restore`, `alias new`, `grant issue/verify`,
      `envelope seal/open` (offline) (S18).
- [x] Vectores de prueba congelados en `tests/vectors/`. (RFC-0001..0004 ✅ S15–S17.)

**Criterio de salida:** demo local con dos identidades (A emite permiso, B firma y cifra, A
abre y verifica); manipular cualquier byte relevante falla; vectores congelados.

---

## Fase 3 — Relay MVP (`selod`) · S7–S13

**Objetivo:** relay auto-hospedable que entrega mensajes cifrados y hace cumplir permisos,
cuotas, revocaciones y solicitudes de contacto. **Sin pagos.**

- [x] Modelo de datos (migraciones `sqlx`): `aliases`, `grants`, `revocations`, `usage`,
      `challenges`, `messages`, `blobs` (S21; blobs a S3 en S22).
- [x] Autenticación por firma HTTP (RFC 9421, Ed25519): canonicalización, nonce, ventana
      temporal, claves de alias y `grantee` (S20; atestación DNS de grantees ✅ S23).
- [x] `POST /v1/aliases`, `POST/GET policy`, `GET /.well-known/selo` (S19, en memoria;
      invitación/límite y autenticación RFC 9421 en la siguiente rodaja).
- [x] `POST /v1/messages`: validaciones (tamaño → firma → permiso → revocación → categoría
      → cuota → idempotencia), clasificación por categoría, errores tipados (S20, en memoria).
- [x] Admisión `contact_requests`: `POST /admission/challenge` (PoW) + verificación;
      `grants_only`; tamaño máximo de solicitud (S20).
- [x] Contador de cuota atómico por permiso y periodo; `GET /usage` (S19–S20; atómico
      bajo el lock de escritura del alias, en memoria).
- [x] `GET /inbox` paginado + `GET /events` (S20: inbox dCBOR paginado y long-poll
      básico; streaming SSE con `?stream=1` ✅ S23).
- [x] `POST /grants`, `POST /revocations` (idempotentes, firmados) (S19; efecto
      inmediato al entregar mensajes llega con `POST /messages`).
- [x] Blobs: `POST/GET /v1/blobs` (autorización ✅ S20; almacenamiento S3 RustFS y TTL
      de huérfanos ✅ S22; cuotas por alias, en la rodaja de límites).
- [x] Retención y borrado (entrega confirmada o TTL); `janitor` (S22, bucle de 60 s en `selod`).
- [x] Rate limiting por IP/clave/alias, límites de cuerpo, timeouts, protección DoS básica
      (S24: ventanas deslizantes en memoria, cuerpo 1 MiB, timeout HTTP 30 s).
- [x] Logs estructurados sin contenido ni asunto; `/healthz`; métricas (S24: tracing JSON
      y `/metrics` con contadores agregados en formato Prometheus).
- [x] Configuración TOML + entorno; imagen Docker; `docker compose` de demo (S25;
      guía en [`SELF_HOSTING.md`](./SELF_HOSTING.md)).
- [x] Tests de integración con Postgres real: flujo feliz, permiso caducado/revocado, cuota
      agotada, categoría incorrecta, replay, PoW inválido/caducado, cuerpo enorme, firma
      inválida (S20–S25; caducidad de reto implementada vía `expires_at`).
- [x] Trait `AdmissionProvider` con implementaciones `grants` y `contact_requests` (sin
      extensiones de pago) (S23; registro/configuración de proveedores externos pendiente).

**Criterio de salida:** dos instancias de CLI en máquinas distintas intercambian mensajes
cifrados a través de `selod`; revocar un permiso bloquea el siguiente envío; una solicitud
de contacto con PoW llega a Cuarentena y sin PoW se rechaza; guía de auto-hospedaje escrita.

---

## Fase 4 — App de escritorio alpha integrada · S12–S22

**Objetivo:** la app visual de la fase 1 funciona de verdad contra `selod`: identidad real,
permisos reales, mensajes cifrados reales, sin CLI.

> Avance S26–S30: `selo-client` real (identidad, keystore del SO, almacén local
> SQLCipher, sync HTTP contra `selod`), app **solo-real** (sin datos simulados),
> restauración por mnemónico, clasificación por espacios al abrir y revocación
> desde la app. Pendiente: eventos SSE en la app, bandeja persistente, renovar/
> cuotas en el gestor de permisos, cuarentena accionable y empaquetado final.

- [ ] `selo-client` en Rust: `IdentityManager`, `Keystore` (Keychain, Credential Manager,
      Secret Service, fallback passphrase), `LocalStore` SQLite cifrado (SQLCipher),
      `SyncEngine`, `Outbox`, `RulesEngine`, `GrantManager`.
- [ ] Conectar el frontend (fase 1) con los comandos Tauri reales; estados de carga/error.
- [ ] Onboarding real: crear identidad, proteger, kit de recuperación verificado, elegir
      relay (URL + código), primer alias.
- [ ] Restauración desde frase de 24 palabras o kit; verificación de que restaura alias.
- [ ] Bandeja real: sync, descifrado local, 4 espacios, contadores, digest comercial,
      notificaciones del sistema según espacio.
- [ ] Lector seguro: render aislado sin JS ni recursos remotos; visor de adjuntos;
      insignias (contacto, dominio verificado, desconocido, vía puente, correo clásico).
- [ ] Redacción: permiso existente o nuevo; solicitud de contacto si no hay permiso;
      estados de envío y errores legibles.
- [ ] Gestor de alias y gestor de permisos completos (crear por propósito, renovar,
      revocar, uso/cuota, caducidad, último uso).
- [ ] Cuarentena: aceptar (categoría → permiso), bloquear, reportar, eliminar.
- [ ] Ajustes: relay, notificaciones, modo de admisión por alias, idioma ES/EN, exportar
      datos.
- [ ] Auto-update firmado; builds reproducibles; instaladores macOS (notarizado), Windows,
      Linux (AppImage/deb).
- [ ] Empaquetado de `selod` en Docker y despliegue de un relay de pruebas para el equipo.

**Criterio de salida:** dos personas reales (tú y alguien externo) usan solo la app durante
una semana: intercambian mensajes, crean dos permisos para una marca de prueba, aceptan una
solicitud de contacto y revocan un permiso; la app se instala y actualiza en macOS, Linux y
Windows.

---

## Fase 5 — Alpha privada, hardening y auditoría · S20–S30

**Objetivo:** pasar de "funciona" a "es fiable" con revisión externa.

- [ ] Documentación de usuario (instalación, recuperación, permisos, alias) y guía de
      operador de relay (despliegue, backups, actualización, TLS).
- [ ] Auditoría externa de protocolo y criptografía (15–40 k€ orientativos).
- [ ] Pentest de relay y app de escritorio (8–20 k€ orientativos).
- [ ] Bug bounty / divulgación responsable con alcance y recompensas definidos.
- [ ] Fuzzing continuo, `cargo-vet`, SBOM por release, builds reproducibles.
- [ ] Telemetría opt-in mínima (sin contenido) para las métricas de `PLAN.md` §10.
- [ ] Corregir hallazgos; publicar informe resumido y changelog de seguridad.
- [ ] Alpha privada con 20–50 usuarios (comunidad de privacidad, conocidos, algún relay
      auto-hospedado por terceros); canal de feedback y triaje semanal.

**Criterio de salida:** cero hallazgos críticos/altos abiertos; informe publicado; alpha
operativa con usuarios reales y sin incidencias bloqueantes durante 2 semanas.

---

## Fase 6 — Migración desde email · S24–S38

**Objetivo:** que una persona pueda pasar de su correo clásico a SELO sin perder nada y a su
ritmo. Detalle en [`MIGRATION.md`](./MIGRATION.md).

### 6A — Importador local e invitaciones · S24–S29

- [ ] Conectores de lectura: IMAP genérico, Gmail (OAuth), Microsoft Graph (OAuth),
      `mbox`/`.eml`; credenciales en keystore; solo lectura por defecto.
- [ ] Sincronización y almacén local de lo importado; insignia "correo clásico".
- [ ] Clasificación automática: contactos → Personal; facturas/recibos → Documentos;
      newsletters → Comercial; resto → Cuarentena (sección Correo clásico).
- [ ] Render aislado también para HTML importado; adjuntos en visor aislado.
- [ ] Envío opcional desde la cuenta clásica (SMTP) marcado como "enviado desde correo
      clásico".
- [ ] Invitaciones: correo clásico con enlace de un solo uso (14 días) + servicio de
      enlace mínimo (página de invitación / `selo://invite/<token>`).
- [ ] Límites anti-abuso de invitaciones y reporte.

**Criterio de salida:** usuario con Gmail/Outlook/IMAP ve su correo clasificado en la app
sin que ningún dato salga del dispositivo; puede invitar a un contacto clásico y este
completa la invitación.

### 6B — Puente SMTP (`selo-bridge`) · S29–S35

- [ ] Recepción SMTP (TLS, límites, SPF/DKIM/DMARC) y conversión a sobre SELO con
      `provenance = legacy_bridge`; cifrado para los dispositivos del destinatario.
      (Hito temprano, antes del importador completo: demo Gmail → Documentos → revocar.)
- [ ] Direcciones gateway por servicio (`servicio.sufijo@dominio-puente` → permiso y
      espacio) revocables en SMTP (`550` o descarte silencioso, configurable).
- [ ] Conservación del correo original completo (MIME) como blob cifrado verificable
      junto a los campos parseados.
- [ ] Admisión en Cuarentena por defecto; rechazo si el alias es `grants_only`.
- [ ] Permiso delegado (`grantee.kind = "bridge"` + lista blanca de remitentes clásicos):
      `POST /legacy-allowlist` en `selod`, verificación en el puente.
- [ ] Ventana de respuesta para conversaciones iniciadas por el usuario SELO.
- [ ] Salida SMTP: dirección de puente opaca por alias, DKIM/SPF del puente, pie opcional.
- [ ] Rate limits, límites de tamaño, cuarentena TTL, guía de registro MX y vuelta atrás.
- [ ] Pruebas E2E con Postfix/docker-mailserver y un dominio de prueba.

**Criterio de salida:** un correo enviado desde una cuenta clásica a una dirección de
puente llega a Cuarentena en la app como "vía puente"; con lista blanca explícita llega a
Documentos; una respuesta a un envío SELO→clásico vuelve a la conversación; todo reproducible
con la guía de despliegue.

### 6C — Asistente de migración · S32–S38

- [ ] Panel de progreso: % de correo SELO vs. legacy; remitentes pendientes; dependencia
      del buzón antiguo.
- [ ] Análisis de remitentes frecuentes y propuesta de alias/permisos con un clic.
- [ ] Checklist de servicios migrados y recordatorios.
- [ ] Aviso opcional de nueva dirección (respuesta automática desde el buzón antiguo si el
      usuario lo activa).
- [ ] Sugerencia de apagado del puente cuando el progreso lo indique (nunca automático).

**Criterio de salida:** usuario de prueba recorre los niveles 1 → 4 de `MIGRATION.md` §3
guiado por la app; el panel refleja el progreso real; retirar el puente deja la app
funcionando solo con SELO.

---

## Fase 7 — Federación, multi-dispositivo y v1.0 · M9–M16

**Objetivo:** SELO deja de ser un relay aislado por usuario y se prepara para ser un estándar
abierto creíble.

- [ ] Multi-dispositivo: certificados de dispositivo, lista de dispositivos, revocación,
      sincronización de sobres y de estado de permisos/revocaciones, recuperación de
      historial.
- [ ] Federación relay↔relay: descubrimiento (`/.well-known/selo`), autenticación entre
      relays (TLS + firma), entrega, reintentos, revocaciones, rate limits, reputación y
      listas locales.
- [ ] Suite de conformidad pública (vectores + pruebas de interoperabilidad) y segunda
      implementación mínima que la pase.
- [ ] Directorio/registro de marcas con attestation de dominio; flujo de solicitud de
      permiso marca → usuario (`PermissionRequest`).
- [ ] Congelar especificación 1.0 (RFCs numerados, changelog, guía de implementación).
- [ ] Localización ES/EN completa, accesibilidad básica, onboarding pulido.
- [ ] Relay público gestionado (si se decide): modelo de financiación, texto legal,
      privacidad, política de abuso, revisión legal.
- [ ] Programa de contribuidores, gobernanza compartida, `GOVERNANCE.md` activo.

**Criterio de salida:** v1.0 etiquetada, firmada y auditada; usuario en relay A escribe a
usuario en relay B; app de escritorio en macOS/Linux/Windows con sync multi-dispositivo;
spec 1.0 publicada; ≥ 2 relays independientes operativos.

---

## Track opcional — Extensión de postage (fuera de la ruta crítica)

No está en la app oficial ni bloquea v1.0 (ADR-0003). Se activa si hay interés o
contribuidores:

- [ ] RFC-0005 `selo.ext.postage/v1` (cotización, prueba ligada a mensaje, canje, `402`).
- [ ] Trait `AdmissionProvider` estable en `selod` + documentación para extensiones.
- [ ] Crate/repositorio separado con adaptadores (p. ej. PoW de pago, Cashu, Lightning) y
      cliente de pagos independiente.
- [ ] Modelo de amenazas específico (doble gasto, correlación del pagador, custodia).

---

## Resumen visual

```
S:  1  2  3  4  5  6  7  8  9 10 11 12 13 14 15 16 17 18 19 20 21 22 23 24 25 26 27 28 29 30 31 32 33 34 35 36 37 38
F0  ████████
F1     ████████████
F2        ████████████████████
F3                    ████████████████████
F4                          ████████████████████████████████
F5                                              ████████████████████████████
F6 (6A/6B/6C)                                                ██████████████████████████████████
F7 (M9–M16)     ......................................................................................
```

Hitos go/no-go:

- **G1 (fin F3):** ¿el protocolo resuelve entrega, permisos, revocación y cuarentena sin
  agujeros evidentes?
- **G2 (fin F4):** ¿usuarios reales usan la app visual con fricción aceptable?
- **G3 (fin F5):** ¿pasa auditoría y hay demanda/financiación para fases 6–7?
- **G4 (fin F6):** ¿la migración desde email funciona sin reintroducir spam?

## Registro de cambios

- **v0.3 (dic 2026):** renombrado a SELO; pagos fuera de la ruta crítica; prioridad a la app
  visual de escritorio; añadidas fases de prototipo visual y migración desde email; spike
  de Blood.
- **v0.2 (dic 2026):** versión inicial "EMAIL V2".

