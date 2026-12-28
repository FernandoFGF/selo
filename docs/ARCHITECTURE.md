# SELO — Arquitectura del sistema

> Versión 0.1 · Diciembre 2026 · Documento vivo
>
> Diseño técnico completo del protocolo SELO y de la implementación de referencia. Acompaña
> a [`PLAN.md`](./PLAN.md) (estrategia), [`MIGRATION.md`](./MIGRATION.md) (migración desde
> email), [`ROADMAP.md`](./ROADMAP.md) y [`THREAT_MODEL.md`](./THREAT_MODEL.md).

---

## 1. Resumen y principios

SELO sustituye el modelo "cualquiera que conoce mi dirección puede escribirme" por otro
basado en **identidad privada, alias independientes y permisos firmados**. El correo
clásico se integra por capas mediante importador local, puente SMTP e invitaciones.

```
                         ┌─────────────────────── Relay destino (autoritativo del alias) ─┐
[App SELO A] ──HTTPS──▶ │ selod: API · admisión · permisos · cuotas · revocaciones        │
(core Rust + Tauri)      │ Postgres (metadatos) · S3/MinIO (sobres y adjuntos cifrados)    │
                         └─────────────────────────────────────────────────────────────────┘
[App SELO B] ──HTTPS (firma de petición)──▶ mismo relay (descarga su bandeja cifrada)

[Correo clásico] ──SMTP──▶ [selo-bridge] ──▶ [selod]   (procedencia legacy, Cuarentena)
[Buzón clásico] ◀──IMAP──▶ [App SELO: importador local] (solo lectura, en el dispositivo)
```

**Invariantes** (ver [`PLAN.md`](./PLAN.md) §2): la semilla raíz nunca sale del dispositivo;
cada alias tiene claves propias; el relay nunca ve contenido en claro; las reglas de
privacidad se aplican también en el cliente; los permisos no son bearer; nada de
criptografía propia; la app oficial no gestiona dinero.

**Lenguaje y stack** (ADR-0002): Rust en núcleo, relay, CLI y lógica de cliente; Tauri 2 +
React + TypeScript en la app de escritorio (macOS, Linux, Windows). Blood se evalúa en un
spike acotado, no se usa en el núcleo.

---

## 2. Vista de contexto y contenedores

### 2.1 Actores

- **Usuario:** dueño de una identidad y sus alias. Usa la app de escritorio.
- **Remitente:** otro usuario SELO, una marca (dominio con attestation) o un puente SMTP.
- **Operador de relay:** ejecuta `selod` (el propio usuario, un proveedor comunitario o uno
  gestionado).

### 2.2 Contenedores

| Contenedor                         | Tecnología                    | Responsabilidad                                                        |
| ---------------------------------- | ----------------------------- | ---------------------------------------------------------------------- |
| **App de escritorio** (`apps/desktop`) | Tauri 2 + React + TS + Rust | Interfaz, identidad local, permisos, bandejas, migración, cifrado     |
| **`selo-client`** (crate)          | Rust                          | Lógica de cliente: keystore, almacén local, sync, cola, reglas         |
| **`selo-core`** (crate)            | Rust puro, sin I/O            | Cripto, canonicalización, objetos del protocolo, vectores de prueba    |
| **`selod`** (`selo-relay`)         | Rust: axum, sqlx, object_store| API, admisión, cuotas, revocaciones, almacenamiento cifrado, eventos  |
| **`selo-bridge`** (fase 6)         | Rust                          | Puente SMTP ↔ SELO (entrada y salida), con procedencia legacy          |
| **Importador local** (en la app)   | Rust                          | Lee buzón clásico (IMAP/OAuth/mbox) y clasifica localmente             |
| **Extensiones de admisión**        | Plugins/crate aparte          | p. ej. postage; nunca en la app oficial (ADR-0003)                     |
| **Almacenes**                      | PostgreSQL + S3/MinIO         | Metadatos del relay y blobs cifrados                                   |

---

## 3. Identidad, dispositivos y criptografía

### 3.1 Jerarquía de claves

```
Semilla raíz (256 bits, BIP39 de 24 palabras, nunca sale del dispositivo)
 ├── Clave raíz Ed25519 ............ certifica dispositivos (DeviceCert); uso mínimo
 ├── Alias A (AliasId aleatorio de 128 bits)
 │    ├── Ed25519 (firma) .......... firma AliasPolicy, Grant, Revocation
 │    └── X25519 (acuerdo) ......... referencia; el cifrado usa claves de dispositivo
 ├── Alias B ...
 └── Dispositivo D: Ed25519 + X25519 propios, certificados por la raíz
```

- **Semilla raíz:** generada con CSPRNG del sistema. Protegida por passkey (WebAuthn PRF
  cuando esté disponible) o keystore del SO (Keychain, StrongBox/KeyStore, DPAPI, Secret
  Service) + factor local; alternativa: passphrase con Argon2id. El kit de recuperación es
  la frase de 24 palabras (o semilla cifrada imprimible). La UI lo llama "kit de
  recuperación".
- **Derivación de alias:**
  `seed_alias = HKDF-SHA512(semilla_raíz, salt = "selo/alias/v1" || AliasId)`; de ahí
  Ed25519 (primeros 32 bytes) y X25519 (siguientes 32). Restaurar la semilla restaura todos
  los alias. El respaldo incluye los metadatos de alias cifrados.
- **Dispositivos:** cada dispositivo genera su par Ed25519 (firma de peticiones) y X25519
  (recepción de claves de mensaje). La raíz emite un `DeviceCert`. La app publica las
  claves X25519 de los dispositivos activos en la `AliasPolicy` del alias.
- **Rotación:** desactivar alias = nueva política con estado `disabled`; rotar alias
  comprometido = nuevo `AliasId` + claves + aviso a contactos; revocar dispositivo =
  revocar su certificado y rotar los alias que lo usaron.

### 3.2 Alias y direcciones

- `<alias-id>@<dominio-del-relay>`; `alias-id` = 128 bits aleatorios en base32 minúscula
  (26 caracteres, sin datos personales). La etiqueta visible es local ("Banco", "RS
  compras").
- El dominio identifica al relay autoritativo del alias. Dominio propio (BYOD) y dominios
  comunitarios se soportan por diseño (misma estructura de descubrimiento).
- La app recomienda un alias por relación; el usuario puede tener varios permisos sobre un
  mismo alias.

### 3.3 Primitivas y formatos

| Uso                         | Elección                                                                 |
| --------------------------- | ------------------------------------------------------------------------ |
| Firmas                      | Ed25519 (`ed25519-dalek`)                                                |
| Acuerdo de claves           | X25519 (`x25519-dalek`)                                                  |
| Cifrado híbrido             | HPKE RFC 9180, modo base, suite X25519/HKDF-SHA256/ChaCha20-Poly1305 (`hpke`) |
| Cifrado de contenido        | XChaCha20-Poly1305 (`chacha20poly1305`)                                  |
| KDF                         | HKDF-SHA512 (`hkdf`, `sha2`)                                             |
| Frase de recuperación       | BIP39 (24 palabras) + passphrase opcional                                |
| Protección de respaldo      | Argon2id + XChaCha20-Poly1305                                             |
| Serialización canónica      | CBOR determinista (dCBOR) para todo lo que se firma o hashea             |
| Hash                        | SHA-256 / SHA-512                                                        |
| Aleatoriedad                | `rand` con CSPRNG del SO (`getrandom`)                                   |
| Secretos en memoria         | `zeroize`, `secrecy`                                                     |

- **Contextos de firma** (separación de dominio, cadena ASCII prefijada al mensaje
  canónico): `selo/device-cert/v1`, `selo/policy/v1`, `selo/grant/v1`,
  `selo/revocation/v1`, `selo/envelope/v1`, `selo/bridge-legacy/v1`,
  `selo/ext/<id>/v1`.
- **Versiones y agilidad:** cada objeto lleva `v` y algoritmo cuando aplique. Se podrán
  añadir suites híbridas post-cuánticas sin romper formatos.
- **Prohibido:** diseñar primitivas o formatos criptográficos propios; implementar
  protocolos de transporte a mano; usar generadores no criptográficos.

### 3.4 Almacén local del cliente

- SQLite cifrado con SQLCipher (clave aleatoria de 256 bits guardada en el keystore del SO;
  fallback: derivada de la passphrase con Argon2id).
- Tablas locales: identidad, dispositivos, alias (metadatos), permisos emitidos,
  revocaciones, contactos, mensajes descifrados, borradores, cola de envío, reglas,
  blocklist, cuentas legacy importadas.
- Los adjuntos se guardan cifrados en disco; solo se descifran al abrirlos en el visor.

---

## 4. Objetos del protocolo

Todos los objetos firmados se serializan en dCBOR y se firman con el contexto indicado.
Los identificadores son hashes SHA-256 truncados a 128–256 bits según el caso y se
codifican en base32.

### 4.1 `DeviceCert` (contexto `selo/device-cert/v1`)

| Campo            | Descripción                                                        |
| ---------------- | ------------------------------------------------------------------ |
| `v`              | `selo/device-cert/v1`                                               |
| `identity_id`    | SHA-256 de la clave raíz Ed25519                                    |
| `device_id`      | 128 bits aleatorios                                                 |
| `sign_pub`       | Ed25519 del dispositivo                                             |
| `enc_pub`        | X25519 del dispositivo                                              |
| `label`          | Nombre visible ("Portátil de casa")                                  |
| `created_at`     | Fecha de emisión                                                    |
| `not_after`      | Caducidad opcional                                                   |
| `signature`      | Firma Ed25519 de la raíz                                             |

### 4.2 `AliasPolicy` (contexto `selo/policy/v1`, firmado por la clave del alias)

| Campo               | Descripción                                                                 |
| ------------------- | --------------------------------------------------------------------------- |
| `v`                 | `selo/policy/v1`                                                             |
| `alias_id`, `domain`, `relay_url` | Identidad del alias y relay autoritativo                       |
| `policy_serial`     | Contador monótono; resuelve carreras entre dispositivos                      |
| `state`             | `active` \| `disabled`                                                       |
| `devices`           | Lista `{ device_id, enc_pub, sign_pub }` de dispositivos activos             |
| `accepted_categories` | Subconjunto de `personal`, `documents`, `commercial`                       |
| `admission`         | `{ mode: "grants_only" }` \| `{ mode: "contact_requests", pow_difficulty }` \| `{ mode: "extension", extension_id, params }` |
| `limits`            | `max_message_bytes`, `max_attachment_bytes`, `contact_request_max_bytes`     |
| `updated_at`        | Fecha de la política                                                         |
| `signature`         | Firma Ed25519 del alias                                                      |

- Se sirve en `GET /v1/aliases/{id}/policy` y se cachea con su `policy_serial`.
- El relay solo almacena la última política firmada; el cliente siempre verifica la firma.
- `admission.mode = extension` es el punto de entrada de pagos u otros mecanismos
  (ADR-0003); la app oficial no implementa ninguna extensión en v1.

### 4.3 `Grant` — permiso (contexto `selo/grant/v1`, firmado por la clave del alias)

| Campo            | Descripción                                                                                   |
| ---------------- | --------------------------------------------------------------------------------------------- |
| `v`              | `selo/grant/v1`                                                                                |
| `grant_id`       | SHA-256 del contenido canónico sin `signature`; identificador único                            |
| `alias_id`, `domain` | Alias destino                                                                             |
| `issuer_pub`     | Clave Ed25519 del alias que firma                                                              |
| `grantee`        | `{ kind: "key", pub }` \| `{ kind: "domain", domain, key }` \| `{ kind: "bridge", domain, key }` |
| `category`       | `personal` \| `documents` \| `commercial`                                                      |
| `constraints`    | `max_messages`, `period_days`, `rate_per_day`, opcional `max_message_bytes`, opcional `delegation` (lista blanca legacy para puentes) |
| `not_before`, `not_after` | Vigencia (por defecto 90–365 días, renovable)                                         |
| `relay`          | URL del relay autoritativo                                                                     |
| `label`          | Etiqueta local visible ("RS · compras")                                                        |
| `signature`      | Firma Ed25519 del alias                                                                        |

- **No es bearer:** el remitente firma su petición con la clave privada correspondiente al
  `grantee` (HTTP Message Signatures, RFC 9421). Sin esa clave, el `grant_id` filtrado no
  sirve.
- **Attestation de dominio:** la marca publica su clave de envío en
  `_selo.<dominio> TXT "v=selo; key=<base32>; relay=<url>"`. Para `kind: "domain"` el relay
  y el cliente verifican la firma del permiso y la correspondencia con DNS. Durante una
  rotación de clave se admite un periodo de solapamiento con dos claves publicadas.
- **Cupo:** contador atómico por `grant_id` y periodo en el relay autoritativo; el cliente
  muestra el uso según el relay.
- **Renovación:** nuevo `Grant` (nuevo `grant_id`) que solapa la vigencia y después se
  revoca el antiguo.
- **Permisos por propósito:** la UI permite crear varios permisos para la misma marca con
  distinta categoría, cupo y caducidad (p. ej. RS compras → Documentos; RS ofertas →
  Comercial). Revocar uno no afecta a los demás.

### 4.4 `Revocation` (contexto `selo/revocation/v1`, firmado por la clave del alias)

`{ v, alias_id, grant_id, revoked_at, reason?, signature }`. Idempotente. El dueño la
publica en su relay y en sus dispositivos. El relay autoritativo rechaza entregas con ese
permiso (`grant_revoked`); el cliente descarta localmente cualquier mensaje cuyo `grant_id`
no figure como activo, aunque el relay lo haya aceptado.

### 4.5 `Envelope` (contexto `selo/envelope/v1`)

```
Envelope {
  clear_header: {                     // visible para el relay
    v, message_id, alias_id, domain, created_at, expires_at?,
    kind: "message" | "contact_request",
    content_size, grant_id?, provenance?, admission?, blobs[]
  },
  ciphertext: bytes                   // payload cifrado (ver abajo)
  signatures: {
    request?: bytes,                  // firma del remitente/grantee sobre la petición HTTP
    sender?: bytes                    // firma Ed25519 del remitente sobre clear_header||ciphertext (va dentro o junto al cifrado)
  }
}
```

- **Cifrado:** clave de contenido aleatoria (256 bits); `ciphertext = XChaCha20-Poly1305`
  con esa clave. La clave se envuelve con HPKE (modo base) para la clave X25519 de cada
  dispositivo activo del destinatario según la `AliasPolicy`. Soporte futuro: MLS para
  grupos/hilos.
- **Payload en claro solo tras descifrar:** `{ sender: {kind, key/domain, display},
  subject, text, html_sanitized?, attachments[], thread_id?, reply_to?, created_at,
  legacy?: {from, spf, dkim, dmarc, reply_window} }`.
- **Procedencia (`provenance`):** `{ kind: "native" }` o
  `{ kind: "legacy_bridge", bridge_domain, legacy_from_hash, auth_results, signature }`.
  Los mensajes con procedencia `legacy_bridge` se muestran con la insignia "vía puente" y
  por defecto solo pueden entrar en Cuarentena (ver `MIGRATION.md`).
- **Retención:** el relay borra el sobre tras la entrega confirmada a todos los dispositivos
  o al expirar el TTL (por defecto 30 días). Los blobs siguen el mismo TTL.

### 4.6 `ContactRequest` — solicitud de contacto (sin pago)

- Es un `Envelope` con `kind: "contact_request"`: payload mínimo (remitente declarado,
  asunto y texto corto; sin adjuntos; tamaño máximo de la política).
- **Admisión:** el remitente pide un reto a
  `POST /v1/aliases/{id}/admission/challenge`, recibe `{challenge_id, difficulty,
  expires_at}` y devuelve la solución junto al sobre. El relay verifica el PoW, límites de
  tasa por IP/prefijo y tamaño antes de aceptar en Cuarentena.
- El destinatario ve la solicitud en Cuarentena con el remitente declarado (no verificado),
  acepta (elige categoría → se emite un `Grant` si el remitente es SELO nativo), bloquea o
  elimina.
- Si el alias está en modo `grants_only`, las solicitudes se rechazan. Si está en modo
  `extension`, el relay delega en la extensión (p. ej. postage).

### 4.7 Tipos de mensaje especiales

- **Invitación (`invite`):** no viaja por el relay SELO; es un correo clásico o enlace con
  un token de un solo uso que lleva a crear identidad o a ver un mensaje en la web. Formato
  y flujo en `MIGRATION.md`.
- **Permiso delegado a puente (`delegation`):** `Grant` con `grantee.kind = "bridge"` y
  `constraints.delegation = { legacy_senders: [...] }`. El puente solo puede enviar en
  nombre de esas direcciones clásicas y siempre marca `provenance = legacy_bridge`.

---

## 5. Flujos principales

### 5.1 Crear identidad y primer alias

```
Usuario → App: nueva identidad
App: genera semilla (CSPRNG) → protege en keystore/passkey → muestra kit de recuperación
App: deriva DeviceCert + claves raíz → crea AliasId aleatorio → deriva claves del alias
App → selod: POST /v1/aliases (firmado con clave del alias) + AliasPolicy inicial
selod: valida firma y límites (código de invitación/anti-abuso) → registra alias y política
App: muestra alias y etiqueta local; usuario listo para recibir en Cuarentena
```

### 5.2 Emitir un permiso y enviar con permiso

```
A (dueño) → App: "Crear permiso" para B (clave de B o dominio verificado), categoría, cupo, caducidad
App: firma Grant con clave del alias de A → POST /v1/aliases/{id}/grants a su relay
App: entrega el Grant a B (QR/archivo/API del relay; el Grant no es secreto)
B: guarda el Grant; al enviar adjunta grant_id
B → relay de A: POST /v1/messages (firma RFC 9421 con la clave del grantee)
relay: verifica firma, Grant, vigencia, categoría, cuota, revocación → acepta en el espacio
       de la categoría → contador++ → 202
A: sincroniza, descarga sobre cifrado, descifra y verifica firma del remitente
```

### 5.3 Revocar un permiso

```
A → App: revocar permiso (grant_id)
App: firma Revocation → POST /v1/aliases/{id}/revocations → replica en dispositivos
relay: marca revocado (efecto inmediato; siguientes envíos → 403 grant_revoked)
cliente de A: elimina/mueve a bloqueados cualquier mensaje con ese grant_id aunque llega antes
```

### 5.4 Desconocido sin permiso (modo por defecto `contact_requests`)

```
X → relay de A: POST /v1/messages sin grant
relay: responde 409/428 admission_required con modo de admisión
X → relay: POST /v1/aliases/{id}/admission/challenge → reto PoW
X: resuelve PoW; construye Envelope kind=contact_request → POST /v1/messages
relay: verifica PoW, tamaño y tasa → 202 en Cuarentena (sin notificación)
A: ve la solicitud en Cuarentena → Aceptar (elige categoría → Grant gratuito) o Bloquear
si A acepta: siguientes mensajes de X (ya con grant) van directos al espacio elegido
```

### 5.5 Aceptar y clasificar

- El espacio se deriva de la categoría del permiso (o de la ausencia de permiso → Cuarentena).
- El cliente recalcula la clasificación localmente y permite reclasificación manual; las
  reglas de notificación dependen del espacio (Personal push; Documentos silencioso;
  Comercial digest; Cuarentena nada).

---

## 6. Relay `selod` (`crates/selo-relay`)

### 6.1 Responsabilidades

- Servir políticas de alias y descubrimiento del dominio.
- Autenticar peticiones por firma (sin contraseñas ni sesiones en el protocolo).
- Hacer cumplir permisos, cupos, categorías, revocaciones y modo de admisión.
- Almacenar sobres y blobs cifrados con TTL y cuotas; entregar solo al dueño autenticado.
- Exponer eventos de mensajes nuevos (long-poll/SSE) sin filtrar contenido.
- Ofrecer el punto de extensión `AdmissionProvider` (postage u otros), desactivado por
  defecto.
- Federación relay↔relay (fase 7; el diseño de la API lo permite).

**No hace:** leer contenido, cifrar/descifrar por el usuario, custodiar dinero, indexar
mensajes, firmar en nombre de usuarios.

### 6.2 Módulos internos

| Módulo        | Función                                                                                     |
| ------------- | ------------------------------------------------------------------------------------------- |
| `http`        | Rutas axum, límites de cuerpo, timeouts, compresión, CORS desactivado por defecto           |
| `auth`        | Verificación de firmas RFC 9421 (Ed25519), nonces, ventana temporal, claves de alias/grantee |
| `directory`   | Alta de alias, políticas, serial monótono, descubrimiento                                    |
| `admission`   | Motor de decisión: `grants_only` / `contact_requests` (PoW) / extensión; cuotas y revocaciones |
| `store`       | Postgres (metadatos) + `object_store` (S3/MinIO o disco local cifrado)                       |
| `events`      | Notificación long-poll/SSE a dispositivos del dueño                                         |
| `janitor`     | Tareas periódicas: TTL de mensajes/blobs, limpieza de nonces, contadores vencidos            |
| `ext`         | Trait `AdmissionProvider`, registro y configuración por alias                                |
| `federation`  | (Fase 7) confianza entre relays, entrega relay→relay, reintentos                             |
| `obs`         | Logs estructurados sin datos sensibles, métricas Prometheus, healthchecks                    |

### 6.3 Modelo de datos (PostgreSQL)

- `aliases(alias_id PK, domain, sign_pub, enc_pub?, state, policy_serial, policy_doc, created_at, updated_at)`
- `grants(grant_id PK, alias_id, grantee_json, category, constraints_json, not_before, not_after, doc, created_at, revoked_at?)`
- `revocations(grant_id PK, alias_id, revoked_at, doc)`
- `usage(grant_id, period_start, count, PRIMARY KEY(grant_id, period_start))`
- `challenges(challenge_id PK, alias_id, difficulty, expires_at, used_at?)` — retos PoW
- `messages(message_id PK, alias_id, space, kind, envelope_bytes, grant_id?, provenance, state, size, created_at, expires_at, delivered_at?)`
- `blobs(blob_id PK, message_id, storage_key, size, sha256, expires_at)`
- `alias_devices(alias_id, device_id, enc_pub, last_seen_at, PRIMARY KEY(alias_id, device_id))` — vistas desnormalizadas de la política para consultas rápidas
- `relay_peers(relay_url PK, status, last_seen_at)` — federación (fase 7)
- `extension_state(alias_id, extension_id, state_json)` — estado opaco de extensiones

Todas las tablas con datos derivados del usuario tienen TTL o borrado tras entrega. Los
logs no incluyen asunto, remitente ni cuerpo; los IDs se truncan en diagnóstico.

### 6.4 API HTTP v1 (borrador)

| Método y ruta                                        | Quién     | Uso                                                                     |
| ---------------------------------------------------- | --------- | ----------------------------------------------------------------------- |
| `GET /.well-known/selo`                              | Público   | Descubrimiento: versión, URL de API, dominio.                            |
| `GET /v1/aliases/{id}/policy`                        | Público   | Política firmada del alias.                                             |
| `POST /v1/aliases`                                   | Dueño     | Provisionar alias (firma de la clave del alias + código de invitación/límite). |
| `POST /v1/aliases/{id}/policy`                       | Dueño     | Publicar nueva política (dispositivos, admisión, desactivar).           |
| `POST /v1/aliases/{id}/admission/challenge`          | Público   | Reto PoW para solicitud de contacto (o datos de la extensión).          |
| `POST /v1/messages`                                  | Remitente | Entregar sobre (`message` o `contact_request`).                         |
| `GET /v1/aliases/{id}/inbox?since=&limit=`           | Dueño     | Descargar sobres cifrados (paginado, sin descifrar).                    |
| `GET /v1/aliases/{id}/events?since=`                 | Dueño     | Long-poll/SSE de mensajes nuevos (solo IDs y metadatos mínimos).        |
| `POST /v1/aliases/{id}/grants`                       | Dueño     | Registrar permiso emitido (contadores y validación).                    |
| `POST /v1/aliases/{id}/revocations`                  | Dueño     | Revocar permiso (idempotente).                                          |
| `GET /v1/aliases/{id}/usage`                         | Dueño     | Uso por permiso, estado de revocaciones, cuota restante.                |
| `POST /v1/aliases/{id}/legacy-allowlist`             | Dueño     | (Fase 6) Lista blanca de remitentes clásicos delegada al puente.        |
| `POST /v1/blobs` / `GET /v1/blobs/{id}`              | Ambos     | Subida/descarga de adjuntos cifrados con URL opaca y TTL.               |
| `DELETE /v1/aliases/{id}`                            | Dueño     | Solicitar borrado del alias y su contenido.                             |

**Autenticación:** firma HTTP (RFC 9421, Ed25519) sobre método, ruta, `Date`, nonce y hash
del cuerpo; clave del alias para operaciones de dueño, clave del `grantee` para entregar
con permiso. Para solicitudes de contacto no se exige identidad: la prueba es el PoW.

**Errores tipados** (`{code, message, details?}`): `alias_not_found`, `alias_disabled`,
`admission_required`, `pow_invalid`, `pow_expired`, `rate_limited`, `grant_invalid`,
`grant_expired`, `grant_revoked`, `quota_exceeded`, `category_not_allowed`,
`payload_too_large`, `conflict` (reintento idempotente), `extension_required`,
`extension_error`.

**Idempotencia:** `message_id` es único por remitente; reintentar la misma entrega con el
mismo `message_id` devuelve el resultado original (202) sin duplicar.

### 6.5 Almacenamiento y ciclo de vida

- **Sobres:** se guardan en Postgres o en blob store según tamaño (umbral configurable); el
  contenido está siempre cifrado por el cliente.
- **Entrega:** estado `queued` → `available` → `delivered` (cuando todos los dispositivos
  activos lo han descargado) → borrado o TTL.
- **Cuotas:** por alias (almacenamiento máximo) y por IP/clave (rate limit). Configurables
  por relay.
- **Backups del operador:** si existen, cifrados; el operador debe documentar retención.

### 6.6 Admisión (`AdmissionProvider`)

```rust
/// Decide si un sobre entra y en qué espacio. Núcleo: permisos o contact_requests.
pub trait AdmissionProvider: Send + Sync {
    fn id(&self) -> &str;
    fn decide(&self, ctx: &AdmissionContext, envelope: &ClearHeader)
        -> Result<AdmissionDecision, AdmissionError>;
}

pub enum AdmissionDecision {
    Accept { space: Space },          // Personal | Documentos | Comercial | Cuarentena
    Challenge(Challenge),             // p. ej. PoW o flujo de extensión
    Reject(AdmissionError),
}
```

- El núcleo registra `grants` y `contact_requests`. Las extensiones se registran por
  configuración; el relay de referencia no incluye ninguna extensión de pago.
- Una extensión puede exponer endpoints propios bajo `/v1/ext/{extension_id}/...` y
  devolver `402`/`409` con su información; la app oficial los muestra como "extensión no
  soportada" y no los usa.

---

## 7. Cliente y app de escritorio

### 7.1 Capas

```
┌─────────────────────────────────────────────────────────────────────┐
│ apps/desktop: Tauri 2 (Rust) + UI React/TS                          │
│  Vistas: Onboarding · Bandeja (4 espacios) · Lector · Redacción     │
│         · Alias · Permisos · Cuarentena · Ajustes · Migración       │
├─────────────────────────────────────────────────────────────────────┤
│ selo-client (Rust): IdentityManager · Keystore · LocalStore         │
│   · SyncEngine · Outbox · RulesEngine · Importer · GrantManager     │
├─────────────────────────────────────────────────────────────────────┤
│ selo-core (Rust puro): cripto, objetos, canonicalización, vectores  │
└─────────────────────────────────────────────────────────────────────┘
```

### 7.2 `selo-client`

- **`IdentityManager`:** crear/restaurar identidad, derivar claves de alias, emitir y
  verificar `DeviceCert`, firmar peticiones, gestionar kit de recuperación.
- **`Keystore` (trait):** implementaciones macOS Keychain, Windows Credential Manager,
  Linux Secret Service; fallback con passphrase (Argon2id) y archivo cifrado.
- **`LocalStore`:** SQLite cifrado (SQLCipher). Guarda estado local y caché de mensajes ya
  descifrados. Exportación completa (JSON + blobs) para portabilidad.
- **`SyncEngine`:** long-poll/SSE contra el relay, descarga de sobres, descifrado local,
  deduplicación por `message_id`, reintentos con backoff, estado de conexión.
- **`Outbox`:** cola de envío con idempotencia, reintentos, firma de peticiones y
  construcción del sobre (HPKE por dispositivo del destinatario + cifrado de contenido).
- **`RulesEngine`:** clasificación local (defensa en profundidad), notificaciones por
  espacio, blocklist, reclasificación manual, reglas por remitente.
- **`GrantManager`:** emitir, renovar, revocar permisos; contadores; lista de "quién tiene
  permisos míos".
- **`Importer` (fase 6):** conectores IMAP/OAuth (Gmail, Microsoft Graph), mbox/EML;
  lectura, clasificación y marcado "correo clásico". Credenciales en el keystore, nunca en
  el relay.

### 7.3 App Tauri 2

- **Frontend:** React + Vite + TypeScript; estado con Zustand; IPC tipado con
  `tauri-specta` (comandos Rust ↔ eventos UI). Sin framework de UI pesado; diseño propio
  con CSS variables y modo claro/oscuro.
- **Comandos Tauri (grupos):** `identity_*`, `aliases_*`, `grants_*`, `mail_*`, `sync_*`,
  `settings_*`, `migration_*`. Eventos Rust→UI: `message:new`, `sync:state`,
  `outbox:state`, `grant:usage`.
- **Pantallas MVP:**
  1. **Onboarding:** bienvenida → crear identidad → proteger (passkey/biometría/PIN) →
     verificar kit de recuperación → elegir relay → primer alias.
  2. **Bandeja:** 4 espacios (Personal, Documentos, Comercial, Cuarentena) con contadores;
     lista por remitente/fecha; búsqueda local; digest comercial.
  3. **Lector:** render aislado (sin JS ni recursos remotos), insignias de identidad
     (Contacto / Dominio verificado / Desconocido / Vía puente / Correo clásico), adjuntos
     en visor aislado.
  4. **Redacción:** destinatario con permiso existente o nuevo (crear permiso / solicitud de
     contacto); estados de envío y errores legibles.
  5. **Alias:** crear, etiquetar, copiar, desactivar, rotar; categorías aceptadas y modo de
     admisión por alias.
  6. **Permisos:** lista con marca/contacto, alias, categoría, uso/cuota, caducidad, último
     uso (según relay), revocar, renovar, crear permiso por propósito.
  7. **Cuarentena:** aceptar (elegir categoría), bloquear, reportar, eliminar; detalle de
     solicitudes de contacto.
  8. **Ajustes:** relay, notificaciones, idioma (ES/EN), exportar datos, dispositivos.
  9. **Migración (fase 6):** conectar buzón clásico, progreso, invitaciones.
- **Seguridad de render:** CSP estricta, sin `eval`, sin navegación a URLs no confiables;
  el HTML de mensajes se sanea y se muestra en un iframe sandbox o componente equivalente
  sin scripts; enlaces con confirmación y destino visible; adjuntos abiertos en visor
  aislado.
- **Empaquetado y releases:** Tauri bundles para macOS (`.dmg`, notarizado), Windows
  (`.msi`/NSIS, firmado cuando haya certificado), Linux (`.AppImage`, `.deb`); auto-update
  firmado con claves del proyecto; builds reproducibles; releases en GitHub.
- **Accesibilidad e i18n:** textos en ES/EN desde el inicio; atajos de teclado y navegación
  accesible básica.

### 7.4 Modo de conexión a relay

- La app pide la URL del relay en el onboarding: opciones "relay de la comunidad (alpha)"
  (cuando exista un despliegue público) o "mi relay" (URL + código de invitación).
- Para desarrollo local: `infra/docker-compose.yml` levanta `selod` + PostgreSQL + MinIO;
  la app apunta a `http://localhost:8080`.
- Sin relay no se pueden recibir mensajes de otros, pero la app puede crear identidad y
  mostrar la interfaz en modo demostración.

---

## 8. Migración desde el correo clásico

El detalle está en [`MIGRATION.md`](./MIGRATION.md). Resumen arquitectónico:

| Pieza                         | Dónde vive              | Qué hace                                                                 |
| ----------------------------- | ----------------------- | ------------------------------------------------------------------------ |
| **Importador local**          | App (Rust)              | Lee el buzón clásico (IMAP/OAuth/mbox) solo en el dispositivo y clasifica |
| **Invitaciones**              | App + servicio de enlace| Correo clásico con enlace de un solo uso para unirse a SELO o ver mensaje |
| **Puente SMTP (`selo-bridge`)** | Binario Rust aparte   | Entrada SMTP → sobre SELO `legacy_bridge`; salida SELO → SMTP             |
| **Permiso delegado**          | Protocolo (`Grant`)     | El usuario autoriza al puente solo para una lista blanca de remitentes clásicos |
| **Asistente de migración**    | App                     | Propone alias/permisos, mide progreso, guía el cambio de dirección       |

Regla de oro: **legacy ⇒ Cuarentena** salvo permiso delegado explícito a un puente de
confianza; la UI siempre indica "vía puente".

---

## 9. Extensiones (postage y otras)

- El protocolo define `admission.mode = "extension"` y el relay un trait
  `AdmissionProvider` (§6.6). El núcleo y la app oficial no implementan pagos.
- **Extensión de postage (`selo.ext.postage/v1`):** RFC-0005. Esbozo: la política del alias
  declara proveedores y precio; el relay responde a un desconocido con `409/402` y datos de
  cotización de la extensión; el cliente de pagos (app separada) obtiene la prueba, la
  adjunta al reintentar y el relay la canjea una sola vez (prueba ligada a `quote_id` +
  `message_id` + alias, caducidad corta). El mensaje entra en Cuarentena.
- Cualquier extensión debe: declarar su `id` versionado, tener su propio RFC, no requerir
  cambios en `selo-core`, y poder desactivarse por alias.
- La app oficial, al encontrar un alias con modo `extension`, informa de que ese alias
  requiere una extensión no instalada.

---

## 10. Federación y descubrimiento (diseño; implementación en fase 7)

- **Descubrimiento:** `https://<dominio>/.well-known/selo` devuelve
  `{ version, api_base, domain, pubkeys? }`; opcionalmente `_selo.<dominio>` TXT para
  marcas y relays.
- **Entrega:** el cliente puede enviar directamente al relay del alias destino o a través de
  su relay de salida; entre relays se usa HTTPS + firma de relay. El relay destino aplica
  las mismas reglas de admisión.
- **Revocaciones y permisos:** el relay del alias es la fuente de verdad; los intermedios no
  cachean permisos más allá de lo necesario y el cliente siempre revalida.
- **Reputación:** listas locales de relays bloqueados/permitidos; señales de abuso.
- **Conformidad:** suite pública de vectores y pruebas de interoperabilidad.

---

## 11. Despliegue, entornos y CI/CD

### 11.1 Entornos

- **Desarrollo local:** `docker compose` (PostgreSQL, MinIO, `selod`, `selo-bridge` en fase
  6). `cargo run -p selo-relay -- --config infra/dev.toml`.
- **Relay de la comunidad (alpha):** un despliegue gestionado por el proyecto (VPS + Docker
  + TLS automático), con backups cifrados y sin logs de contenido.
- **Relay propio:** guía de despliegue con binario + systemd o Docker; requisitos mínimos
  (1 vCPU, 512 MB RAM, Postgres y S3/MinIO o disco local cifrado).

### 11.2 Configuración

- `selod`: TOML + variables de entorno (`SELO_BIND`, `SELO_DATABASE_URL`, `SELO_S3_*`,
  `SELO_DOMAIN`, `SELO_POW_DIFFICULTY`, `SELO_MAX_MESSAGE_BYTES`, `SELO_TTL_DAYS`,
  `SELO_RATE_*`, `SELO_EXTENSIONS`).
- App: ajustes locales en SQLite; URL del relay y credenciales de importador en keystore.

### 11.3 CI/CD

- **CI (cada PR):** `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D
  warnings`, `cargo test --workspace`, `cargo deny check`, `cargo audit`, tests de la UI
  (Vitest), build de la app Tauri en macOS/Linux/Windows (matriz), cobertura.
- **Seguridad continua:** fuzzing programado (`cargo-fuzz`), `cargo-vet`, SBOM por release.
- **Releases:** etiqueta `vX.Y.Z`, builds firmadas y reproducibles, auto-update de la app,
  imágenes Docker de `selod` y `selo-bridge` publicadas en GHCR.
- **Protección de rama:** `main` protegida, revisión obligatoria, commits firmados, 2FA en
  la organización.

---

## 12. Estrategia de pruebas

- **Vectores de prueba (`tests/vectors/*.json`):** fuente de verdad para
  canonicalización, firmas, `Grant`, `Revocation`, `DeviceCert`, `AliasPolicy`, `Envelope`
  y HPKE. Congelados por versión; cualquier implementación debe pasarlos.
- **Unitarios y de propiedades (`proptest`):** round-trip de serialización, manipulación de
  bits, caducidades, límites de cuota, firmas inválidas.
- **Fuzzing (`cargo-fuzz`):** todos los parsers (dCBOR, política, permiso, sobre, registro
  DNS, respuestas del relay).
- **Integración:** relay + Postgres real en CI (testcontainers o servicio), escenarios de
  abuso (replay, cuota, revocación, PoW, tamaño, firma inválida).
- **E2E de la app:** pruebas de UI con datos simulados (Vitest + Playwright sobre el
  frontend) y smoke tests del binario Tauri por plataforma; pruebas manuales guiadas de
  onboarding y recuperación.
- **Auditoría externa** antes de beta pública y bug bounty (ver `ROADMAP.md`).

---

## 13. Estructura del repositorio

```
selo/
├── README.md · AGENTS.md · manifest.md · LICENSE · .gitignore
├── docs/
│   ├── PLAN.md · ARCHITECTURE.md · MIGRATION.md · ROADMAP.md · THREAT_MODEL.md
│   ├── adr/            # decisiones de arquitectura (0001…)
│   ├── spec/           # RFCs de protocolo (inglés)
│   └── rfcs/           # propuestas en discusión
├── Cargo.toml          # workspace
├── crates/
│   ├── selo-core/      # cripto, objetos, canonicalización, vectores (sin I/O)
│   ├── selo-proto/     # DTOs de API, esquema, cliente HTTP
│   ├── selo-relay/     # selod
│   ├── selo-client/    # lógica de cliente (keystore, store, sync, reglas)
│   ├── selo-cli/       # CLI `selo`
│   └── selo-bridge/    # puente SMTP (fase 6)
├── apps/
│   └── desktop/        # Tauri 2 + React + TypeScript
├── tests/vectors/      # vectores de prueba JSON
└── infra/              # docker-compose, configuración de despliegue
```

---

## 14. Decisiones abiertas de arquitectura

1. **Framework frontend:** React + Vite (propuesto) frente a SvelteKit; se decide al crear
   el prototipo visual (ADR pendiente si cambia).
2. **Cifrado local:** SQLCipher frente a cifrado a nivel de campo; se prototipa en fase 1–4.
3. **Relay público alpha:** dominio, proveedor y política de invitaciones.
4. **Federación:** protocolo exacto relay↔relay (HTTP firmado vs. otro) y formato de
   descubrimiento; se concreta en RFC antes de fase 7.
5. **Spike de Blood:** alcance y resultados (anexo al ADR-0002).

