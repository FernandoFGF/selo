# Spike Blood — notas de trabajo

> Timebox: 5 sesiones (ver [`docs/WORKPLAN.md`](../../docs/WORKPLAN.md) §4).
> Objetivo: evaluar dónde podría aportar valor Blood a SELO sin riesgo, según los criterios
> del [ADR-0002](../../docs/adr/0002-lenguaje-rust-tauri-con-evaluacion-blood.md).
> Resultado final: `docs/adr/0002-anexo-spike-blood.md` (sesión S5).

## Entorno

- Fecha: 2026-12-28
- Máquina: Apple M4 (arm64), macOS 26.5.1, Xcode Command Line Tools 21.0.0.
- Red: el agente usa un proxy DoH local temporal para resolver DNS; no cambia la config
  del sistema.

## S1 — Instalación y verificación (hecho)

- Instalador oficial: `https://blood-lang.org/install.sh`
  (SHA-256 del script descargado: `274a4dcb8b763c0f565110f77aa764f26b1d46dd071cbed569ecf195ede8adb3`).
- Instalado con versión fijada: `sh blood-install.sh --version 0.0.25`.
- Resultado: `blood 0.0.25 (store vintage #e480e909)`.
- Ruta: `~/.blood` (`default -> toolchains/v0.0.25`, `bin/blood`).
  Para usarlo en una terminal nueva: `export PATH="$HOME/.blood/bin:$PATH"`.
- El instalador verifica SHA-256 contra `SHA256SUMS.txt`, rechaza entradas raras en el
  archivo y hace staging atómico. No pide permisos de administrador.
- Desinstalación limpia: `rm -rf ~/.blood` (más quitar el `PATH`).

### Lo que trae `blood` (v0.0.25)

- `blood guide list`: overview, std, language, ownership, effects, bytes, packages,
  concurrency, testing, ui, perf, ffi, style, naming, traps, upgrading.
- Verbos (19): `new`, `pkg`, `cache`, `toolchain`, `update`, `daemon`, `lsp`, `load`,
  `check`, `lint`, `test`, `bench`, `show`, `build`, `run`, `profile`, `map`, `guide`,
  `rewrite`.
- Guía de sintaxis: 5 leyes (ownership, `.len()` con paréntesis, `fails { E }` con `?`/`??`,
  effects con `needs`/`provide`, sin `::` ni `let mut`). Loops con `continue(...)`;
  `@derive(...)` para JSON/CLI/HTTP; sin imports (solo `@prelude`).
- Paquetes: no hay registro central; `Dep { source: .Blood }` baja el paquete del tag de la
  release del compilador (`vX.Y.Z`), o `github:owner/repo@tag`, o ruta local. Hay
  capacidades (`caps`) y `grants` en los manifiestos.
- UI: `pkg/ui` para escritorio (macOS/Linux), iOS y WASM; `pkg/tui` para terminal. La guía
  de UI no menciona Windows (coherente con "Windows experimental" del README).
- Cripto/TLS: el propio proyecto marca `std.crypto`, `std.hash` (BLAKE3), `pkg/jwt`,
  `pkg/tls`, `pkg/merkle`, `pkg/secp256k1`, etc. como **sin auditar, no usar en producción**.
- Sin `dyn`, tipos asociados ni métodos genéricos en traits; `Map`/`Set` sin seed (usar
  `std.SecureMap` para entradas no confiables).
- El repo no acepta pull requests externos actualmente (README).

### Primeras impresiones

- Instalación rápida y autocontenida; toolchain y std-store viajan juntas.
- Documentación integrada muy buena (`blood guide <tema>`, `blood show`, `blood map`).
- Buena batería de tests (propiedad con `seed`/`std.Tape`, `MemFs`, `SimClock`, `verify`).
- Pre-alpha muy activo: 0.0.25 salió el 2026-12-27; cambios incompatibles frecuentes.

## S2 — Primer proyecto aplicado a SELO (hecho)

Proyecto: [`selo-lab/`](./selo-lab/) (`blood new selo-lab`), paquete `selo_lab`.

### Qué hace

Mini-CLI `selo-lab` (`main.blood`, ~330 líneas con tests) con tres subcomandos:

- `selo-lab grant <grantee> [--alias] [--category] [--quota] [--expires]` → `Grant` en JSON.
- `selo-lab classify <grant-json> [--used] [--today]` → espacio (`"Documents"`,
  `"Quarantine"`, …) aplicando las reglas de laboratorio: revocado, caducado o sin cupo
  ⇒ Cuarentena.
- `selo-lab alias <label> [--id] [--admission]` → `Alias` en JSON.

Modelo: enums `Space`, `Category`, `Admission`; structs `Alias` (con defaults
`admission = ContactRequests`, `active = true`) y `Grant` (con `revoked = false`).
Funciones `classify` y `remaining` (defensa en profundidad, sin cripto real).
Derives usados: `std.Json`, `std.Show`, `Eq`, `Hash`, `cli.Command` (enum con subcomandos).

### Medidas (Apple M4, `blood 0.0.25`, build por defecto optimizado; `--dev` es sin optimizar)

| Operación | Tiempo | Notas |
| --- | --- | --- |
| `blood check` | ~0.2 s | incremental, muy rápido |
| `blood test` (frío) | ~2.6 s | 9 tests (8 normales + 1 de propiedad con 8 seeds) |
| `blood test` (caché) | ~0.4 s | reutiliza veredictos |
| `blood test --seeds 0:200` | ~0.3 s | 200 seeds del test de propiedad, en verde |
| `blood build -o` | ~0.8 s | binario nativo de 683 KB (`hello` de 149 KB) |
| Binario `grant` ×100 | ~0.15 s en total | arranque ~1–2 ms por invocación |

Comprobado a mano: `grant` emite JSON válido, `classify` devuelve `"Documents"` para un
permiso válido y `"Quarantine"` si está caducado o agotado; `--category`/`--admission`
desconocidos y JSON inválido salen con código 2 y mensaje en stderr; `--help` y `--version`
se generan solos. `blood lint`: 0 hallazgos.

### Experiencia de desarrollo

- **Ciclo de edición muy rápido** (check/test en décimas de segundo); el compilador da
  diagnósticos con pistas concretas.
- **Ownership estricto:** guardar un `str` prestado en un struct exige `.clone()`; usar
  `Grant { revoked: true, ..grant }` mueve los campos de `grant` (hay que clonar antes).
- Sintaxis que hay que interiorizar: el tipo de retorno va antes de `needs`/`fails`
  (`fn f() -> u8 needs { .. } fails { .. }`); `let` ya es mutable; `continue(..)` en
  `loop`; sin imports.
- **Buenos derives:** `@derive(std.Json)` en structs y enums (las variantes unitarias se
  codifican como string: `"Documents"`); `@derive(cli.Command)` en un enum genera
  subcomandos kebab-case, ayuda y versión automáticas. El nombre del comando por defecto
  es el del tipo (`cmd`), se fija con `@cli.Command(name: "selo-lab", ...)`.
- **Tests:** `(seed: u64, mut random: std.Tape)` ejecuta 8 seeds por defecto; `--seeds 0:200`
  barre más. `provide { std.sys.Stdio.Capture }` permite probar la CLI sin proceso real.
  `--trials` no cambió el número de casos de un test `Tape` (8).
- `blood lint` detectó exports públicos no conectados a código de producción
  (`unwired_export`); se corrigió conectando `remaining` en `classify` y haciendo privada
  la función auxiliar del test.

### Pendiente de evaluar en S3 (resuelto en S3)

- ¿Hay dCBOR/canonicalización o solo CBOR genérico? ¿Cripto estándar (Ed25519, X25519,
  HPKE, XChaCha20-Poly1305, HKDF-SHA512) en `std.crypto`/paquetes?
- SQL/Postgres, HTTP, TLS, empaquetado y Windows.

## S3 — Cobertura para SELO (hecho)

Proyecto: [`coverage-lab/`](./coverage-lab/) (paquete `coverage_lab`, dependencia `cbor`
0.1.0 del repo `anomalyco/blood` en `v0.0.25`, fijada en `package.lock` con commit
`427981f4d5a5…` y hash blake3). **11 tests en verde**, `blood lint` con 0 hallazgos.
Fuentes del inventario: `blood guide packages`, `blood map`, y el árbol
`anomalyco/blood@v0.0.25` (`git ls-tree`, `git sparse-checkout` de `pkg/{cbor,http,tls,pg,sql,verify,ui}`
y `std/crypto`).

### Lo que se probó de verdad (vectores en `main.blood`)

**CBOR (paquete oficial `cbor`, `caps: []`, sin FFI):**

- Implementa RFC 8949 + *Core Deterministic Encoding* (§4.2), decoder acotado (`Options`),
  DOM `Doc`, árbol `Value`, `StreamDecoder` incremental. Es `(early)`.
- Verificado: orden bytewise de claves de mapa (`a5616100…`), rechazo determinista de
  enteros no mínimos (`NonCanonicalInteger`), longitudes indefinidas
  (`IndefiniteNotAllowed`), claves desordenadas (`UnsortedMapKeys`) y UTF-8 inválido
  (`InvalidUtf8`); `encode` normal preserva el orden; round-trip determinista; floats
  preferidos (`1.0` → `f93c00`, `1.5` → `f93e00`, pi en f64) y NaN canónico (`f97e00`).
- **No implementa el perfil dCBOR** (`draft-mcnally-deterministic-cbor-12`): no hace
  reducción numérica (`1.0` → `f93c00`, `42.0` → `f95140`; dCBOR exige `01` y `182a`),
  acepta `12.0` (`f94a00`) que dCBOR rechaza, acepta `undefined` y simples, y no exige NFC
  en texto. Para SELO haría falta una capa de perfil dCBOR propia o el crate Rust `dcbor`.

**Cripto `std.crypto` (marcada pre-alpha y sin auditar):**

- Probados contra vectores publicados: **Ed25519** (RFC 8032 §7.1 test 1: clave pública,
  firma, verificación y rechazo de mensaje alterado), **X25519** (RFC 7748 §6.1: claves
  públicas, secreto compartido y rechazo de punto de orden bajo), **HKDF-SHA512**
  extract/expand (mismo vector que los tests de `std`, contrastado con Python
  `hashlib`/`hmac`), **ChaCha20-Poly1305** (RFC 8439 §2.8.2: sellar, abrir, rechazo
  `BadTag` sin fuga de texto claro), **Argon2id** (RFC 9106 §5.3) y **SHA-256/SHA-512**
  (FIPS 180-4 `"abc"`).
- También presentes sin probar aquí: AES-GCM, HMAC-SHA256/512, SHA-384/SHA-3, Blake2b/2s,
  PBKDF2, scrypt, SipHash, `ct_eq`/`ct_eq_fixed`, `Secret<T>` linear, `zeroize` /
  `volatile_zero`, `std.sys.Random`.
- **Faltan** (ni en `std` ni en paquetes oficiales; comprobado con `git ls-tree` en
  `v0.0.25`): **HPKE (RFC 9180)**, **XChaCha20-Poly1305 / HChaCha20** (solo
  ChaCha20-Poly1305 con nonce de 12 bytes) y **BIP39**.

**Tiempos de `coverage-lab` (M4, `blood 0.0.25`):** `blood check` ~0.02 s (caché);
`blood test` ~1.0 s en frío (11 tests, primera ejecución) y ~0.37 s con caché;
`blood build` ~0.31 s; binario nativo de **149 KB** (`152 905` bytes).

### Inventario de cobertura (v0.0.25)

| Área | Qué hay | Estado / límites | Lectura para SELO |
| --- | --- | --- | --- |
| JSON | `std.json`, `@derive(std.Json)` (probado en S2) | std | Suficiente para CLI/API. |
| CBOR | `cbor` 0.1.0: RFC 8949 + CDE, `Doc`, `Value`, `StreamDecoder`, decoder acotado | `(early)`, sin dCBOR | Sirve de base; falta perfil dCBOR. |
| Cripto | `std.crypto`: Ed25519, X25519, ChaCha20-Poly1305, AES-GCM, HKDF-SHA512, SHA-2/3, Argon2id, HMAC, PBKDF2, scrypt, Blake2, `ct_eq`, `Secret<T>`, zeroize | **Pre-alpha, sin auditar** | Faltan HPKE, XChaCha20-Poly1305 y BIP39; no apto para el núcleo v1. |
| TLS | `tls`: TLS 1.3 sans-I/O (RFC 8446) + X.509 (RFC 5280); `tls.io`: sockets; `http.tls` | **Pre-alpha, sin auditar**; solo TLS 1.3, sin resumption/0-RTT/cert cliente/OCSP/CRL | No producción. |
| HTTP | `http`: HTTP/1.1 y /2, HPACK, routing, SSE, WebSockets, forms, cookies; `http.h3` y `quic` (OpenSSL) `(early)` | Cripto/TLS propios sin auditar | Cliente/servidor completo en superficie; dependiente de `tls`. |
| SQL / Postgres | `sql` (interfaz + `@derive(sql.Row)`), `sql.pg`, `sql.sqlite` (sobre `bsqlite` puro Blood), cliente `pg` v3: SCRAM-SHA-256, TLS 1.3 opcional, `COPY`, pipeline, transacciones, tipos | `pg` usa `tls`/cripto sin auditar; `dial_tcp` solo IPv4 | No probado contra servidor real en S3. Base teórica suficiente para el relay. |
| Almacén local | `bsqlite` (`early`), `kv`, `sql.sqlite` | — | Opción embebida para cliente. |
| Tests / propiedad | `std.Tape` (`seed`, `blood test --seeds`), `verify` (model checking, linearización, simulación), `--fuzz`, `--trace`, `@budget(max_heap_allocs)` | std + paquete | Muy buena caja de herramientas; encaja con el TDD del núcleo. |
| CLI | `@derive(cli.Command)`, `cli.parse` (probado en S2) | std | Listo para herramientas. |
| Empaquetado | `blood build` (optimizado por defecto), `--dev/--release`, `--emit exe\|dylib\|cdylib\|staticlib\|ir`, `--target TRIPLE` (incluye `wasm32-unknown-unknown` y `wasm32-wasip1`), PGO, `--symbols`; `package.lock` fija commit + hash | Sin registro central (deps del repo del compilador, git o local); sin instalador/firma/notarización | La distribución firmada multiplataforma habría que construirla aparte. |
| UI nativa | `ui` (C/ObjC/Win32; macOS/Linux/Windows), `ui.app`, `ui.desktop`, `ui.web`, `ui.ios`, `ui.android`, `ui.terminal`; `tui` | No probado en S3 (va en S4) | Usa FFI con fuentes C/ObjC propias; comparar con Tauri en S4. |
| Interop Rust | `--emit cdylib\|staticlib` + `--emit-header` (`abi.C`), WASM32 | Por evaluar en S4/S5 | Posible por C ABI o WASM, sin probar aún. |

### Conclusión de cobertura

- Blood cubre hoy, con buena ergonomía: JSON, CLI, tests de propiedad, CBOR CDE (no
  dCBOR), HTTP/1.1/2 y SQL/Postgres sobre su propio TLS/cripto sin auditar.
- Para el **núcleo criptográfico de SELO v1** falta lo esencial: HPKE, XChaCha20-Poly1305,
  BIP39, dCBOR conforme y cripto/TLS auditadas. Confirma ADR-0002: Blood no debe sostener
  el núcleo cripto. Sigue abierto si vale como herramienta/CLI o componente aislado (S4–S5).

Comandos usados (con `export PATH="$HOME/.blood/bin:$PATH"`):

```sh
cd spikes/blood/coverage-lab
blood test                 # 11 tests
blood lint                 # 0 hallazgos
blood build -o /tmp/coverage-lab
```

## S4 — UI nativa y WASM (cancelada)

Decisión del responsable (2026-12-28): cerrar el spike tras S3 y pasar a Rust. No se
probó `pkg/ui` ni WASM; el inventario de S3 ya dejó constancia de que el paquete `ui`
existe pero sin instalador/firma integrados.

## S5 — Evaluación y decisión (hecho)

- Matriz contra los criterios del ADR-0002 y decisión **NO GO** para Blood en SELO v1:
  [`docs/adr/0002-anexo-spike-blood.md`](../../docs/adr/0002-anexo-spike-blood.md).
- Se sigue con el stack Rust + Tauri 2. Los labs quedan como evidencia histórica fijada
  a `v0.0.25`; no son dependencia del producto.
