# ADR-0002 (anexo) — Resultado del spike de Blood: NO GO para SELO v1, seguimos con Rust

- Fecha: 2026-12-28
- Decisión: **dejar Blood fuera de SELO** (núcleo, relay y app) y ejecutar el stack
  Rust + Tauri 2 decidido en [`0002-lenguaje-rust-tauri-con-evaluacion-blood.md`](./0002-lenguaje-rust-tauri-con-evaluacion-blood.md).
- Evidencia: sesiones S1–S3 del spike en [`spikes/blood/NOTAS.md`](../../spikes/blood/NOTAS.md)
  (commits `6584d1c`, `01c8323`, `cfec8da`). La sesión S4 (UI nativa/WASM) **no se ejecutó**:
  el responsable decidió cerrar el spike tras S3 y pasar a Rust.

## Evidencia (Blood 0.0.25, macOS arm64)

- **S1 — Toolchain:** instalación oficial verificada por SHA-256 y fijada a `v0.0.25`;
  CLI completo (`check`, `test`, `lint`, `build`, `pkg`, …) con guías integradas.
- **S2 — Mini-CLI `selo-lab`:** modelo de laboratorio de `Alias`/`Grant` con
  `@derive(std.Json)` y `@derive(cli.Command)`. 9 tests + propiedad en verde;
  `blood check` ~0.2 s, `blood build` ~0.8 s, binario de 683 KB.
- **S3 — Cobertura (`coverage-lab`, 11 tests en verde):**
  - CBOR: el paquete oficial `cbor` 0.1.0 implementa RFC 8949 y *Core Deterministic
    Encoding* (§4.2) con decoder acotado, pero **no el perfil dCBOR** que exige SELO
    (sin reducción numérica `1.0 → 01`, acepta `undefined` y texto no NFC).
  - Cripto `std.crypto`: correctos contra vectores RFC Ed25519, X25519, ChaCha20-Poly1305,
    Argon2id, HKDF-SHA512 y SHA-2. Pero **faltan HPKE (RFC 9180), XChaCha20-Poly1305 /
    HChaCha20 y BIP39**, imprescindibles para SELO.
  - HTTP/1.1 y /2, TLS 1.3 + X.509, SQL/PostgreSQL (SCRAM-SHA-256) y `verify` existen como
    paquetes oficiales `(early)`, todos sobre cripto/TLS **pre-alpha y sin auditar**.

## Matriz contra los criterios del ADR-0002

| Criterio (ADR-0002) | Estado en Blood 0.0.25 | Veredicto |
| --- | --- | --- |
| Estabilidad 1.0 con compatibilidad | Pre-alpha `0.0.x`, cambios incompatibles frecuentes, sin garantía de compat | ❌ No cumple |
| UI nativa y empaquetado firmado en macOS/Linux/Windows | `pkg/ui` existe (incl. Windows en el paquete) pero no se probó (S4 cancelada); sin instalador, firma ni notarización integrados | ⚠️ No demostrado |
| Cripto/TLS auditadas o interop segura con crates auditadas | Propia cripto/TLS marcadas «sin auditar, no producción»; faltan HPKE, XChaCha20-Poly1305, BIP39 y dCBOR conforme; FFI/WASM (`cdylib`/`staticlib`) sin probar | ❌ No cumple |
| Ecosistema suficiente a 5 años | Paquetes oficiales amplios, pero sin registro central (deps ligadas al tag del compilador), comunidad pequeña y sin PRs externos | ⚠️ Insuficiente hoy |
| Herramientas y rendimiento | Excelentes: ciclo de edición en décimas de segundo, property tests (`std.Tape`), `verify`, `lint`, builds nativos/WASM pequeños | ✅ Cumple |

## Decisión

**NO GO:** Blood no se usará en SELO v1 —ni en el núcleo criptográfico, ni en el relay,
ni en la app—. El proyecto sigue con **Rust + Tauri 2 + React/TypeScript**
(`ed25519-dalek`, `x25519-dalek`, `hpke`, `chacha20poly1305`, `hkdf`/`sha2`, `argon2`,
`bip39`, dCBOR sobre `ciborium`, `axum`/`sqlx`/Postgres/`rustls`), tal como fijan el
ADR-0002 y `docs/ARCHITECTURE.md`.

Los artefactos del spike quedan en `spikes/blood/` como evidencia histórica, fijados a
`v0.0.25`; no son dependencia del producto.

## Cuándo revisar esta decisión

Solo si Blood cumple **todos** estos puntos: (1) 1.0 estable con política de
compatibilidad; (2) cripto/TLS auditadas e independientes, con HPKE, XChaCha20-Poly1305,
BIP39 y dCBOR conforme; (3) empaquetado firmado y probado en macOS, Linux y Windows; y
(4) ecosistema/gobernanza abiertos suficientes para un proyecto de 5 años. Cualquier
reapertura se registrará como nuevo ADR que sustituya a este anexo.
