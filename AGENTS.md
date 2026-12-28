# AGENTS.md — Guía para agentes (OpenCode) en SELO

SELO es un protocolo abierto de comunicación asíncrona con identidad privada, alias
independientes, permisos revocables y buzones clasificados. Este repositorio contiene su
visión, arquitectura, plan de migración desde el correo clásico y la futura implementación.

## Estado actual

- **Fase de planificación.** No existe código todavía.
- Lee antes de tocar nada:
  - [`README.md`](./README.md) — resumen del proyecto y mapa de documentación.
  - [`manifest.md`](./manifest.md) — manifiesto original (visión "EMAIL V2" que SELO implementa).
  - [`docs/PLAN.md`](./docs/PLAN.md) — plan estratégico y decisiones.
  - [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) — diseño técnico completo.
  - [`docs/MIGRATION.md`](./docs/MIGRATION.md) — migración gradual desde email.
  - [`docs/ROADMAP.md`](./docs/ROADMAP.md) — fases, tareas y criterios de salida.
  - [`docs/WORKPLAN.md`](./docs/WORKPLAN.md) — plan de trabajo por sesiones y registro; ahí
    está la siguiente tarea concreta y su estado.
  - [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) — activos, adversarios y mitigaciones.
  - [`docs/adr/`](./docs/adr/) — decisiones de arquitectura aceptadas.
- Idioma: planificación en **español**; código, identificadores, commits y especificación
  (`docs/spec/`, `docs/rfcs/`, `docs/adr/`) en **inglés**. La UI se localiza (ES por
  defecto, EN).

## Invariantes que nunca se rompen

1. La semilla raíz nunca sale del dispositivo ni se envía a servidores.
2. Cada alias tiene su propio material de clave (derivado con `HKDF-SHA512` de la semilla,
   contexto `selo/alias/v1`) y su propio espacio lógico.
3. El relay nunca ve contenido en claro; solo metadatos mínimos.
4. Revocación, bloqueo y clasificación se aplican también en el cliente (defensa en
   profundidad), no solo en el relay.
5. Un permiso (`Grant`) no es bearer: va ligado a la clave del `grantee` (o a su dominio
   verificado por DNS `_selo.<dominio>`), que firma cada envío.
6. Prohibida la criptografía propia. Solo primitivas y formatos estándar mediante crates
   estándar: Ed25519, X25519, HPKE (RFC 9180), XChaCha20-Poly1305, HKDF-SHA512, SHA-2,
   dCBOR, BIP39, Argon2id. Sin `unwrap()`/`expect()` en rutas de datos no confiables.
7. La UI habla de "alias", "permisos", "espacios" (Personal, Documentos, Comercial,
   Cuarentena) y "solicitudes de contacto"; nunca de claves privadas o tokens.
8. **La app oficial y el relay de referencia no gestionan dinero.** Los pagos son una
   extensión opcional de admisión (`admission.mode = extension`, p. ej.
   `selo.ext.postage/v1`), implementada por clientes/relays externos (ADR-0003).
9. El correo clásico entra siempre en Cuarentena salvo permiso delegado explícito a un
   puente de confianza, y siempre se marca "vía puente" (ADR-0004).
10. Todo dato del usuario es exportable; el relay de referencia es auto-hospedable.

## Reglas de trabajo

- **Antes de cambiar el protocolo o un formato:** escribe o actualiza un RFC en
  `docs/rfcs/NNNN-titulo.md` y, si es una decisión de arquitectura, un ADR en
  `docs/adr/NNNN-titulo.md`. Sin RFC aprobado no se cambia el formato.
- **Cripto y serialización:** primero vectores de prueba en `tests/vectors/` (JSON),
  después la implementación. Cualquier cambio de formato invalida o versiona los vectores.
- **TDD en el núcleo:** tests unitarios + de propiedades (`proptest`) + fuzz targets
  (`cargo-fuzz`) para todo parser o verificador. Sin tests no se mergea.
- **Errores tipados:** en `selo-core` y `selo-proto` usa `thiserror` con códigos estables
  (`grant_expired`, `grant_revoked`, `quota_exceeded`, `admission_required`, `pow_invalid`,
  ...). Nada de errores que filtren secretos o detalles internos al remitente.
- **Secretos:** zeroize de material sensible; nunca loggear semillas, claves, contenido de
  mensajes, asunto ni credenciales del importador; logs con IDs truncados.
- **Dependencias:** justifica cada crate nueva; debe pasar `cargo deny check` y
  `cargo audit`; preferir RustCrypto y crates mantenidas. Evita superficies grandes.
- **Commits:** Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `refactor:`,
  `chore:`), firmados (DCO). Un PR = un cambio pequeño y revisable.
- **Límites de PR:** no mezclar refactors masivos con cambios de protocolo; no reformatear
  archivos ajenos al cambio.
- **Seguridad:** sigue `SECURITY.md` (a crear en fase 0); nunca publiques exploits
  funcionales en issues públicos.
- **No inventes datos:** si una decisión de `PLAN.md` §12 está pendiente, pregunta o
  registra la suposición en un ADR en vez de asumirla en silencio.
- **No uses el nombre `email2` en código o documentos nuevos:** el proyecto es SELO
  (`manifest.md` se conserva como documento histórico).

## Estructura prevista del repositorio

```
selo/
├── README.md · AGENTS.md · manifest.md · LICENSE · .gitignore
├── docs/
│   ├── PLAN.md · ARCHITECTURE.md · MIGRATION.md · ROADMAP.md · THREAT_MODEL.md
│   ├── adr/         # decisiones de arquitectura (0001…)
│   ├── spec/        # RFCs de protocolo numerados (inglés)
│   └── rfcs/        # propuestas en discusión
├── Cargo.toml       # workspace
├── crates/
│   ├── selo-core/     # cripto, canonicalización, objetos, vectores (sin I/O)
│   ├── selo-proto/    # DTOs de API, esquema, cliente HTTP
│   ├── selo-relay/    # selod: axum + sqlx/Postgres + object_store
│   ├── selo-client/   # lógica de cliente (keystore, store, sync, reglas, importador)
│   ├── selo-cli/      # CLI `selo`
│   └── selo-bridge/   # puente SMTP legacy (fase 6)
├── apps/
│   └── desktop/       # Tauri 2 + React + TypeScript (macOS, Linux, Windows)
├── tests/vectors/     # vectores de prueba (JSON)
└── infra/             # docker-compose, despliegue
```

## Comandos de referencia (cuando el workspace exista)

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo deny check
cargo audit
cargo +nightly fuzz run <target>
cargo run -p selo-relay -- --config infra/dev.toml   # selod local
cargo run -p selo-cli -- --help
cd apps/desktop && pnpm test && pnpm tauri dev       # app de escritorio
```

## Definición de "hecho" (DoD)

- [ ] La tarea del `ROADMAP.md` correspondiente está completa y marcada.
- [ ] Tests (unitarios, propiedad y/o integración) y vectores actualizados.
- [ ] `fmt`, `clippy -D warnings`, `test`, `deny`, `audit` en verde.
- [ ] Documentación actualizada (RFC/ADR si cambia protocolo; guía de usuario si cambia UX).
- [ ] Sin secretos, datos personales ni contenido de mensajes en logs o fixtures.
- [ ] Revisión de seguridad básica: ¿rompe algún invariante? ¿añade metadatos nuevos al
      relay? ¿introduce pagos o dependencias de dinero donde no debe?

## Cómo enfocar el trabajo con OpenCode

1. Lee `docs/PLAN.md`, `docs/ARCHITECTURE.md`, `docs/WORKPLAN.md` y la fase activa de
   `docs/ROADMAP.md` antes de cada sesión.
2. Trabaja en rodajas verticales pequeñas (un endpoint, un tipo, un flujo) con tests.
3. Al terminar una tarea, marca la casilla en `docs/WORKPLAN.md` y `docs/ROADMAP.md`,
   anota la sesión en el registro de `WORKPLAN.md` y en el commit qué RFC/ADR la respalda.
4. Si encuentras una decisión abierta (§12 de PLAN.md), no la resuelvas por tu cuenta:
   regístrala o pregunta.
