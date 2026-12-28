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

### Medidas (Apple M4, `blood 0.0.25`, perfil dev por defecto)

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

### Pendiente de evaluar en S3

- ¿Hay dCBOR/canonicalización o solo CBOR genérico? ¿Cripto estándar (Ed25519, X25519,
  HPKE, XChaCha20-Poly1305, HKDF-SHA512) en `std.crypto`/paquetes?
- SQL/Postgres, HTTP, TLS, empaquetado y Windows.

## S3 — Cobertura para SELO (siguiente)

- [ ] Inventario `std`/paquetes: CBOR/dCBOR, cripto, HTTP/JSON, SQL/Postgres, TLS, CLI.
- [ ] Probar al menos dos piezas reales y anotar qué falta o no está auditado.

## S4 — UI nativa y WASM (pendiente)

- [ ] Probar ejemplo mínimo de `pkg/ui` en macOS y, si se puede, WASM.
- [ ] Comparar con Tauri 2 + React.

## S5 — Evaluación y decisión (pendiente)

- [ ] Matriz contra criterios del ADR-0002 y anexo con la decisión.
