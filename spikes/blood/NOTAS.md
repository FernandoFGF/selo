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

## S2 — Primer proyecto aplicado a SELO (pendiente)

- [ ] `blood new` en `spikes/blood/`, `check`/`test`/`build`/`run` y medir tiempos/tamaño.
- [ ] Mini-CLI con `Alias` y `Grant` de laboratorio (JSON, tests, property test).

## S3 — Cobertura para SELO (pendiente)

- [ ] Inventario `std`/paquetes: CBOR/dCBOR, cripto, HTTP/JSON, SQL/Postgres, TLS, CLI.
- [ ] Probar al menos dos piezas reales y anotar qué falta o no está auditado.

## S4 — UI nativa y WASM (pendiente)

- [ ] Probar ejemplo mínimo de `pkg/ui` en macOS y, si se puede, WASM.
- [ ] Comparar con Tauri 2 + React.

## S5 — Evaluación y decisión (pendiente)

- [ ] Matriz contra criterios del ADR-0002 y anexo con la decisión.
