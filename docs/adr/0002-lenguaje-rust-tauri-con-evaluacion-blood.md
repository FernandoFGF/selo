# ADR-0002 — Rust + Tauri 2 para el núcleo y la app, con evaluación acotada de Blood

- Estado: aceptado (revisable) — spike cerrado el 2026-12-28: ver
  [`0002-anexo-spike-blood.md`](./0002-anexo-spike-blood.md) (decisión: NO GO para Blood en SELO v1)
- Fecha: 2026-12-28

## Contexto

El responsable prefiere el lenguaje **Blood** si es viable, pero acepta Rust si no lo es.
Requisitos del producto:

- App visual en macOS, Linux y Windows.
- Criptografía y protocolo de seguridad críticos, con bajo riesgo de bugs.
- Ecosistema que permita construir y mantener el proyecto a largo plazo, con contribuidores
  externos.

Estado de Blood a la fecha (fuentes: `blood-lang.org` y `README` de `anomalyco/blood`):

- **Pre-alpha** (v0.0.x), sin compatibilidad hacia atrás antes de 1.0 y con cambios
  frecuentes.
- **Criptografía y TLS sin auditar**; el propio proyecto avisa de no usarlas en producción.
- **UI nativa** para macOS, Linux y navegador; **Windows es experimental** y la UI nativa no
  figura como soporte estable en Windows.
- Ecosistema joven (paquetes, empresas de auditoría, crates frente a su std/paquetes).
- No aceptan pull requests externos actualmente; el compilador es MIT.

Rust + Tauri 2 cubre los tres sistemas de escritorio, tiene ecosistema criptográfico maduro
y auditado, herramientas de fuzzing/property testing y amplia base de contribuidores.

## Decisión

1. **Núcleo del protocolo, relay, CLI y lógica de cliente:** Rust (`selo-core`,
   `selo-proto`, `selo-relay`/`selod`, `selo-client`, `selo-cli`).
2. **App de escritorio:** Tauri 2 (Rust) + frontend TypeScript (React + Vite) para macOS,
   Linux y Windows.
3. **Blood no se descarta:** se hará un **spike acotado de 1 semana** (fase 0/1 del roadmap)
   para evaluar dónde podría aportar valor sin riesgo (por ejemplo, un componente de UI o
   una herramienta periférica, o compilado a WASM dentro del webview) y se documentarán los
   resultados en un anexo de este ADR.
4. **Criterios para revisar la decisión** (cualquiera de ellos abre la puerta a usar Blood en
   más partes):
   - Blood alcanza 1.0 o una estabilidad declarada con compatibilidad hacia atrás.
   - Soporte de UI nativa en Windows (o estrategia oficial equivalente) y empaquetado
     firmado para las tres plataformas.
   - Criptografía/TLS auditadas o interoperabilidad demostrada con crates auditadas
     (FFI/WASM) sin puentes inseguros.
   - Ecosistema y comunidad suficientes para mantener el proyecto a 5 años.

## Consecuencias

- La app se entrega en macOS, Linux y Windows desde el primer prototipo visual.
- Si el spike de Blood resulta prometedor, se incorporará en módulos periféricos con
  interfaz bien aislada; el núcleo criptográfico no se reescribe sin superar los criterios.
- Cualquier cambio futuro se registrará como nuevo ADR que sustituya a este.
