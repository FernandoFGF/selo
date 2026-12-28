# ADR-0001 — Nombre SELO y alcance del proyecto

- Estado: aceptado
- Fecha: 2026-12-28

## Contexto

El proyecto nació con el nombre de trabajo "EMAIL V2" (documento [`manifest.md`](../../manifest.md)).
El responsable del proyecto ha decidido llamarlo **SELO** y acotar el primer producto a una
aplicación de escritorio visual para macOS, Linux y Windows, sin móvil y sin pagos en la
app oficial.

## Decisión

1. El proyecto, el protocolo y el repositorio se llaman **SELO**
   (`https://github.com/FernandoFGF/selo`). "EMAIL V2" queda como nombre histórico de la
   visión inicial; `manifest.md` se conserva sin cambios como manifiesto.
2. Prefijos técnicos: crates `selo-*`, relay `selod`, CLI `selo`, contextos de firma
   `selo/<objeto>/v1`, registro DNS `_selo.<dominio>`, descubrimiento
   `/.well-known/selo`.
3. Alcance del primer producto: protocolo SELO + relay de referencia + **app de escritorio
   visual** (macOS, Linux, Windows). Móvil y federación se posponen a fases posteriores.
4. Los pagos por contacto no autorizado (postage) **no forman parte del núcleo ni de la app
   oficial**: son una extensión opcional del protocolo implementable por relays y clientes
   externos (ver ADR-0003).
5. La migración desde el correo clásico es un requisito de producto y se planifica por
   capas (ver ADR-0004 y [`../MIGRATION.md`](../MIGRATION.md)).

## Consecuencias

- Toda la documentación y el código nuevos usan SELO como nombre.
- El repositorio se publica bajo Apache-2.0 (licencia ya configurada en GitHub).
- Cualquier referencia a `email2` en documentos nuevos es un error.
