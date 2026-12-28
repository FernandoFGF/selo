# SELO

**Correo de nueva generación: identidad privada, alias independientes, permisos revocables
y buzones clasificados desde el primer mensaje.**

> Estado: **diseño y planificación**. Todavía no hay código. Este repositorio contiene la
> visión, la arquitectura, el plan de migración desde el correo clásico y el roadmap.

SELO es un protocolo abierto de comunicación asíncrona (mensajes largos, adjuntos,
facturas, marcas, contactos) que cambia tres reglas del correo tradicional:

1. **Tu identidad raíz es privada.** Nunca se comparte ni sale de tus dispositivos.
2. **Cada relación usa su propio alias**, con claves y espacio independientes.
3. **Quien escribe necesita un permiso firmado** (un *grant*). Un desconocido puede enviar
   una solicitud de contacto a **Cuarentena**; tú decides si lo aceptas o lo bloqueas.

El usuario no ve claves ni tokens. Ve **alias**, **permisos**, **espacios** y un botón para
revocar.

## Los cuatro espacios

| Espacio        | Qué contiene                                                         | Notificaciones            |
| -------------- | -------------------------------------------------------------------- | ------------------------- |
| **Personal**   | Personas y contactos autorizados                                     | Sí, prioritarias          |
| **Documentos** | Facturas, recibos, billetes, justificantes (marcas con permiso)     | Silenciosas / resumen     |
| **Comercial**  | Publicidad y newsletters expresamente autorizadas                    | Resumen periódico         |
| **Cuarentena** | Desconocidos, solicitudes de contacto, correo clásico vía puente     | Ninguna                   |

## Cómo funciona en 30 segundos

```
[App SELO A] ──HTTPS──▶ [Relay del alias destino] ──▶ [App SELO B]
   identidad                metadatos mínimos           descarga y
   alias + permisos         sobres cifrados             descifra local
```

- **Identidad:** semilla raíz protegida en el dispositivo (passkey/keystore + kit de
  recuperación). De ella se derivan claves independientes por alias.
- **Permisos:** el usuario emite un permiso firmado para una persona o marca (clave o
  dominio verificado por DNS), con categoría, cupo y caducidad. Se revoca cuando quieras y
  el cliente lo hace cumplir aunque el relay falle.
- **Cifrado:** el contenido viaja cifrado de extremo a extremo (HPKE + XChaCha20-Poly1305).
  El relay nunca ve asunto, remitente ni cuerpo.
- **Pago por contacto desconocido:** **no forma parte de la app oficial por ahora.** SELO
  define una extensión opcional de *postage* que un relay y un cliente externo pueden
  implementar. La app oficial usa permisos y solicitudes de contacto (con PoW y límites).
- **Migración desde el correo clásico:** por capas y sin dar el salto de golpe: importador
  local de tu buzón actual, puente SMTP (siempre hacia Cuarentena salvo lista blanca
  explícita), invitaciones y asistente de migración. Ver [`docs/MIGRATION.md`](./docs/MIGRATION.md).

## Documentación

| Documento                                        | Contenido                                                                 |
| ------------------------------------------------ | ------------------------------------------------------------------------- |
| [`manifest.md`](./manifest.md)                   | Manifiesto original (visión "EMAIL V2" que SELO implementa).              |
| [`docs/PLAN.md`](./docs/PLAN.md)                 | Plan estratégico: alcance, decisiones, producto, equipo, riesgos.         |
| [`docs/ARCHITECTURE.md`](./docs/ARCHITECTURE.md) | Diseño técnico completo: cripto, objetos, protocolo, relay, app, despliegue. |
| [`docs/MIGRATION.md`](./docs/MIGRATION.md)       | Plan gradual para migrar desde el correo clásico.                         |
| [`docs/ROADMAP.md`](./docs/ROADMAP.md)           | Fases, tareas y criterios de salida.                                      |
| [`docs/WORKPLAN.md`](./docs/WORKPLAN.md)         | Plan de trabajo por sesiones: siguiente tarea, reparto y registro.        |
| [`docs/THREAT_MODEL.md`](./docs/THREAT_MODEL.md) | Activos, adversarios, amenazas y mitigaciones.                            |
| [`docs/adr/`](./docs/adr/)                       | Decisiones de arquitectura (SELO, Rust + Tauri vs Blood, pagos fuera, migración). |
| [`AGENTS.md`](./AGENTS.md)                       | Reglas e invariantes para agentes (OpenCode) y contribuidores.            |

## Stack previsto

- **Núcleo, relay y cliente:** Rust (criptografía estándar con crates auditadas, sin
  criptografía propia).
- **App de escritorio:** Tauri 2 + React + TypeScript para **macOS, Linux y Windows**.
- **Lenguaje Blood:** se evaluará en un *spike* acotado; hoy está en pre-alpha, sin UI
  nativa en Windows y con criptografía/TLS sin auditar, así que no se usa para el núcleo.
  Ver [`docs/adr/0002-lenguaje-rust-tauri-con-evaluacion-blood.md`](./docs/adr/0002-lenguaje-rust-tauri-con-evaluacion-blood.md).
- **Servidor:** `selod` (Rust, axum, PostgreSQL, S3/MinIO), auto-hospedable.

## Roadmap en una línea

Fundaciones → prototipo visual → núcleo criptográfico → relay MVP → app de escritorio alpha
→ auditoría → migración desde email → federación y v1.0. Detalle en
[`docs/ROADMAP.md`](./docs/ROADMAP.md).

## Licencia

[Apache-2.0](./LICENSE) (licencia configurada en el repositorio).
