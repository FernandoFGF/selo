# SELO — Especificación (RFCs)

Especificación del protocolo SELO, en inglés y versionada. Los RFCs se numeran y no se
modifican una vez aceptados: cualquier cambio se hace en un RFC nuevo que referencia al
anterior.

## Estado

RFC-0001 a RFC-0004 están redactados como borradores (2026-12-28). Resto de borradores previstos (fase 0 del roadmap, ver
[`../ROADMAP.md`](../ROADMAP.md)):

| RFC | Título previsto | Contenido |
| --- | --- | --- |
| RFC-0001 | [Identity, Devices and Aliases](./0001-identity-devices-and-aliases.md) (borrador) | Semilla raíz, BIP39, derivación de claves de alias, `DeviceCert`, `AliasPolicy`, direcciones y descubrimiento |
| RFC-0002 | [Permissions, Revocations and Canonicalization](./0002-permissions-revocations-and-canonicalization.md) (borrador) | dCBOR, contextos de firma, `Grant`, `Revocation`, attestation DNS `_selo.<dominio>`, permisos delegados a puente |
| RFC-0003 | [Envelope, HPKE Encryption and Attachments](./0003-envelope-hpke-and-attachments.md) (borrador) | Cabecera clara, HPKE (RFC 9180), XChaCha20-Poly1305, payload, blobs, procedencia legacy |
| RFC-0004 | [Relay API and Admission](./0004-relay-api-and-admission.md) (borrador) | Endpoints, autenticación RFC 9421, errores, `grants_only`, `contact_requests` (PoW), interfaz de extensión |
| RFC-0005 | Extensión de postage (opcional) | `selo.ext.postage/v1`: cotización, prueba, canje; fuera de la app oficial |

## Convenciones

- Idioma: inglés.
- Formato: Markdown + vectores de prueba JSON en `tests/vectors/`.
- Un RFC debe incluir: motivación, formato exacto (campos, tipos, codificación), vectores
  de prueba, consideraciones de seguridad y compatibilidad.
