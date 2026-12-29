# SELO — Plan de proyecto

> Versión 0.3 · Diciembre 2026 · Documento vivo
>
> Plan estratégico de **SELO** (antes "EMAIL V2"). La visión original está en
> [`manifest.md`](../manifest.md). El detalle técnico está en
> [`ARCHITECTURE.md`](./ARCHITECTURE.md); la migración desde email en
> [`MIGRATION.md`](./MIGRATION.md); la ejecución en [`ROADMAP.md`](./ROADMAP.md); las
> amenazas en [`THREAT_MODEL.md`](./THREAT_MODEL.md).

---

## 0. Resumen ejecutivo

**SELO** es un protocolo abierto de comunicación asíncrona (el caso de uso "correo
electrónico": mensajes largos, adjuntos, facturas, marcas, contactos) que cambia tres
reglas respecto a SMTP:

1. La identidad raíz del usuario es privada y nunca se comparte.
2. Cada relación usa **alias independientes** con claves propias.
3. Quien escribe necesita un **permiso firmado (Grant)**; un desconocido solo puede enviar
   una **solicitud de contacto** a Cuarentena (con PoW y límites), o usar una extensión
   opcional del protocolo (por ejemplo, pago) que la app oficial no implementa.

**Primer producto:** una **aplicación visual de escritorio** para macOS, Linux y Windows,
apoyada en el protocolo SELO, el núcleo Rust (`selo-core`) y un relay de referencia
auto-hospedable (`selod`). Móvil y pagos quedan fuera de esta etapa.

**Migración desde email:** por capas y sin big-bang: importador local del buzón clásico,
invitaciones, puente SMTP (siempre hacia Cuarentena salvo lista blanca explícita) y
asistente de migración.

**Esfuerzo realista (1 desarrollador a tiempo completo):**

| Hito | Tiempo aproximado |
| --- | --- |
| Prototipo visual navegable (datos simulados, 3 SO) | ~3–4 semanas |
| Núcleo + relay + CLI funcionando de extremo a extremo | ~3 meses |
| App de escritorio alpha integrada y usable | ~5 meses |
| Alpha privada con auditoría externa | ~7 meses |
| Migración desde email (importador, puente, asistente) | ~9 meses |
| v1.0 con federación y multi-dispositivo | ~14–16 meses |

Con 2–3 personas los plazos bajan ~40 %. A tiempo parcial, multiplicar por ~2.

---

## 1. Decisiones tomadas

| Tema | Decisión | Referencia |
| --- | --- | --- |
| Nombre | **SELO**; "EMAIL V2" queda como nombre histórico | ADR-0001 |
| Licencia | **Apache-2.0** (configurada en el repositorio) | ADR-0001 |
| App oficial | Escritorio visual: macOS, Linux, Windows | ADR-0001 |
| Móvil | Pospuesto | ADR-0001 |
| Pagos | **Fuera del núcleo y de la app oficial**; el protocolo define una extensión opcional de admisión (postage) para clientes/relays externos | ADR-0003 |
| Lenguaje | **Rust + Tauri 2** para núcleo, relay y app; **Blood** se evalúa en un spike acotado y se revisa si cumple criterios | ADR-0002 |
| Migración desde email | Por capas: importador local, invitaciones, puente SMTP, asistente | ADR-0004, `MIGRATION.md` |
| Desconocidos en la app oficial | Solicitud de contacto breve a Cuarentena con PoW y límites | ADR-0003 |
| Repositorio | `https://github.com/FernandoFGF/selo` | — |

---

## 2. Alcance: qué es y qué no es (MVP)

| Es (MVP) | No es (MVP) |
| --- | --- |
| Protocolo SELO documentado y versionado | Un cliente SMTP/IMAP con filtros antispam |
| Identidad raíz + alias independientes con claves propias | Una red anónima: el relay ve la IP y metadatos mínimos |
| 4 espacios: Personal, Documentos, Comercial, Cuarentena | Un sustituto completo del correo clásico desde el día 1 |
| Permisos firmados por propósito, con cupo, caducidad y revocación | Pagos, monedero, criptomonedas en la app oficial |
| Solicitudes de contacto a Cuarentena con PoW (sin dinero) | Chat en tiempo real, calendario, grupos grandes |
| App de escritorio visual (macOS, Linux, Windows) | Apps móviles (fase posterior) |
| Relay de referencia auto-hospedable | Federación multi-relay completa (fase 7) |
| E2EE (HPKE + XChaCha20-Poly1305) hacia los dispositivos | Secreto perfecto hacia adelante en MVP (documentado) |
| Migración: importador local + invitaciones + puente SMTP + asistente | Leer buzones en la nube desde el relay |

**Casos de uso que el MVP debe resolver bien:**

1. Dos personas crean identidad, se intercambian permiso y conversan en **Personal**.
2. Un usuario da a una marca dos permisos (compras → Documentos; ofertas → Comercial) con
   cupos y caducidades independientes; revocar uno no afecta al otro.
3. Un desconocido envía una solicitud de contacto (PoW) que llega a **Cuarentena**; el
   usuario la acepta (crea permiso gratuito) o la bloquea.
4. El usuario ve en todo momento qué permisos ha emitido, a quién, con qué uso y caducidad,
   y puede revocarlos.
5. El usuario conecta su buzón clásico y lo ve clasificado en la app sin perder nada.

---

## 3. Principios e invariantes

1. **La semilla raíz nunca sale del dispositivo** ni se envía a relays o terceros; solo
   viaja cifrada en el kit de recuperación del usuario.
2. **Cada alias tiene su propio material de clave** y su propio espacio lógico.
3. **El relay nunca ve contenido en claro.** Solo metadatos mínimos (alias destino, fecha,
   tamaño, categoría, permiso, procedencia, IP).
4. **Las garantías de privacidad se aplican también en el cliente:** revocación, bloqueo y
   clasificación se comprueban localmente.
5. **Un permiso no es bearer:** va ligado a la clave del remitente (o a su dominio
   verificado por DNS), que firma cada envío.
6. **Nada de criptografía propia:** Ed25519, X25519, HPKE (RFC 9180), XChaCha20-Poly1305,
   HKDF-SHA512, dCBOR, BIP39, Argon2id, mediante crates estándar.
7. **El usuario no ve claves, tokens ni transacciones:** ve alias, permisos, espacios y
   tasa de entrada solo si instala una extensión de pago.
8. **El correo clásico entra siempre en Cuarentena** salvo lista blanca explícita delegada
   a un puente de confianza, y siempre se marca "vía puente".
9. **La app oficial no toca dinero.** Los pagos son una extensión opcional del protocolo.
10. **Exportable y auto-hospedable por diseño.**

---

## 4. Producto: espacios, alias, permisos y cuarentena

### 4.1 Los cuatro espacios

| Espacio | Contenido | Notificación |
| --- | --- | --- |
| **Personal** | Contactos y remitentes con permiso `personal` | Push inmediata (opcional) |
| **Documentos** | Facturas, recibos, billetes y justificantes de remitentes con permiso `documents` | Silenciosa / resumen diario |
| **Comercial** | Publicidad y newsletters con permiso `commercial` | Digest periódico, nunca push |
| **Cuarentena** | Solicitudes de contacto, permisos caducados/revocados, correo clásico importado o vía puente | Ninguna; contador agregado |

- El espacio lo determina la **categoría del permiso verificado**; el remitente no elige.
- El usuario puede reclasificar localmente y crear reglas por remitente.
- **Aceptar** una solicitud en Cuarentena crea un permiso gratuito con la categoría que
  elija el usuario. **Bloquear** añade a blocklist y revoca permisos existentes.

### 4.2 Alias

- Dirección opaca `<alias-id>@<dominio-del-relay>` (sin datos personales) + etiqueta local.
- Un alias por relación por defecto; se puede desactivar o rotar sin afectar a los demás.
- Cada alias tiene su propia política: dispositivos activos, categorías aceptadas, modo de
  admisión (`grants_only`, `contact_requests` por defecto, o `extension`), límites.

### 4.3 Permisos (una marca, varios permisos)

Ejemplo con RS Components:

| Permiso | Alias | Categoría | Cupo | Caducidad |
| --- | --- | --- | --- | --- |
| RS · compras | `rs-compras@...` | Documentos | 100 mensajes / 90 días | 1 año |
| RS · ofertas | `rs-ofertas@...` | Comercial | 24 mensajes / año | 6 meses |
| RS · incidencias | `rs-soporte@...` | Personal | 30 mensajes / 30 días | 90 días |

- La app ofrece "Crear permiso": elegir contacto o marca (clave o dominio con attestation
  DNS `_selo.<dominio>`), propósito, categoría, cupo y caducidad.
- **Revocar** es inmediato en el relay y en los dispositivos. La app avisa 14 días antes de
  caducar para renovar (nuevo permiso + revocación del viejo).
- **"¿Quién tiene permisos míos?"** lista local cifrada de permisos emitidos + uso según el
  relay.

### 4.4 Cuarentena y solicitudes de contacto (sin pagos)

1. Un desconocido pide un reto PoW al relay del alias.
2. Resuelve el reto y envía una solicitud breve (sin adjuntos, tamaño limitado).
3. El relay la acepta en **Cuarentena** (sin notificación).
4. El usuario la ve con el remitente declarado (no verificado), el asunto y un extracto.
5. Aceptar → permiso gratuito (si el remitente es SELO nativo); Bloquear → blocklist;
   Reportar → señal de abuso.

### 4.5 UX: lo que el usuario ve y lo que no

- **Ve:** alias con etiquetas, permisos con marcas, espacios, cuarentena, uso y caducidad.
- **No ve:** claves privadas, semillas (salvo el kit de recuperación en onboarding), tokens
  ni conceptos criptográficos. La UI habla de "permisos", "solicitudes" y "tu kit de
  recuperación".
- **Pagos:** si un alias usa una extensión de pago (instalada aparte), la app oficial
  muestra "este alias requiere una extensión que no está instalada".

---

## 5. Identidad, permisos y arquitectura (resumen)

El diseño completo está en [`ARCHITECTURE.md`](./ARCHITECTURE.md). En una página:

- **Semilla raíz** (256 bits, BIP39 de 24 palabras) protegida por passkey/keystore + factor
  local. Clave raíz Ed25519 certifica dispositivos. Claves de alias derivadas con
  `HKDF-SHA512(seed, "selo/alias/v1" || AliasId)`.
- **Permisos (`Grant`)**: objeto firmado por el alias con `grantee` (clave, dominio
  attestado por DNS o puente), categoría, cupo, vigencia y etiqueta. No es bearer: el
  remitente firma cada petición (RFC 9421).
- **Sobre (`Envelope`)**: cabecera clara mínima + contenido cifrado con XChaCha20-Poly1305;
  clave de contenido envuelta con HPKE para los dispositivos del destinatario.
- **Relay (`selod`)**: API HTTPS firmada, Postgres + S3/MinIO, admisión, cuotas,
  revocaciones, eventos; sin acceso al contenido; sin pagos.
- **App de escritorio**: Tauri 2 + Rust (`selo-client`) + React/TypeScript; SQLite cifrado
  (SQLCipher); keystore del SO; importador local en fase de migración.
- **Extensiones de admisión**: trait `AdmissionProvider`; `selo.ext.postage/v1` en RFC
  aparte, implementado por clientes/relays externos.

---

## 6. Lenguaje: Rust + Tauri 2, con evaluación de Blood

- El usuario prefiere **Blood** si es viable. Estado actual de Blood (dic 2026): pre-alpha
  sin compatibilidad hacia atrás antes de 1.0, criptografía y TLS **sin auditar**, UI
  nativa en macOS/Linux/navegador con Windows experimental, ecosistema joven.
- Por eso el núcleo, el relay y la app se construyen en **Rust + Tauri 2** (macOS, Linux y
  Windows desde el primer prototipo).
- **Blood no se descarta:** spike acotado de 1 semana al inicio para evaluar un uso
  periférico (UI o herramienta) y revisión formal si Blood cumple los criterios del
  ADR-0002 (estabilidad 1.0, UI nativa en Windows, cripto auditada o interoperabilidad
  segura, comunidad).

---

## 7. Migración desde email (resumen)

Detalle en [`MIGRATION.md`](./MIGRATION.md). Cuatro piezas y cinco niveles de usuario:

- **Piezas:** importador local del buzón clásico (IMAP/OAuth/mbox, solo lectura en el
  dispositivo), invitaciones con enlace de un solo uso, puente SMTP `selo-bridge`
  (entrada a Cuarentena por defecto; lista blanca delegada; salida SMTP opcional) y
  asistente de migración.
- **Niveles:** 0) solo SELO → 1) SELO + importador → 2) alias para lo nuevo + invitaciones
  → 3) puente con la dirección antigua → 4) apagar el correo clásico.
- **Regla de oro:** legacy ⇒ Cuarentena; solo un permiso delegado explícito del usuario al
  puente (con SPF/DKIM/DMARC) permite llevarlo a otros espacios, siempre con insignia
  "vía puente".

---

## 8. Open source y gobernanza

- **Licencia:** Apache-2.0 (licencia del repositorio). Se puede revisar una licencia
  copyleft solo para el relay antes de aceptar contribuciones externas; cualquier cambio
  se registra como ADR.
- **Proceso:** `main` protegida, PRs revisados, commits firmados (DCO), RFCs en
  `docs/rfcs/` y `docs/spec/` para el protocolo, ADRs en `docs/adr/`.
- **Documentos de comunidad** a crear en fase 0: `CONTRIBUTING.md`,
  `CODE_OF_CONDUCT.md`, `SECURITY.md`, `GOVERNANCE.md`.
- **Neutralidad:** sin dependencia de un relay, monedero o proveedor concreto; suite de
  conformidad pública.
- **Financiación:** subvenciones open source (NLnet/NGI Zero, Sovereign Tech Fund, Open
  Technology Fund), donaciones y, más adelante, relay gestionado o soporte a marcas.

---

## 9. Equipo, costes y sostenibilidad

- **Equipo mínimo:** 1 persona full-stack Rust/Tauri con apoyo puntual de diseño UX y
  asesoría legal. **Equipo cómodo:** 2 desarrolladores (núcleo/relay + app/UX) + 1 persona
  de producto/comunidad a tiempo parcial.
- **Costes externos orientativos (hasta alpha):** auditoría de protocolo/cripto 15–40 k€;
  pentest de relay y app 8–20 k€; diseño de marca/UX 3–10 k€; infraestructura 50–200 €/mes.
- **Sostenibilidad:** código abierto; ingresos por relay gestionado (suscripción por
  almacenamiento), soporte a marcas y subvenciones. Sin publicidad ni venta de datos.

---

## 10. Métricas de éxito

- **Técnicas:** cobertura del núcleo > 90 %, cero hallazgos críticos/altos abiertos tras
  auditoría, latencia p95 de entrega < 2 s, revocación efectiva en relay < 1 s, arranque de
  la app < 2 s, binarios razonables.
- **Producto:** tiempo desde descarga hasta primer mensaje < 5 min; % de mensajes
  clasificados correctamente sin intervención; % de solicitudes de cuarentena aceptadas;
  permisos activos por usuario; usuarios que revocan al menos un permiso.
- **Migración:** % de correo del usuario que llega por SELO frente a legacy; remitentes
  frecuentes migrados; usuarios que alcanzan nivel 3 y nivel 4.
- **Ecosistema:** relays independientes, contribuidores externos, implementaciones conformes.

---

## 11. Riesgos principales

| Riesgo | Prob. | Impacto | Mitigación |
| --- | --- | --- | --- |
| Efecto red / nadie más habla SELO | Alta | Alto | Empezar por valor propio (alias, facturas, permisos), importador local y puente SMTP para coexistir con email, API fácil para marcas |
| Complejidad UX (claves, permisos) | Alta | Alto | Passkey/keystore, kit de recuperación guiado, conceptos "permiso" y "espacio", pruebas con usuarios desde el prototipo visual |
| Spam por solicitudes de contacto | Media | Medio | Cuarentena sin notificación, PoW, tamaño mínimo, límites de tasa, bloqueo y reporte; modo `grants_only` por alias |
| Spam o suplantación vía puente legacy | Media | Alto | Cuarentena por defecto, SPF/DKIM/DMARC, lista blanca explícita, insignia "vía puente", rate limits |
| Vulnerabilidad cripto o de protocolo | Media | Crítico | Crates estándar, vectores, fuzzing, auditoría externa, bug bounty, agilidad cripto |
| Pérdida de claves / dispositivo robado | Media | Alto | Kit de recuperación, certificados de dispositivo revocables, rotación de alias |
| Metadatos en el relay | Media | Medio | Minimización, TTL, sin logs de contenido, auto-hospedaje, provisioning ciega en roadmap |
| Suplantación de marcas / phishing | Media | Alto | Attestation DNS, UI de dominio verificado, render aislado, señales claras |
| Sostenibilidad del proyecto | Media | Medio | Subvenciones, relay gestionado, gobernanza abierta |
| Dependencia de un lenguaje inmaduro (Blood) | — | — | Núcleo en Rust; Blood solo tras cumplir criterios del ADR-0002 |

---

## 12. Decisiones abiertas

1. **Licencia definitiva:** el repo tiene Apache-2.0; ¿se queda así o quieres copyleft
   (AGPL-3.0) para `selod`/app antes de aceptar contribuciones externas?
2. **Relay público alpha:** ¿lo alojamos nosotros (dominio, VPS) o alpha solo
   auto-hospedada con Docker?
3. **Dedicación y equipo:** ¿cuántas horas/semana y cuántas personas? Ajusta el calendario.
4. **Público inicial e idiomas:** ¿usuarios de privacidad, desarrolladores, España/EU?
   ¿UI en ES/EN desde el primer prototipo?
5. **Spike de Blood:** ¿lo hacemos ya (1 semana, fase 0) o lo posponemos a después del
   prototipo visual?
6. **Prototipo visual:** ¿prefieres React (propuesto) o Svelte para la UI?
7. **Puerta SMTP pública:** ¿servimos un dominio gateway propio (direcciones por
   servicio para cualquier usuario) o solo BYOD con MX propio? ¿Rechazo `550` o
   descarte silencioso por defecto al revocar un nombre gateway? (Notas en
   [`NOTAS-REVISION-EXTERNA.md`](./NOTAS-REVISION-EXTERNA.md).)

---

## 13. Próximos pasos inmediatos (semana 1)

- [ ] Responder las decisiones abiertas de §12 (al menos 2, 3 y 5).
- [ ] Publicar el repositorio en GitHub (`FernandoFGF/selo`) con el commit inicial.
- [ ] Añadir documentos de comunidad (`CONTRIBUTING.md`, `SECURITY.md`, `CODE_OF_CONDUCT.md`).
- [ ] Spike Blood (1 semana) y anexo al ADR-0002.
- [ ] Scaffold del prototipo visual Tauri 2 + React con las pantallas y datos simulados
      (4 espacios, permisos, alias, cuarentena).
- [ ] Redactar `docs/spec/RFC-0001..0004` (identidad/alias, permiso/revocación, sobre/HPKE,
      API del relay y admisión).
- [ ] Crear workspace Rust (`selo-core`, `selo-proto`, `selo-relay`, `selo-client`,
      `selo-cli`) con CI y primeros vectores de prueba de `Grant`.
