# SELO — Migración gradual desde el correo clásico

> Versión 0.1 · Diciembre 2026 · Documento vivo
>
> Cómo pasar del correo tradicional a SELO sin dar el salto de golpe. Decisiones asociadas:
> ADR-0004 (migración por capas). Arquitectura técnica: [`ARCHITECTURE.md`](./ARCHITECTURE.md)
> §8.

---

## 1. Principios

1. **Coexistencia, no big-bang.** El usuario decide cuándo y cuánto migra. Puede quedarse
   en cualquier nivel indefinidamente.
2. **El correo clásico no es de confianza.** No puede firmar permisos, resolver PoW ni
   pagar. Por defecto, todo lo que llega por SMTP entra en **Cuarentena** con la marca
   "correo clásico".
3. **La puerta la controla el usuario.** Solo un permiso delegado explícito a un puente de
   confianza (con lista blanca de remitentes) puede llevar correo clásico a Personal,
   Documentos o Comercial; la UI lo etiqueta siempre como "vía puente".
4. **El importador es local.** Leer el buzón antiguo ocurre en el dispositivo del usuario;
   las credenciales nunca pasan por el relay SELO.
5. **Nada se reenvía sin permiso.** No se configura un reenvío automático del buzón clásico
   a SELO sin que el usuario lo active; y aun activado, entra en Cuarentena.
6. **La retirada del correo clásico la decide el usuario**, guiada por el asistente de
   migración.

---

## 2. Las cuatro piezas

| Pieza | Nombre | Dónde | Fase |
| --- | --- | --- | --- |
| 1 | **Importador local** de buzón clásico | App de escritorio (Rust) | 6A |
| 2 | **Invitaciones** | App + servicio de enlace de un solo uso | 6A |
| 3 | **Puente SMTP** (`selo-bridge`) | Binario Rust aparte + MX | 6B |
| 4 | **Asistente de migración** | App de escritorio | 6C |

### 2.1 Importador local

- **Fuentes:** IMAP genérico con contraseña de aplicación, Gmail (OAuth), Microsoft 365 /
  Outlook (OAuth), archivos `mbox` y `.eml`.
- **Permisos:** solo lectura por defecto; envío con la cuenta clásica (SMTP) es una opción
  explícita del usuario ("enviar desde mi correo de siempre").
- **Credenciales:** en el keystore del sistema; tokens OAuth con ámbito mínimo; nunca en
  logs ni en el relay SELO.
- **Sincronización:** local-first; descarga y almacena en el almacén cifrado del cliente.
  No sube nada al relay.
- **Clasificación automática de lo importado:**
  - Remitentes en contactos → **Personal** con marca "correo clásico".
  - Patrones de facturas/recibos/billetes (remitente, asunto, adjuntos PDF/XML) →
    **Documentos** con marca "correo clásico".
  - Newsletters y publicidad detectadas o con reglas del usuario → **Comercial** con marca
    "correo clásico".
  - Resto → **Cuarentena** (sección "Correo clásico").
- **Seguridad:** HTML saneado y renderizado aislado (igual que los mensajes nativos);
  imágenes remotas bloqueadas por defecto; enlaces con destino visible; adjuntos en visor
  aislado.

### 2.2 Invitaciones

- Desde la app: "Invitar a SELO" a un contacto clásico. Se envía un correo con un enlace
  de un solo uso (caducidad 14 días) que:
  - lleva a una página web donde el contacto puede ver el mensaje (previa verificación por
    código enviado a su correo) y, si quiere, crear su identidad SELO;
  - o abre la app si ya la tiene (`selo://invite/<token>`).
- El token es aleatorio (≥ 128 bits), de un solo uso, y no contiene datos personales. El
  servicio que aloja el enlace no guarda el contenido del mensaje más allá del TTL.
- **Anti-abuso:** límite de invitaciones por usuario/día; el destinatario puede reportar.

### 2.3 Puente SMTP (`selo-bridge`)

Binario Rust separado de `selod` (puede desplegarse en la misma máquina o en otra).

#### Entrada (correo clásico → SELO)

1. El dominio del puente (p. ej. `bridge.example` o `buzon.midominio.com`) tiene registro
   MX apuntando a `selo-bridge`.
2. Recepción SMTP con validación estricta: TLS, tamaño máximo, SPF, DKIM y DMARC; el
   resultado se adjunta al mensaje como metadatos (`auth_results`).
3. Conversión a sobre SELO:
   - remitente del sobre: el dominio del puente, con clave de envío publicada en
     `_selo.<dominio-del-puente>`;
   - `clear_header.provenance = { kind: "legacy_bridge", bridge_domain, legacy_from_hash, auth_results, signature }`;
   - contenido cifrado para los dispositivos del destinatario (claves tomadas de su
     `AliasPolicy`) e incluye `legacy.from` (dirección clásica) y cabeceras relevantes;
   - el correo original completo (RFC 822: cabeceras + MIME + adjuntos) se conserva
     como blob cifrado verificable (`original.eml`) junto a los campos parseados, para
     auditoría y exportación. El servidor SMTP ve el mensaje en claro al ingerirlo
     (no hay cifrado extremo a extremo desde remitentes clásicos); el almacenamiento
     posterior queda cifrado con las claves del destinatario.
4. **Admisión:**
   - **Por defecto:** Cuarentena.
   - **Lista blanca del usuario:** si existe un `Grant` con `grantee.kind = "bridge"` y
     `constraints.delegation.legacy_senders` que coincide con el remitente clásico (y el
     mensaje supera SPF/DKIM/DMARC), el puente puede entregarlo directamente en la categoría
     del permiso. La UI muestra siempre "vía puente".
   - **Ventana de respuesta:** si el usuario SELO inició una conversación hacia una
     dirección clásica a través del puente, las respuestas de esa dirección con el mismo
     `In-Reply-To`/asunto normalizado se admiten en la categoría de la conversación durante
     una ventana acotada (p. ej. 14 días), sin necesidad de lista blanca.
   - **Nunca** se puede saltar el modo `grants_only` del alias sin lista blanca/ventana.

#### Direcciones gateway por servicio y revocación SMTP

Además del `alias-id` criptográfico (26 caracteres base32 aleatorios,
RFC-0001), el puente puede publicar **nombres gateway** legibles por servicio
(`amazon.x7k2@<dominio-puente>`, `renfe.m9p4@…`) asociados a un alias y a un
permiso/espacio por defecto. Son adaptadores externos, no identidades
nuevas: registrarse en cualquier web con esa dirección entrega correo
clásico normal que el puente clasifica en el espacio del permiso (o en
Cuarentena), sin que el emisor necesite saber qué es SELO. El sufijo
aleatorio hace la dirección difícil de adivinar; la autorización real sigue
siendo el permiso + la autenticación del remitente (SPF/DKIM/DMARC).

Revocar un nombre gateway detiene la recepción SMTP de inmediato, con dos
comportamientos configurables por nombre:

- **Rechazo** (`550 5.7.1`): señalas al emisor que la dirección ya no opera
  (útil para limpiar listas del emisor).
- **Descarte silencioso**: aceptas y descartas sin entregar (útil contra
  abuso; no genera rebotes).

Dos niveles de servicio, sin prometer al correo clásico propiedades que no
tiene: el **básico** (compatible con cualquier emisor) revoca direcciones,
bloquea remitentes y clasifica; el **avanzado** (emisor SELO nativo) añade
permisos criptográficos por finalidad y políticas negociadas. Si un mismo
remitente mezcla facturas y publicidad, el nivel básico no puede separar
finalidades solo por SMTP: aplican reglas locales y clasificación del
cliente, y la separación por permiso llega cuando el emisor usa SELO.

Creación asistida (extensión de navegador, fase posterior): al registrarse
en un servicio, la extensión genera el nombre gateway y su permiso con el
espacio elegido y rellena el formulario; revocar es un gesto en SELO, sin
perseguir enlaces de baja en cada correo.

#### Salida (SELO → correo clásico)

1. Un usuario SELO escribe a `destino@dominio-clasico`; su app detecta que no es una
   dirección SELO y envía el sobre a su puente de salida (o al relay, que lo deriva).
2. El puente descifra lo mínimo necesario para reenviar por SMTP (remitente: una dirección
   de puente opaca asociada al alias, p. ej. `k7f3...@bridge.example`), aplica firma
   DKIM/SPF del dominio del puente y añade un pie opcional "Responder con SELO".
3. Las respuestas vuelven por SMTP al puente → entrada → Cuarentena o ventana de respuesta.
4. Límites: el puente no reenvía a listas de correo masivas; rate limit por alias; el
   usuario puede desactivar la salida clásica en ajustes.

#### Compromiso y confianza

- El puente no conoce la semilla raíz ni puede firmar permisos en nombre del usuario.
- Si el puente se compromete, el atacante puede inyectar correo clásico; el daño queda
  acotado por la Cuarentena y por la lista blanca (que el usuario revoca en la app).
- El operador del puente debe ser quien el usuario elija (auto-hospedado, comunitario o del
  proyecto); la política del alias lo indica.

### 2.4 Asistente de migración

- **Panel de progreso:** % de correo que llega por SELO frente a legacy; remitentes
  frecuentes que aún no hablan SELO; dependencia del buzón antiguo.
- **Análisis del buzón importado:** lista de remitentes frecuentes, propone alias y
  categoría (p. ej. "Banco → alias banco, Documentos, permiso 24/año") y crea permisos con
  un clic.
- **Invitaciones asistidas:** invita a los contactos personales que aún usan correo clásico.
- **Lista de servicios para migrar:** el usuario marca los servicios donde ha cambiado su
  dirección a un alias SELO; la app recuerda cuáles faltan.
- **Aviso de nueva dirección:** opcional, respuesta automática desde el buzón antiguo
  (si el usuario la activa) explicando su nueva dirección SELO.
- **Sugerencia de apagado:** cuando X % del tráfico relevante entra por SELO y no quedan
  servicios pendientes, sugiere desactivar el reenvío/puente clásico. Nunca lo hace solo.

---

## 3. Niveles de migración del usuario

| Nivel | Nombre | Qué hace el usuario | Cómo se revierte |
| --- | --- | --- | --- |
| 0 | **Solo SELO** | Crea identidad y alias; usa SELO con contactos que ya lo tienen | Cerrar cuenta |
| 1 | **SELO + importador** | Conecta su buzón clásico en solo lectura; ve todo en la app con marcas "correo clásico" | Desconectar el buzón |
| 2 | **Alias para lo nuevo** | Da alias SELO a nuevas marcas/servicios; invita contactos; opcionalmente empieza a crear permisos | Volver a dar la dirección antigua |
| 3 | **Puente con la dirección antigua** | MX de su dominio o dirección de puente → `selo-bridge`; correo clásico → Cuarentena (o lista blanca); salida clásica opcional | Retirar MX / desactivar puente |
| 4 | **Apagar el correo clásico** | Cuando ya casi todo llega por SELO: desactiva el puente, deja respuesta "he migrado", conserva exportación | Mantener el nivel 3 |

Ruta recomendada: 0 → 1 (día 1) → 2 (primera semana) → 3 (cuando haya días con
suficiente tráfico SELO) → 4 (cuando el panel lo indique y el usuario quiera).

---

## 4. Migración de un dominio propio

1. **Subdominio SELO primero (opcional):** `alias@selo.midominio.com` con MX → puente y
   `/.well-known/selo` → relay. Permite probar sin tocar el correo principal.
2. **Direcciones de puente para servicios:** `servicio@midominio.com` → MX al puente; el
   usuario crea alias/permisos para ese servicio. Si el servicio migra a SELO nativo, el
   mismo alias pasa a entregarse directamente en el relay (cambio de MX por alias o
   política).
3. **Cambio de MX gradual:** bajar el TTL del MX a 300 s, cambiar el registro, observar
   rebotes/logs del puente; volver atrás es restaurar el MX anterior.
4. **Coexistencia:** el buzón clásico sigue recibiendo lo que no se migre; el importador
   local lo sigue mostrando en la app.
5. **SPF/DKIM/DMARC** del dominio se mantienen para el puente; el relay SELO no envía
   correo clásico salvo a través del puente.

---

## 5. Migración del lado de las marcas (envío)

- **Ahora (sin cambios):** la marca sigue enviando por SMTP a la dirección clásica o a la
  dirección de puente del usuario → Cuarentena / lista blanca.
- **SELO nativo (fase 7+):** la marca verifica su dominio (`_selo.<dominio>` + perfil),
  integra la API de envío (`POST /v1/messages` firmado con su clave de dominio) y adjunta
  el `grant_id` que el usuario le haya emitido. Puede pedir permiso al usuario (solicitud
  de permiso) y respetar categorías y cupos.
- **Puente para marcas:** un proveedor puede ofrecer un "gateway SELO" que traduzca sus
  envíos SMTP actuales a sobre SELO firmados, sin que la marca cambie su plataforma.

---

## 6. Qué NO hace SELO en la migración

- No configura reenvíos automáticos del buzón clásico a Personal.
- No lee buzones en la nube desde el relay.
- No acepta correo clásico directo en Personal/Documentos/Comercial sin lista blanca
  explícita del usuario.
- No vende ni comparte los datos del importador (no salen del dispositivo).
- No promete que el 100 % de remitentes migrarán: por eso el puente y la Cuarentena pueden
  quedar activos indefinidamente.

---

## 7. Riesgos específicos y mitigaciones

| Riesgo | Mitigación |
| --- | --- |
| Spam clásico inundando la Cuarentena | Límites de tamaño/tasa en puente, SPF/DKIM/DMARC, challenge-response opcional, resumen en vez de lista infinita, TTL de cuarentena |
| Suplantación de remitente clásico en la lista blanca | La lista blanca se evalúa junto con SPF/DKIM/DMARC; el usuario ve "vía puente" y puede revocar; coincidencia exacta de dirección/dominio |
| Compromiso del puente | El puente no tiene la semilla; el daño se limita a inyectar en Cuarentena/lista blanca; revocación de permiso delegado; puente auto-hospedable |
| Credenciales del importador | Se guardan solo en keystore local; ámbito mínimo; nunca se envían al relay |
| HTML malicioso en correo importado | Render aislado, sin JS ni recursos remotos, enlaces visibles |
| Rebotes o pérdida de correo al cambiar MX | TTL bajo, fase de observación, vuelta atrás documentada, no borrar el buzón antiguo hasta el nivel 4 |
| Confusión del usuario ("¿esto es spam o clásico?") | Insignias claras: "SELO", "Vía puente", "Correo clásico"; panel de migración |

---

## 8. Entregables de la fase de migración (fase 6 del roadmap)

- [ ] **6A — Importador local + invitaciones:** conectores IMAP/OAuth/mbox, clasificación,
      badges, render seguro, enlaces de invitación.
- [ ] **6B — Puente SMTP:** recepción con SPF/DKIM/DMARC, conversión a sobre SELO,
      Cuarentena por defecto, lista blanca delegada, ventana de respuesta, salida SMTP,
      rate limits, guía de despliegue y registro MX.
- [ ] **6C — Asistente de migración:** panel de progreso, análisis de remitentes, propuesta
      de alias/permisos, checklist de servicios, aviso de nueva dirección, sugerencia de
      apagado.
- [ ] Pruebas de extremo a extremo con Gmail/Outlook/IMAP genérico y un dominio de prueba
      con Postfix → `selo-bridge` → `selod` → app.
