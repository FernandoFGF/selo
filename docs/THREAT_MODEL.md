# SELO — Modelo de amenazas (v0.2)

> Documento vivo. Acompaña a [`PLAN.md`](./PLAN.md) y [`ARCHITECTURE.md`](./ARCHITECTURE.md).
> Debe revisarse en cada fase y antes de cualquier auditoría o beta pública.

## 1. Activos a proteger

| Activo | Por qué importa |
| --- | --- |
| Semilla raíz e identidad | Su compromiso permite hacerse pasar por el usuario y descifrar todo. |
| Claves de alias | Permiten firmar permisos, revocar y descifrar mensajes de ese alias. |
| Contenido de mensajes | Comunicaciones privadas, documentos, facturas, datos personales. |
| Metadatos | Alias, relaciones, horarios, volúmenes; revelan grafo social. |
| Lista de permisos y contactos | Define quién puede escribir y en qué condiciones. |
| Buzón clásico importado y credenciales | Correo histórico y acceso a la cuenta antigua del usuario. |
| Disponibilidad del relay y del puente | Pérdida de mensajes o denegación de servicio. |
| Reputación e identidad de marca | Suplantación en perjuicio del usuario. |

## 2. Fronteras de confianza

- **Dispositivo del usuario** (confiable si no está comprometido): semilla, claves,
  descifrado, importador local, aplicación de reglas.
- **Relay del alias (`selod`)** (semiconfiable, "honest-but-curious"): ve metadatos,
  almacena cifrado, hace cumplir permisos, cuotas y admisión. Puede mentir, caerse o ser
  coaccionado.
- **Puente SMTP (`selo-bridge`)** (confianza delegada limitada): recibe y envía correo
  clásico, inyecta sobres con procedencia `legacy_bridge`. No tiene la semilla ni puede
  firmar permisos.
- **Relay remitente / relays intermedios** (no confiables): no deben poder leer contenido
  ni falsificar permisos.
- **Marcas / remitentes** (no confiables a priori): pueden filtrar datos, abusar de permisos
  o ser comprometidas.
- **Red y DNS** (no confiables): pueden observar tráfico y manipular resoluciones.
- **Extensiones de admisión (p. ej. postage)** (fuera del núcleo): confianza y riesgos
  propios, documentados con cada extensión.

## 3. Adversarios

| Adversario | Objetivo | Capacidad |
| --- | --- | --- |
| Spammer masivo | Entregar publicidad/phishing | Muchas identidades, bajo coste por mensaje |
| Botnet | Spam y abuso de cuotas/PoW | Miles de IPs y CPUs, sin identidad |
| Remitente malicioso individual | Acosar, estafar, phishing | Puede resolver PoW y crear identidades |
| Marca comprometida o deshonesta | Abusar del permiso concedido | Posee su clave y el permiso |
| Relay malicioso o curioso | Leer metadatos, censurar, ignorar revocaciones | Controla el servidor del alias |
| Operador del puente malicioso o comprometido | Inyectar correo clásico, leer lo que pasa por el puente | Controla `selo-bridge` |
| Atacante con acceso al dispositivo | Robar identidad, mensajes y credenciales del importador | Acceso físico o malware local |
| Atacante de red / DNS | Interceptar, bloquear o redirigir tráfico | Control de red o de resolución DNS |
| Insider / supply chain | Introducir código malicioso | Acceso al repo, dependencias o infraestructura |

## 4. Amenazas y mitigaciones

### T1. Spam a través de permisos filtrados o robados

- **Escenario:** una marca vende o filtra sus permisos; un atacante los usa para enviar.
- **Mitigación:** el permiso va ligado a la clave del `grantee` (no es bearer); cupo y tasa
  por permiso; caducidad corta renovable; revocación inmediata; filtrado local en el
  cliente; detección de uso anómalo por el relay.
- **Residual:** si la clave de la marca se compromete, el atacante puede enviar hasta el
  cupo. Se mitiga con cupos bajos, reportes y revocación rápida. Revocar impide entregas
  futuras: no borra copias que terceros ya hayan descargado.

### T2. Spam mediante solicitudes de contacto

- **Escenario:** un desconocido (o botnet) inunda la Cuarentena con solicitudes de contacto.
- **Mitigación:** modo `grants_only` disponible por alias; por defecto `contact_requests`
  con PoW, tamaño máximo pequeño, sin adjuntos, límites de tasa por IP/prefijo, cuarentena
  sin notificaciones, contador agregado, bloqueo y reporte, TTL de cuarentena.
- **Residual:** el spam puede ocupar espacio en Cuarentena; el usuario puede cambiar el
  alias a `grants_only` o rotarlo. Una extensión de postage (opcional, fuera de la app
  oficial) puede añadir coste monetario.

### T3. Correlación de identidad por alias

- **Escenario:** el relay o una marca deducen que varios alias pertenecen al mismo usuario.
- **Mitigación:** alias aleatorios sin datos personales; claves derivadas por alias; no
  compartir identificadores comunes en peticiones; auto-hospedaje; un alias por relación.
- **Residual MVP:** el relay puede agrupar alias de la misma cuenta/suscripción. Roadmap:
  provisioning por alias con crédito ciego (Privacy Pass) y relay de salida.

### T4. Metadatos en el relay

- **Escenario:** el relay (o quien lo comprometa) guarda durante años quién escribe a
  quién, cuándo y cuánto.
- **Mitigación:** minimización de cabeceras; sin asunto ni remitente en claro; logs sin
  contenido; TTL y borrado tras entrega; padding por tamaños; documentación clara; opción
  de relay propio.
- **Residual:** el relay autoritativo siempre ve alias destino, tamaño, fecha, categoría,
  permiso y procedencia. No se promete anonimato frente a él en MVP.

### T5. Relay malicioso o censura

- **Escenario:** el relay ignora revocaciones, entrega spam, borra mensajes o deniega el
  servicio.
- **Mitigación:** el cliente aplica reglas localmente (revocación, permisos, bloqueos);
  exportación local; posibilidad de migrar de relay; reputación de relays.
- **Residual:** un relay puede negarse a entregar. La federación y la portabilidad reducen
  el impacto.

### T6. Suplantación de marca y phishing

- **Escenario:** un atacante se hace pasar por el banco o por una tienda.
- **Mitigación:** attestation DNS de la clave de envío; la UI solo muestra "dominio
  verificado" si la cadena completa valida; desconocidos siempre marcados como no
  verificados; render aislado sin JS ni recursos remotos; enlaces con destino visible;
  cuarentena como primera barrera.

### T6 bis. Compromiso de clave de dispositivo y mensajes históricos

- **Escenario:** se compromete la clave X25519 de un dispositivo; el atacante
  descifra sobres retenidos que iban envueltos para ese dispositivo, o intenta
  emparejar un dispositivo falso.
- **Mitigación:** revocación del dispositivo (fuera de la `AliasPolicy`) y
  rotación de claves; retención corta en el relay (borrado tras entrega o TTL)
  para minimizar copias; el emparejamiento exige aprobación de un dispositivo
  existente o de la raíz, y la política avanza por serial monótono firmado.
- **Residual (explícito):** SELO v1 **no** ofrece forward secrecy ni seguridad
  post-compromiso: los wraps HPKE van a claves de dispositivo de larga
  duración. No se afirmarán estas propiedades hasta demostrarlas (p. ej. con
  MLS); los dispositivos desconectados durante meses reciben la política y el
  estado al reconectar, con seriales que impiden retrocesos silenciosos.

### T7. Robo o pérdida de dispositivo

- **Escenario:** alguien accede al portátil o extrae datos del disco.
- **Mitigación:** semilla protegida por keystore/passkey + factor local; almacén local
  cifrado (SQLCipher); certificados de dispositivo revocables; kit de recuperación; rotación
  de alias si el compromiso es grave.
- **Residual:** con el dispositivo desbloqueado y la app abierta, el atacante actúa como el
  usuario. Bloqueo automático y re-autenticación para acciones sensibles.

### T8. Pérdida del kit de recuperación

- **Escenario:** el usuario pierde todos los dispositivos y la frase de recuperación.
- **Mitigación:** onboarding que obliga a verificar el kit; recordatorios; advertencias
  contra fotografiar las palabras y subirlas a nubes/sincronizaciones; prueba guiada de
  restauración; opción futura de recuperación social (Shamir entre contactos/dispositivos)
  y de transferencia entre dispositivos con backup cifrado — líneas a estudiar, no
  prometidas. Sin kit no hay recuperación: debe quedar claro en la UI.

### T9. Abuso de recursos del relay (DoS)

- **Escenario:** inundación de peticiones, sobres gigantes, blobs sin límite, retos PoW
  solicitados masivamente.
- **Mitigación:** límites de tamaño por cuerpo/adjunto, rate limiting por IP/clave/alias,
  cuotas de almacenamiento, PoW antes de aceptar trabajo costoso, timeouts, backpressure,
  limpieza periódica.

### T10. Cadena de suministro y código malicioso

- **Escenario:** dependencia comprometida, cuenta de mantenedor robada, release alterada.
- **Mitigación:** `cargo-deny`, `cargo-audit`, `cargo-vet`, lockfile, dependencias mínimas,
  revisión de actualizaciones, 2FA/WebAuthn en GitHub, commits y releases firmadas, builds
  reproducibles, SBOM, rama principal protegida.

### T11. Ataques de red y DNS

- **Escenario:** MITM, degradación, envenenamiento DNS para redirigir el relay o suplantar
  una marca.
- **Mitigación:** TLS obligatorio con validación estricta, firmas en todos los objetos
  (política, permisos, sobres), fijación opcional de claves del relay, verificación de
  `grantee` contra DNS con cache controlada y alertas de cambio de clave.
- **Residual:** quien controle el DNS de la marca puede cambiar su clave de envío; se mitiga
  con transparencia de claves (roadmap) y alertas al usuario.

### T12. Abuso de la categoría Comercial

- **Escenario:** una marca con permiso `commercial` envía contenido que el usuario
  consideraría spam o personal.
- **Mitigación:** la categoría está limitada por el permiso; el usuario revoca y crea otro
  con cupo menor; Comercial no notifica; reporte ante el relay; límites de frecuencia.

### T13. Spam y suplantación a través del puente SMTP (fase 6)

- **Escenario:** un atacante clásico envía spam a direcciones de puente o falsifica un
  remitente que está en la lista blanca del usuario.
- **Mitigación:** todo el correo clásico entra en Cuarentena por defecto; la lista blanca se
  evalúa junto con SPF/DKIM/DMARC y coincidencia exacta de dirección/dominio; límites de
  tamaño y tasa en el puente; challenge-response opcional; insignia "vía puente" siempre
  visible; el usuario puede revocar el permiso delegado o desactivar el puente.
- **Residual:** el spam clásico puede acumularse en Cuarentena; se resume y se aplica TTL.

### T14. Compromiso del puente SMTP

- **Escenario:** el servidor del puente es hackeado o su operador es malicioso.
- **Mitigación:** el puente no tiene la semilla raíz ni puede firmar permisos; como mucho
  puede inyectar correo clásico (Cuarentena) o usar la lista blanca concedida; el permiso
  delegado es acotado, revocable y visible en la app; el usuario puede auto-hospedar su
  propio puente; el puente no almacena más de lo necesario.
- **Residual:** puede leer los correos clásicos que pasan por él (entrada/salida) mientras
  están en tránsito; documentarlo en la UI al activarlo.

### T15. Importador local: credenciales y contenido clásico malicioso

- **Escenario:** robo de credenciales OAuth/IMAP, o HTML/adjuntos maliciosos en correo
  importado.
- **Mitigación:** credenciales solo en el keystore local con ámbito mínimo y solo lectura
  por defecto; nunca se envían al relay; render aislado sin JS ni recursos remotos; adjuntos
  en visor aislado; opción de no importar adjuntos automáticamente.
- **Residual:** malware local con acceso al usuario podría leer el buzón importado.

### T16. Extensión de postage (fuera del núcleo)

- **Escenario:** doble gasto de una prueba, correlación del pagador, custodia o quiebra del
  proveedor de pago.
- **Mitigación:** se documentará en el RFC-0005 y en el modelo de amenazas de la extensión:
  prueba ligada a `quote_id` + `message_id` + alias, caducidad corta, canje atómico, sin
  custodia por parte del relay, proveedores configurables.
- **Nota:** la app oficial no implementa esta extensión; los usuarios que la instalen
  aceptan sus riesgos propios.

## 5. Supuestos y riesgos residuales aceptados en MVP

1. El relay del alias es honesto en cuanto a hacer cumplir permisos y revocaciones mientras
   el cliente no pueda verificar lo contrario (el cliente filtra localmente igualmente).
2. El relay puede correlacionar los alias de una misma cuenta; no hay anonimato frente a él.
3. No hay secreto hacia adelante en MVP: el compromiso de una clave X25519 de dispositivo
   permite descifrar mensajes antiguos capturados.
4. No hay protección ante malware con privilegios en el dispositivo del usuario.
5. La identidad de marca depende de DNS; no hay transparencia de claves en MVP.
6. El correo clásico siempre es menos fiable que el nativo; la Cuarentena y la insignia
   "vía puente" son la defensa principal.

## 6. Fuera de alcance (por ahora)

- Anonimato fuerte de red (estilo Tor) como valor por defecto.
- Resistencia a coerción física o dispositivo comprometido.
- Criptografía post-cuántica en producción (se deja preparada la agilidad).
- Antivirus propio; se delega en el sistema y en el visor aislado.
- Moderación de contenido en el relay: no lee contenido; solo señales de abuso reportadas.
- Pagos en el núcleo o en la app oficial.
