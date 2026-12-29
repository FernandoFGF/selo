# Notas de revisión externa (2026-12-29)

Resumen incorporado de dos conversaciones de revisión externa del proyecto
(diagnóstico general + profundización en migración completa). No es una
auditoría de código: el propio revisor lo declara preliminar y basado en la
documentación pública. Se registra aquí qué se acepta, qué ya estaba en el
diseño y qué queda como brecha de trabajo.

## En qué acierta y ya estaba en el diseño

- **El cambio de paradigma es el permiso, no el filtro.** Ya es el núcleo del
  diseño: conocer una dirección no autoriza a escribir (RFC-0002).
- **Permisos no-bearer y por finalidad.** Un grant filtrado no sirve sin la
  clave del grantee; se pueden emitir varios grants para la misma marca con
  distinta categoría/cupo y revocar uno sin tocar los demás (RFC-0002 §3–4).
- **Identidad desacoplada del relay.** La raíz nunca sale del dispositivo;
  el relay guarda metadatos y ciphertext (RFC-0001, README).
- **Migración por capas sin big-bang.** Importador local, invitaciones,
  puente SMTP siempre a Cuarentena salvo lista blanca delegada explícita y
  asistente (ADR-0004, MIGRATION.md). El puente no tiene la semilla ni firma
  permisos.
- **PoW no es la única barrera.** Va acompañado de límites de tasa, cupos,
  tamaño mínimo de solicitud, Cuarentena sin notificaciones y modo
  `grants_only`; el postage pagado es extensión externa (ADR-0003).
- **Metadatos honestos.** THREAT_MODEL T4 ya declara que el relay ve alias,
  tiempos, tamaños y categoría; no se promete anonimato frente a él.

## Brechas aceptadas como trabajo (notas adoptadas)

1. **Puente SMTP como componente fundamental, no añadido.** Recepción SMTP
   real temprana (hito demostrable: correo desde Gmail → Documentos →
   revocar → ya no entra), con dos niveles: básico compatible (revocar
   dirección, bloquear remitente, clasificar) y avanzado nativo (permisos
   por finalidad criptográficos). Ver MIGRATION.md §2.3 y ROADMAP Fase 6B.
2. **Direcciones gateway por servicio.** Nombres enrutables legibles con
   sufijo aleatorio (`amazon.x7k2@<dominio-puente>`) asociados a un
   permiso/espacio, distintos del `alias-id` criptográfico (26 caracteres
   base32). Revocables en la capa SMTP: rechazo `550 5.7.1` o descarte
   silencioso, configurable (decisión abierta en PLAN §12.7).
3. **Conservar el correo original completo.** El puente guarda el RFC 822
   íntegro (cabeceras + MIME + adjuntos) como blob cifrado verificable
   junto a los campos parseados, para auditoría/exportación. El servidor
   SMTP ve el mensaje en claro al ingerirlo (no hay E2E desde remitentes
   clásicos); el almacenamiento posterior va cifrado.
4. **Recuperación de identidad como problema de UX, no solo de cripto.**
   El kit de 24 palabras es frágil en manos no técnicas (fotos en la nube,
   pérdidas, malentendidos). Trabajo futuro: prueba guiada de restauración,
   transferencia entre dispositivos con backup cifrado y recuperación
   social (Shamir) como línea a estudiar — no prometida. Ver THREAT_MODEL T8.
5. **Sin forward secrecy ni post-compromise secrecy en v1.** Los wraps HPKE
   van a claves de dispositivo de larga duración: si una clave se
   compromete, los sobres retenidos para ese dispositivo pueden descifrarse.
   Mitigaciones actuales: retención corta en el relay (borrado tras entrega
   o TTL), revocación/rotación de dispositivo y emparejamiento aprobado por
   un dispositivo existente. MLS/ratchets son evolución futura; no se
   afirmará FS/PCS sin demostrarlas (THREAT_MODEL T6 bis).
6. **La revocación no borra copias.** Impide futuras entregas; lo ya
   descargado por terceros queda fuera de nuestro control. Debe decirse
   así en el producto.
7. **Extensión de navegador (P2).** Al registrarse en un servicio: genera
   dirección gateway + permiso asociado al espacio elegido y rellena el
   formulario; revocar desde SELO sin perseguir enlaces de baja.
8. **README orientado al problema y estado real.** Cabecera con el
   posicionamiento («Tu correo, bajo tus condiciones» / «No des tu correo:
   concede un permiso»), estado implementado vs. aspiracional explícito y
   estado del proyecto actualizado (Fases 0–3 implementadas).

## Posicionamiento adoptado

> SELO es soberano internamente (identidad criptográfica, permisos,
> espacios, revocaciones, protocolo propio) y compatible externamente
> (SMTP, direcciones normales, registro en cualquier página, recepción de
> correo convencional). No compite como «el correo más privado»: compite
> como la capa de identidad y autorización sobre el correo que ya existe.

La demo prioritaria que pide la revisión (identidad → permiso →
`amazon.x7k2@…` → Gmail entrega en Documentos → revocar → ya no entrega)
queda registrada como hito temprano de la Fase 6B, antes del importador
completo, sin adelantar federación ni pagos.
