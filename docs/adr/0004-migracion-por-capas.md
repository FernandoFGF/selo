# ADR-0004 — Migración desde el correo clásico por capas, sin big-bang

- Estado: aceptado
- Fecha: 2026-12-28

## Contexto

SELO no puede sustituir el correo clásico de un día para otro: la mayoría de contactos,
marcas y servicios solo hablan SMTP. El responsable quiere un plan gradual para migrar
desde email. El correo clásico no puede firmar permisos, hacer PoW ni pagar, y su identidad
no es verificable de la misma forma.

## Decisión

1. **Coexistencia por capas.** El usuario puede quedarse en el nivel que quiera:
   0) solo SELO; 1) SELO + importador local de su buzón clásico; 2) alias SELO para lo
   nuevo + invitaciones; 3) puente SMTP con la dirección antigua; 4) apagar el correo
   clásico.
2. **Importador local (solo lectura).** La app de escritorio se conecta al buzón clásico
   (IMAP/JMAP/Gmail/Microsoft Graph/mbox) desde el dispositivo, guarda credenciales en el
   keystore local y clasifica los mensajes con reglas. Los mensajes clásicos llevan la
   marca "correo clásico". Nada de esto pasa por el relay SELO.
3. **Puente SMTP (`selo-bridge`, binario separado).**
   - Entrada: recibe SMTP para direcciones de puente y convierte cada correo en un sobre
     SELO firmado por el dominio del puente, con procedencia `legacy_bridge`.
   - **Siempre Cuarentena por defecto.** Solo si el usuario ha concedido un permiso
     delegado al puente con una lista blanca explícita de remitentes/dominios clásicos
     (evaluada con SPF/DKIM/DMARC) el mensaje puede ir a Personal/Documentos/Comercial; la
     UI lo muestra siempre como "vía puente".
   - Salida: un usuario SELO puede escribir a una dirección clásica a través del puente;
     las respuestas vuelven por SMTP y entran en Cuarentena (o en la ventana de respuesta
     de la conversación, acotada en tiempo).
   - El puente no puede firmar permisos en nombre del usuario ni acceder a su identidad
     raíz.
4. **Invitaciones:** SELO envía invitaciones por correo clásico con un enlace de un solo uso
   para que el contacto cree su identidad o vea el mensaje en la web.
5. **Asistente de migración:** analiza el buzón importado, propone alias y permisos,
   acompaña el cambio de dirección en servicios y mide el progreso. La retirada del correo
   clásico es siempre decisión del usuario.

## Consecuencias

- El puente se implementa en fase 6 del roadmap, tras la app alpha y la auditoría.
- El protocolo incluye desde el inicio los campos de procedencia y los permisos delegados
  al puente, para no romper formatos después.
- El modelo de amenazas incorpora los riesgos del puente (spam clásico, suplantación,
  compromiso del puente) y del importador (credenciales, HTML malicioso).
- Alternativas descartadas: reenviar automáticamente todo el correo clásico a Personal
  (reintroduce el spam), exigir SELO a todos los remitentes desde el día 1 (imposible por
  efecto red), pasarela SMTP propietaria en la nube (rompe la privacidad y el auto-hospedaje).
