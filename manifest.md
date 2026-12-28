# EMAIL V2 — Un nuevo modelo de comunicación digital

## 1. Visión del proyecto

Desarrollar un sistema de correo electrónico de nueva generación que devuelva al usuario el control sobre su identidad, sus comunicaciones y quién puede contactar con él.

El sistema se basa en tres principios:

- La identidad privada del usuario nunca se comparte.
- Cada entidad o persona dispone de un alias de comunicación independiente.
- Los remitentes desconocidos deben disponer de una autorización y realizar un pequeño pago para contactar.

El objetivo es sustituir progresivamente el modelo tradicional de correo electrónico por uno más privado, organizado y resistente al spam, sin sacrificar la facilidad de uso.

## 2. Identidad privada y alias independientes

Cada usuario dispone de una identidad criptográfica raíz, protegida mediante una clave privada que nunca abandona sus dispositivos ni se comparte con terceros.

A partir de esta identidad se generan alias de comunicación independientes.

Por ejemplo:

- Alias para bancos.
- Alias para tiendas.
- Alias para administraciones.
- Alias para contactos personales.
- Alias para servicios y suscripciones.

Cada alias tiene su propio buzón o espacio de recepción, con reglas y permisos independientes.

La entidad que recibe un alias no conoce la identidad privada del usuario ni puede utilizar ese alias para contactar con otros espacios.

Si un alias se ve comprometido o comienza a recibir comunicaciones no deseadas, puede desactivarse sin afectar al resto de la identidad.

## 3. Buzones separados y organización

El sistema abandona la bandeja de entrada tradicional y organiza las comunicaciones según su naturaleza.

Se proponen cuatro espacios principales:

**Personal**
- Comunicaciones de personas y contactos autorizados.
- Notificaciones normales.
- Acceso prioritario.

**Documentos**
- Facturas, recibos, billetes y justificantes.
- Organización automática por remitente y tipo.
- Sin interrupciones innecesarias.

**Comercial**
- Publicidad y newsletters expresamente autorizadas.
- Separación completa de las comunicaciones personales.
- Consulta cuando el usuario lo desee.

**Cuarentena**
- Comunicaciones de remitentes desconocidos.
- Sin notificaciones intrusivas.
- El usuario decide si acepta al remitente o lo bloquea.

## 4. Sistema de autorización y pago para desconocidos

El acceso a los buzones está controlado mediante autorizaciones criptográficas.

Cuando un usuario concede permiso a una persona o entidad, genera un token de autorización firmado que establece:

- Quién puede enviar mensajes.
- A qué alias puede escribir.
- Qué tipo de comunicaciones están permitidas.
- Cuántos mensajes puede enviar.
- Durante cuánto tiempo es válido el permiso.

El permiso puede revocarse en cualquier momento.

Para los remitentes desconocidos que no disponen de autorización previa, se establece un pequeño pago por mensaje mediante un sistema de tokens digitales.

El funcionamiento sería:

1. El remitente intenta contactar con un destinatario.
2. El sistema comprueba si dispone de autorización.
3. Si no existe autorización, solicita un token de pago.
4. El remitente adquiere y adjunta el token.
5. El relay verifica el pago y las condiciones de entrega.
6. El mensaje llega a la cuarentena del destinatario.
7. El destinatario decide si acepta permanentemente al remitente.

Los contactos autorizados y las comunicaciones expresamente permitidas no necesitan pagar.

El objetivo no es monetizar la comunicación personal, sino introducir un coste de entrada para dificultar el envío masivo de spam.

## 5. Aplicaciones y experiencia de usuario

El sistema dispondrá de aplicaciones para:

- Android.
- iOS.
- Windows.
- macOS.
- Linux.

La experiencia de usuario debe ser uno de los pilares fundamentales del proyecto.

La criptografía, los permisos, los alias y los pagos deben funcionar de manera transparente para el usuario.

**El usuario no debería necesitar conocer qué es una clave privada, cómo funciona un token o cómo se realiza una transacción.**

El funcionamiento esperado es:

1. Descargar la aplicación.
2. Crear una cuenta e identidad.
3. Proteger automáticamente las claves.
4. Recuperar la cuenta mediante un procedimiento de seguridad sencillo.
5. Comenzar a utilizar el correo.

La aplicación gestiona automáticamente la generación de alias, las autorizaciones, la validación de tokens, los pagos y la organización de los mensajes.

El usuario únicamente administra sus contactos, permisos y preferencias.

## 6. Arquitectura tecnológica

La arquitectura se dividiría en cuatro componentes:

**Identidad y seguridad**
- Identidad criptográfica raíz.
- Claves privadas protegidas localmente.
- Firmas digitales.
- Alias independientes.
- Autorizaciones revocables.

**Transporte y almacenamiento**
- Relays para recibir y entregar mensajes.
- Sobres cifrados de extremo a extremo.
- Almacenamiento temporal de mensajes.
- Sincronización entre dispositivos.

**Sistema de autorización y pagos**
- Tokens firmados.
- Validación de autorizaciones.
- Pago por contacto no autorizado.
- Control de cuotas y prevención de reutilización de tokens.

**Aplicaciones**
- Cliente de escritorio.
- Aplicación móvil.
- Gestión automática de claves y permisos.
- Interfaz sencilla y unificada.

La implementación inicial podría utilizar Rust para el núcleo del protocolo y Tauri para las aplicaciones de escritorio.

## 7. Filosofía del proyecto

El proyecto no pretende crear otra aplicación de correo con más filtros antispam.

Pretende cambiar las reglas fundamentales del correo electrónico.

En el modelo tradicional, cualquier persona que conoce tu dirección puede intentar enviarte mensajes.

En el nuevo modelo, el usuario controla sus direcciones de comunicación, decide quién tiene permiso para escribirle y establece las condiciones de acceso.

La identidad permanece privada, los alias son independientes y las comunicaciones desconocidas tienen un coste de entrada.

**El correo electrónico deja de ser una dirección pública a la que cualquiera puede escribir y se convierte en un sistema de comunicación basado en identidad privada, permisos y consentimiento.**