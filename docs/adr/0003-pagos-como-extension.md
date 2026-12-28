# ADR-0003 — Los pagos son una extensión opcional, fuera de la app oficial

- Estado: aceptado
- Fecha: 2026-12-28

## Contexto

La visión original propone que un remitente desconocido pague una pequeña tasa para entrar
en Cuarentena. El responsable ha decidido **dejar el dinero fuera por ahora**: el protocolo
SELO permitirá pagos, pero los implementará una aplicación/cliente aparte que use el
protocolo; la app oficial de SELO no gestiona dinero.

## Decisión

1. **El núcleo de SELO no incluye pagos.** `selo-core`, `selod` (referencia) y la app
   oficial no tienen monedero, cotizaciones, facturas ni proveedores de pago.
2. **Admisión de desconocidos en el núcleo:** cada alias declara en su política un modo de
   admisión:
   - `grants_only`: solo escriben remitentes con permiso; el resto se rechaza.
   - `contact_requests` (por defecto): un desconocido puede enviar una **solicitud de
     contacto** breve (sin adjuntos) a Cuarentena, protegida por un reto PoW emitido por el
     relay y límites de tasa. El destinatario acepta (crea permiso) o bloquea.
   - `extension`: el relay delega la decisión de admisión en una extensión registrada
     (por ejemplo, `selo.ext.postage/v1`).
3. **Interfaz de extensión de admisión:** `selod` expone un trait `AdmissionProvider` y un
   mecanismo de configuración por alias. La primera extensión documentada será
   `selo.ext.postage/v1` en un RFC aparte (RFC-0005), con un flujo `402 Payment Required`
   compatible, pero su implementación de referencia vivirá fuera del repositorio oficial o
   como crate separada opcional, nunca como dependencia de la app oficial.
4. **Cliente de pagos:** una aplicación o complemento distinto (por ejemplo, "SELO Postage")
   podrá implementar la extensión, gestionar monedero y mostrar la tasa al remitente. La
   app oficial puede ignorar las extensiones o mostrar un aviso de "este alias no acepta
   solicitudes de contacto sin una extensión que no está instalada".

## Consecuencias

- La app oficial y el relay de referencia se simplifican y evitan riesgos legales,
  regulatorios y de UX asociados a dinero.
- El protocolo sigue siendo capaz de soportar pagos por contacto desconocido sin cambios
  incompatibles.
- El modelo de amenazas del núcleo cubre las solicitudes de contacto (PoW, límites, tasa);
  los riesgos de pago (doble gasto, correlación, custodia) se documentan con la extensión.
- El roadmap no incluye pagos en la ruta crítica.
