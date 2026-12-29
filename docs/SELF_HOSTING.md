# SELO — Guía de auto-hospedaje (`selod`)

Cómo levantar el relay de referencia con Docker Compose: Postgres (estado),
RustFS (blobs S3) y `selod` (API HTTP). El relay ve solo metadatos y
ciphertext; nunca lee contenido ni gestiona dinero (ADR-0003).

> **Credenciales del compose son solo para desarrollo.** Cámbialas todas
> (Postgres, S3) antes de cualquier despliegue real, y no expongas el relay
> a Internet sin TLS terminado delante (proxy inverso) ni revisión de la
> configuración de registro (ver Limitaciones).

## Requisitos

- Docker con Compose v2 (Docker Desktop u OrbStack en macOS/Windows; Docker
  Engine en Linux).
- Para la demo: Python 3 (solo stdlib) y Rust para compilar `selo-dev`.

## Arranque rápido

```sh
cd infra
docker compose up -d --build
docker compose ps            # postgres + s3 + selod sanos
curl http://127.0.0.1:8080/healthz
curl http://127.0.0.1:8080/.well-known/selo
curl http://127.0.0.1:8080/metrics
```

Puertos: `selod` en **8080**, Postgres en **5432**, S3 en **9000** (consola en
**9001**). Los datos viven en los volúmenes `pgdata` y `s3data`;
`docker compose down` los conserva, `docker compose down -v` los borra.

## Demo extremo a extremo

Con el stack levantado, en la raíz del repo:

```sh
python3 scripts/demo-relay.py
```

La demo crea dos identidades con la CLI `selo-dev`, registra el alias de A en
el relay, emite un permiso, B sella un sobre cifrado (HPKE) con adjunto, lo
sube como blob S3 y lo entrega por HTTP firmado; A lo descarga de su inbox y
lo abre localmente (firma y hash del adjunto verificados); por último A
revoca el permiso y el siguiente envío de B rebota con `grant_revoked`.

## Configuración

`selod` lee un TOML en `SELO_CONFIG` si está definido y aplica encima los
 overrides de entorno, campo a campo:

```toml
domain = "relay.example"
bind = "0.0.0.0:8080"
database_url = "postgres://selo:secret@postgres:5432/selo"
ttl_secs = 2592000
log = "info"

[s3]
endpoint = "http://s3:9000"
bucket = "selo-blobs"
access_key = "minioadmin"
secret_key = "minioadmin"
region = "us-east-1"
```

| Variable | Efecto |
| -------- | ------ |
| `SELO_CONFIG` | Ruta del TOML de configuración |
| `SELO_DOMAIN` | Dominio autoritativo del relay |
| `SELO_BIND` | Dirección de escucha (`host:puerto`) |
| `SELO_DATABASE_URL` | Postgres; sin ella, estado en memoria (solo desarrollo/tests) |
| `SELO_S3_ENDPOINT` (+ `SELO_S3_BUCKET/ACCESS_KEY/SECRET_KEY/REGION`) | Almacenamiento de blobs; sin endpoint, los blobs viven en Postgres |
| `SELO_TTL_SECS` | Retención de mensajes/blobs (defecto 30 días) |
| `SELO_LOG` | Filtro de logs (defecto `info`) |
| `SELO_PUBLIC_SCHEME` | Esquema público para `@target-uri` RFC 9421 (defecto `https`; usa `http` solo en LAN/desarrollo; `X-Forwarded-Proto` tiene prioridad) |

En el compose, `selod` espera a que Postgres y el S3 estén sanos
(`depends_on: condition: service_healthy`) y usa las credenciales de
desarrollo del propio compose.

## Notas operativas

- **TLS:** `selod` escucha HTTP plano; termina TLS en un proxy inverso
  (Caddy/nginx/Traefik) delante y expón solo ese puerto. Las firmas RFC 9421
  cubren método, URI, fecha, digest y parámetros — no sustituyen al TLS.
- **`/metrics`** no lleva autenticación: restricge su acceso por red
  (solo scraping interno) si expones el relay.
- **Backups:** haz copia de los volúmenes `pgdata` y `s3data` de forma
  consistente (parando `selod` o con snapshot del volumen). Los backups del
  operador deben estar cifrados; documenta tu retención.
- **Logs:** JSON sin asunto, remitente ni cuerpo (`SELO_LOG=selod=debug`
  para más detalle). Los IDs salen truncados en los eventos de entrega.
- **MinIO:** las imágenes comunitarias de MinIO desaparecieron de Docker
  Hub/Quay en 2026 (upstream archivado); el compose usa RustFS
  (S3-compatible) fijado por digest. Cualquier endpoint S3 sirve: cambia
  `SELO_S3_*` al tuyo.

## Limitaciones actuales (Fase 3)

- El registro de alias aún no exige código de invitación (hay rate limiting
  por IP, pero no lo expongas en Internet sin esa pieza o sin un proxy que
  la limite); la atestación DNS `_selo` de grantees de dominio/puente sí se
  verifica en entregas.
- Sin federación relay↔relay (Fase 7), sin puente SMTP (Fase 6) y sin
  proveedor de extensión instalado (`extension` → `extension_required`).
- Los blobs viven en el bucket configurado; si no hay S3, quedan en
  Postgres (solo desarrollo).
