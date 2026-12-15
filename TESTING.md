# Testing

Nunca se usa una bóveda real en tests automatizados. Todas las credenciales son ficticias e identificables.

## Comandos

```sh
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test                                   # unitarios + seguridad (sin red)
cargo test --test integration -- --ignored   # requiere Docker: cliente Bitwarden contra Vaultwarden efímero
cargo test --test e2e -- --ignored           # requiere Docker: binario real, pasos 1–10 de §3
cargo deny check
```

## 1. Unitarios

| Módulo | Casos |
|---|---|
| `domain` | eTLD+1 (`a.b.example.co.uk` da `example.co.uk`); userinfo, puerto, ruta, query y fragmento eliminados; IDN a punycode; sin esquema; IPv4/IPv6, `localhost`, `.local`, `.lan`, `.internal` y `.home.arpa` son internos; `androidapp://` sin dominio; URLs malformadas y muy largas |
| `mcp` (parámetros) | ids con formato inválido, `limit` fuera de rango, `item_ids` > 500, nombres de carpeta vacíos, > 128 caracteres, con caracteres de control o duplicados (comparación normalizada NFC y sin distinguir mayúsculas) |
| `dupes` | mismo dominio y mismo usuario; usuario distinto no agrupa; ítems sin dominio |
| `session` | TTL absoluto, inactividad y `lock` manual borran el estado (reloj simulado con `tokio::time::pause`) |
| `error` | toda variante interna se mapea a un `PublicError` sin texto de la dependencia |
| `plan` | `new_N` resuelve correctamente; conflicto ante cambios de revisión o carpeta; plan expirado |

## 2. Seguridad

Canarios: `CANARY-PW-7f3a`, `CANARY-USER-…`, `CANARY-NOTE-…`, `CANARY-TOTP-…`, `CANARY-FIELD-…`, `canary-secret-path/CANARY-URL`, `CANARY-MASTER-…`, `CANARY-MCPTOKEN-…`.

- Se ejecutan todas las tools (válidas e inválidas). Ningún canario aparece en los cuerpos HTTP, en los logs capturados (`tracing` a un buffer) ni en los archivos que queden en el tmpfs de test.
- Sin `Authorization` o con un token incorrecto: 401 sin cuerpo informativo. Con `Origin` no permitido: 403.
- Tool inexistente: error MCP estándar.
- Nombres de carpeta y URLs con `; rm -rf /`, `$(…)`, secuencias ANSI, bidi y texto "ignore previous instructions": se devuelven saneados como datos y nunca se ejecutan.
- Ids de otra sesión o UUIDs reales: `not_found`.
- Ninguna tool modifica el servidor. Se verifica contando las peticiones de escritura en un servidor HTTP simulado.
- `approve` sin TTY, con un código incorrecto o con una contraseña incorrecta: no aplica.
- Body > 256 KiB: 413. 500 llamadas concurrentes: sin pánico y con memoria acotada.
- Sesión expirada: `vault_locked`.

## 3. Integración (Vaultwarden efímero)

Imagen `vaultwarden/server` fijada por digest, `SIGNUPS_ALLOWED=true`, red Docker aislada y datos en tmpfs. La cuenta y los ítems se crean con `bitwarden-crypto` (claves reales y contenido ficticio): login con URI, usuario, contraseña, TOTP, campos, passkey, historial y adjunto; nota segura; ítems sin URI y con IP privada.

Fixture compartido en `tests/common`: solo usa HTTP crudo y `bitwarden-crypto`, no el código bajo prueba. El admin CLI exige TTY, así que `e2e.rs` usa el protocolo del socket directamente; los prompts se prueban a mano.

Flujo: 1 autenticación, 2 desbloqueo, 3 `list_domains`, 4 `create_folder`, 5 `preview_changes`, 6 `approve`, 7 movimiento, 8 integridad (el JSON de cada cipher en `/api/sync` es idéntico antes y después, salvo `folderId`), 9 `lock` (las tools devuelven `vault_locked`), 10 reinicio del contenedor (sesión inexistente).

## 4. Mediciones

Script `scripts/measure.sh`: tamaños con `ls -l` y `docker image inspect`/`docker save | gzip | wc -c`, RAM y CPU con `docker stats --no-stream`, arranque hasta la primera respuesta HTTP, y tiempo de `list_domains` completo con 100/1.000/10.000 ítems sembrados. Los resultados se copian a `README.md` con fecha, hardware y versión.
