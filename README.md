# VaultMCP

Servidor MCP que permite a un agente de IA (p. ej. Claude Code) **organizar** una bóveda de Bitwarden o Vaultwarden (dominios, carpetas, duplicados, estadísticas) **sin ver secretos**. Toda escritura requiere aprobación humana con la contraseña maestra.

> Estado: funcional y probado contra Vaultwarden 1.34.3. Bitwarden cloud oficial sin verificar (ver `PLAN.md`, fase 6).

## Cómo funciona

1. Levantás el contenedor manualmente (Portainer o `docker compose --profile vaultmcp up -d vaultmcp`).
2. Desbloqueás en una terminal propia: `docker exec -it vaultmcp vaultmcp unlock`.
3. Claude Code se conecta por HTTP con un bearer token y propone cambios.
4. Aprobás: `docker exec -it vaultmcp vaultmcp approve <plan_id>`.
5. Bloqueás (`vaultmcp lock`) o detenés el contenedor. No queda nada desbloqueado.

## Instalación

En el host Docker (Linux, Docker Engine 25 o superior, Buildx, Compose v2 reciente y OpenSSL), desde la raíz del repositorio:

```sh
docker build -t vaultmcp:local .
install -d -m 0700 ~/.config/vaultmcp
scripts/gen-token.sh ~/.config/vaultmcp/token
sudo install -d -m 0711 /etc/vaultmcp
sudo install -o 65532 -g 65532 -m 0400 ~/.config/vaultmcp/token /etc/vaultmcp/token
cd deploy
cp .env.example .env
cat /proc/sys/kernel/random/uuid
```

Editá `.env`. Reemplazá la URL por la base HTTPS de tu servidor (sin `/api`), el correo por el de la cuenta y el UUID por el recién generado. Conservá ese UUID entre sesiones. No guardes contraseñas ni tokens en `.env` y mantenelo fuera de Git.

El generador crea un archivo nuevo de modo 0600 con 32 bytes aleatorios en base64url. Compose local monta el archivo del host conservando el propietario y los permisos. Con Docker rootful sin remapeo, la copia de servicio debe pertenecer al UID 65532 y ser privada. Si usás remapeo, ajustá el propietario al UID correspondiente del host. Para rotar, generá un archivo nuevo, actualizá ambas copias y recreá el contenedor.

El build fija las bases por digest, usa `Cargo.lock` y compila Rust y C desde la plataforma del builder. En CI la etiqueta OCI de origen apunta al repositorio. En local podés definirla con `--build-arg SOURCE=URL_PUBLICA_DEL_REPOSITORIO` sin incluir credenciales. Para generar también la variante ARM64 sin publicarla:

```sh
# Desde la raíz
docker buildx build --platform linux/arm64 --load -t vaultmcp:arm64 .
```

## Compose

Desde `deploy/` con el archivo independiente:

```sh
docker compose --profile vaultmcp up -d vaultmcp
docker compose --profile vaultmcp ps
docker exec -it vaultmcp vaultmcp status
docker exec -it vaultmcp vaultmcp unlock
# Revisá el plan y reemplazá p_XXXX por su identificador.
docker exec -it vaultmcp vaultmcp approve p_XXXX
docker exec -it vaultmcp vaultmcp lock
docker compose --profile vaultmcp stop vaultmcp
```

El estado `healthy` comprueba el socket admin. La sesión empieza bloqueada y el contenedor se inicia manualmente. **Ejecutá unlock y approve en una terminal que el agente no pueda leer ni controlar.** Negale acceso al daemon Docker. Verificá las operaciones antes de ingresar el código y la contraseña maestra.

Para agregarlo al proyecto Compose de Vaultwarden, copiá las variables necesarias a su entorno y ejecutá desde ese proyecto:

```sh
docker compose -f compose.yml -f /ruta/deploy/docker-compose.vaultwarden.yml \
  --profile vaultmcp up -d vaultmcp
```

El fragmento supone un servicio llamado `vaultwarden` en la red `default` del mismo proyecto. Si usa otra red, indicá su clave en `networks`. No comparte volúmenes. El enlace interno a `http://vaultwarden:80` viaja en claro y requiere una red privada de confianza en el mismo host. Para redes compartidas o entre hosts usá HTTPS.

## Portainer

En Docker Standalone, construí la imagen y prepará el archivo secreto en el host del entorno como en Instalación. En **Stacks → Add stack**, pegá el Compose independiente en el editor, cargá las variables de `.env` y definí `COMPOSE_PROFILES=vaultmcp`. Usá la ruta absoluta del archivo en `VAULTMCP_TOKEN_PATH`. El contenido del secreto queda fuera del editor. Si el editor no activa perfiles, quitá la línea `profiles` solo en la copia de ese stack dedicado.

**Deploy the stack** inicia el servicio. En **Containers → vaultmcp**, usá **Stop** al terminar y **Start** para la próxima sesión. Hacé las operaciones admin por SSH desde tu terminal de confianza. La imagen carece de shell.

## Conexión desde Claude Code

**Nunca publiques MCP en Internet. Usá HTTP plano para MCP solo en loopback o dentro del túnel SSH.** Transferí por SSH la copia privada del token a `~/.config/vaultmcp/token` en el cliente con modo 0600. En una terminal mantené abierto el túnel (si cambiaste el puerto del host, adaptá el último 8787):

```sh
ssh -N -o ExitOnForwardFailure=yes -L 127.0.0.1:8787:127.0.0.1:8787 usuario@host-docker
```

En otra terminal del cliente registrá la conexión local. Protegé la configuración de Claude Code porque contiene el bearer y evitá ejecutar el comando con trazado de shell.

```sh
claude mcp add --transport http vaultmcp http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer $(cat ~/.config/vaultmcp/token)"
```

## Probar sin una bóveda real

`cargo run --example demo` levanta un Vaultwarden efímero (Docker) con una bóveda ficticia: 17 logins de dominios variados, duplicados, una IP privada y una nota. Imprime `URL email device_id` para `VAULTMCP_SERVER_URL`, `VAULTMCP_EMAIL` y `VAULTMCP_DEVICE_ID`. La contraseña maestra de prueba es `CANARY-MASTER-7f3a`. El contenedor vive hasta que se cierra la entrada estándar (Ctrl+D).

Para probar desde Claude Code sin tocar su configuración, usá un archivo temporal con `--mcp-config` (el JSON incluye el bearer, así que debe tener modo 0600):

```sh
claude -p "Organizá mi bóveda con vaultmcp y generá el plan" \
  --strict-mcp-config --mcp-config ./mcp.json --allowedTools "mcp__vaultmcp__*"
```

## Métricas

Medido el 2026-12-15 con `scripts/measure.sh` sobre una imagen amd64 de `main`, en un AMD Ryzen 5 7530U (12 hilos), Docker 29.1.3 y Vaultwarden 1.34.3 efímero en el mismo host. Una sola corrida: tomalo como orden de magnitud, no como benchmark.

| Binario | Imagen (inspect) | Imagen gzip (`docker save`) | Rootfs descomprimido | Arranque hasta healthy | RAM en reposo | CPU en reposo |
|---:|---:|---:|---:|---:|---:|---:|
| 10,4 MiB | 5,1 MiB | 5,1 MiB | 15,6 MiB | ≈1,2 s | ≈1,3 MiB | 0,00 % |

| Ítems | `unlock` (tiempo / CPU) | `list_domains` completo (tiempo / CPU) | RAM pico |
|---:|---:|---:|---:|
| 100 | 246 ms / 97 ms | 2,9 ms / 1,2 ms | 2,7 MiB |
| 1.000 | 266 ms / 96 ms | 6,5 ms / 5,2 ms | 3,2 MiB |
| 10.000 | 814 ms / 236 ms | 103 ms / 84 ms | 7,0 MiB |

`unlock` incluye la KDF (PBKDF2, 600.000 iteraciones), el login, el `/sync` contra Vaultwarden y el descifrado selectivo. La CPU sale de `cpu.stat` del cgroup del contenedor, así que el trabajo del servidor Vaultwarden no cuenta. El arranque está dominado por el intervalo del healthcheck (`--start-interval=1s`), así que es un techo, no el tiempo real del proceso. ARM64: la imagen se construye (5,1 MiB) y el binario arranca bajo qemu; no se midió rendimiento en hardware ARM real.

Desde la raíz, ejecutá `scripts/measure.sh vaultmcp:local` con Docker local en Linux, cgroups v2, Rust, Python 3, OpenSSL y gzip. Devuelve Markdown. Usa Vaultwarden efímero con datos sintéticos y reinicia VaultMCP para 100, 1.000 y 10.000 ítems. Usa la red del host en loopback y el UID del operador para leer el token temporal.

El script distingue el tamaño de `docker image inspect` del sistema de archivos descomprimido (`SizeRootFs`) porque algunos motores almacenan capas comprimidas. El arranque incluye la espera del primer estado healthy. El reposo se mide bloqueado con Docker Stats. El listado mide todas las páginas de hasta 200 ítems, sin siembra ni desbloqueo, y reporta el máximo de memoria del cgroup muestreado por página. Puede omitir picos entre muestras.

## Documentación

- `ARCHITECTURE.md`: diseño, decisiones y contratos.
- `SECURITY.md`: modelo de amenazas y limitaciones.
- `PLAN.md`: fases y criterios de aceptación.
- `TESTING.md`: estrategia y comandos.
- `AGENTS.md` / `CLAUDE.md`: reglas de desarrollo.

## Licencia

GPL-3.0-only (depende de `bitwarden-crypto`).
