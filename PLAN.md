# Plan de desarrollo

Cada fase cierra solo cuando Claude revisa el código y los criterios pasan con comandos reproducibles. Que compile no alcanza.

## Fase 0 — Análisis (esta entrega)

- [x] Verificar herramientas, investigar alternativas, decidir arquitectura.
- [x] `ARCHITECTURE.md`, `SECURITY.md`, `PLAN.md`, `TESTING.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`.
- [x] Aprobación del usuario sobre las decisiones D1–D5 (2026-12-15).

## Fase 1 — Esqueleto y contratos (Claude)

Cargo workspace de un crate, `Cargo.lock`, módulos vacíos con las firmas de `ARCHITECTURE.md` §4, `PublicError` y CI local (`fmt`, `clippy -D warnings`, `test`).
**Acepta:** `cargo build` y `cargo clippy` limpios. Firmas revisadas.

## Fase 2 — En paralelo (worktrees separados)

### 2A. Integración Bitwarden (`bw/`, `session.rs`, `admin.rs`) — Agente A

- Login, prelogin, sync, descifrado selectivo con `bitwarden-crypto`, carpetas, `move_ciphers`.
- Sesión con TTL e inactividad, socket Unix, `unlock`, `lock`, `status`.
- Arnés de integración: Vaultwarden efímero en Docker, registro de cuenta de prueba y creación de ítems ficticios (con passkey, TOTP, campos, adjunto e historial).

**Acepta:** test de integración `unlock → sync → create_folder → move → lock` en verde. El JSON cifrado de cada ítem movido es idéntico antes y después (salvo `folderId` y metadatos de sync). Expiración probada con reloj simulado.

### 2B. MCP y lógica local (`domain.rs`, `dupes.rs`, `plan.rs`, `mcp.rs`, `auth.rs`) — Agente B

Trabaja contra un `VaultSnapshot` en memoria (fixture), sin red.
**Acepta:** tests unitarios de la sección 1 de `TESTING.md` en verde. Las tools responden según los esquemas. 401 sin token. Límites de tamaño aplicados.

## Estado fase 2 (2026-12-15)

2A y 2B integradas en `main`: 18 tests unitarios y 7 de integración (6 locales y 1 contra Vaultwarden 1.34.3), todos en verde. Corrección aplicada: dominio registrable calculado solo con sufijos ICANN de la PSL.

Pendientes detectados en la revisión, a resolver en la fase 3:
- `admin.rs` lee la configuración del entorno; migrarla a `Config`.
- `status` refresca la inactividad: agregar una consulta que no la extienda.
- `approve` debe rechazar planes con conflictos. `item_already_in_target` cuenta como aviso, no como bloqueo.
- Renombrar una carpeta cambiando solo mayúsculas hoy se rechaza como conflicto.
- Un nombre de carpeta que no se pueda descifrar hace fallar todo el snapshot; degradar a un nombre vacío.
- El test de integración todavía no siembra adjuntos.

## Fase 3 — Integración y aprobación (Claude)

Unir 2A y 2B. Implementar `approve` y `reject`: TTY, código y contraseña maestra. Validación previa y posterior del plan.
**Acepta:** flujo completo de `TESTING.md` §3, pasos 1–10, contra Vaultwarden.

Estado (2026-12-15): hecho. `tests/e2e.rs` corre el binario real contra Vaultwarden 1.34.3 y pasa, junto con todos los pendientes de la revisión de la fase 2. Falta probar a mano los prompts con TTY (`unlock`/`approve` vía `docker exec -it`): se hace en la fase 5 con la imagen.

## Fase 4 — Seguridad (Agente C, tests; Claude, revisión)

Tests de `TESTING.md` §2: canarios en respuestas, logs, errores y tmpfs; injection; ids manipulados; concurrencia; escritura sin aprobación; payloads grandes.
**Acepta:** todos en verde y revisión manual de Claude sin hallazgos abiertos.

## Fase 5 — Docker, CI y mediciones (Agente D)

Dockerfile multi-stage (musl estático, imagen final mínima, usuario no root), los dos Compose (independiente y fragmento para Vaultwarden con `profiles` y `restart: "no"`), guía de Portainer, GitHub Actions (fmt, clippy, test, `cargo-deny`, Trivy, buildx amd64/arm64, SBOM con syft, firma cosign; publicar solo en tags y sin ejecutarlo).
**Acepta:** imagen amd64 construida y probada localmente. Arm64 construida (requiere buildx + qemu). Mediciones reales en `README.md`: binario, imagen comprimida y descomprimida, RAM en reposo y en operación, CPU, arranque, y clasificación de 100/1.000/10.000 ítems sobre Vaultwarden.

Estado fases 4 y 5 (2026-12-15): hechas.
- Fase 4: `tests/security.rs`, 8 tests de ataque contra el binario real y Vaultwarden, todos en verde, sin bugs encontrados.
- Fase 5:
  - Imagen distroless no-root de 5,1 MiB (amd64 y arm64) y Compose endurecidos.
  - Prompts TTY de `unlock`/`approve` probados a mano con `docker exec -it`.
  - Mediciones reales en `README.md`. Faltan la CPU durante operaciones y el tiempo de `unlock` con 10.000 ítems.
  - El workflow de release no se ejecutó (requiere publicar).
  - `cargo deny` advierte `RUSTSEC-2026-0543` (`chrono` sin mantenimiento, dependencia transitiva).

## Fase 6 — Cierre

Conexión real desde Claude Code (`claude mcp add --transport http ...`). Revisión final contra los criterios de aceptación del proyecto. Docs actualizadas. Compatibilidad con Bitwarden cloud verificada con una cuenta de prueba o marcada como pendiente.

Estado (2026-12-15): hecho, salvo Bitwarden cloud.
- Claude Code se conectó a VaultMCP (en contenedor) con `--mcp-config`. Organizó la bóveda demo (6 carpetas, 13 ítems, detectó un duplicado) y generó el plan sin intentar aprobarlo. Se aprobó con `docker exec -it`. Su respuesta no contenía usuarios, URLs, IPs internas ni canarios.
- Mediciones completas en `README.md`, incluidos el tiempo y la CPU de `unlock` y de las operaciones.
- **Pendiente: Bitwarden cloud oficial.** Las rutas (`/identity/connect/token`, `/api/sync`, `/api/folders`, `PUT /api/ciphers/move`) están documentadas por Bitwarden, pero no se probaron contra la nube. Quedan sin verificar: el OTP de nuevo dispositivo, el `Auth-Email`, los límites de tasa y el captcha. Requiere una cuenta de prueba dedicada, nunca una bóveda real. Hasta entonces, la compatibilidad soportada es Vaultwarden 1.34.3.

## Decisiones tomadas (2026-12-15)

- **D1** Implementación delegada a Codex CLI (`codex exec`) en worktrees aislados.
- **D2** Login interactivo en `unlock`: email, contraseña maestra y TOTP u OTP de nuevo dispositivo. No se persiste ningún secreto de Bitwarden. WebAuthn y Duo como único 2FA: no soportados.
- **D3** Licencia GPL-3.0-only.
- **D4** Rust vía rustup en el host. `docker-buildx` + qemu los instala el usuario (sudo).
- **D5** `approve` exige TTY, código del plan y contraseña maestra.
