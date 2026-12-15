# Plan de desarrollo

Cada fase cierra solo cuando Claude revisa el código y los criterios pasan con comandos reproducibles. Que compile no alcanza.

## Fase 0 — Análisis (esta entrega)

- [x] Verificar herramientas, investigar alternativas, decidir arquitectura.
- [x] `ARCHITECTURE.md`, `SECURITY.md`, `PLAN.md`, `TESTING.md`, `AGENTS.md`, `CLAUDE.md`, `README.md`.
- [ ] Aprobación del usuario sobre las decisiones pendientes D1–D5.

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

## Fase 3 — Integración y aprobación (Claude)

Unir 2A y 2B. Implementar `approve` y `reject`: TTY, código y contraseña maestra. Validación previa y posterior del plan.
**Acepta:** flujo completo de `TESTING.md` §3, pasos 1–10, contra Vaultwarden.

## Fase 4 — Seguridad (Agente C, tests; Claude, revisión)

Tests de `TESTING.md` §2: canarios en respuestas, logs, errores y tmpfs; injection; ids manipulados; concurrencia; escritura sin aprobación; payloads grandes.
**Acepta:** todos en verde y revisión manual de Claude sin hallazgos abiertos.

## Fase 5 — Docker, CI y mediciones (Agente D)

Dockerfile multi-stage (musl estático, imagen final mínima, usuario no root), los dos Compose (independiente y fragmento para Vaultwarden con `profiles` y `restart: "no"`), guía de Portainer, GitHub Actions (fmt, clippy, test, `cargo-deny`, Trivy, buildx amd64/arm64, SBOM con syft, firma cosign; publicar solo en tags y sin ejecutarlo).
**Acepta:** imagen amd64 construida y probada localmente. Arm64 construida (requiere buildx + qemu). Mediciones reales en `README.md`: binario, imagen comprimida y descomprimida, RAM en reposo y en operación, CPU, arranque, y clasificación de 100/1.000/10.000 ítems sobre Vaultwarden.

## Fase 6 — Cierre

Conexión real desde Claude Code (`claude mcp add --transport http ...`). Revisión final contra los criterios de aceptación del proyecto. Docs actualizadas. Compatibilidad con Bitwarden cloud verificada con una cuenta de prueba o marcada como pendiente.

## Decisiones pendientes del usuario

- **D1** Ejecutor de agentes: Codex CLI no está instalado (requiere `npm i -g @openai/codex` + login con la cuenta del usuario) o se usan subagentes de Claude.
- **D2** Login contra Bitwarden: interactivo en `unlock` (email + contraseña maestra + TOTP u OTP de nuevo dispositivo; ningún secreto de Bitwarden persistido) o API key personal en un archivo secreto.
- **D3** Licencia GPL-3.0-only (impuesta por `bitwarden-crypto`).
- **D4** Instalación de herramientas en el host: rustup (Rust ≥ 1.94) y `docker-buildx` + qemu para arm64.
- **D5** Aprobación con contraseña maestra (recomendado) frente a solo código + TTY.
