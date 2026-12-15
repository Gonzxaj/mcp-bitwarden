# Coordinación (Claude)

Rol: arquitecto, revisor de seguridad y coordinador. Implementan los agentes según `PLAN.md`. Las reglas para ellos están en `AGENTS.md`.

## Antes de delegar

- El contrato del módulo (`ARCHITECTURE.md` §4) está escrito y las firmas existen en el esqueleto.
- La tarea dice: archivos permitidos, criterios de aceptación y comandos de verificación.
- Un worktree por agente (`git worktree add ../vaultmcp-<tarea> -b <tarea>`). No asignar el mismo archivo a dos agentes.

## Revisión de cada entrega

1. Leer el diff completo, no solo el reporte.
2. Ejecutar `cargo fmt --check && cargo clippy --all-targets -- -D warnings && cargo test` en el worktree.
3. Checklist: ¿algún tipo del servidor con `Serialize`/`Debug` derivado? ¿Se descifra algo fuera de §4.2? ¿Hay endpoints fuera de la allowlist? ¿Hay texto de errores externos en respuestas o logs? ¿Se agregaron dependencias? ¿Los tests cubren el criterio y no solo el caso feliz?
4. Rechazar con correcciones concretas, o integrar con `git merge --no-ff`.

## Invariantes del proyecto

- Ninguna tool MCP escribe. Solo `vaultmcp approve` aplica.
- Solo `/api/ciphers/move` cambia ítems.
- Sin estado en disco. Sesión solo en RAM.
- No inventar métricas. No publicar, no hacer push, no tocar servidores reales.
- Commits sin atribución automática.
