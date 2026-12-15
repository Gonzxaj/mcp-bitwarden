# VaultMCP

Servidor MCP que permite a un agente de IA (p. ej. Claude Code) **organizar** una bóveda de Bitwarden o Vaultwarden (dominios, carpetas, duplicados, estadísticas) **sin ver secretos**. Toda escritura requiere aprobación humana con la contraseña maestra.

> Estado: fase de diseño. Ver `PLAN.md`. Aún no hay código.

## Cómo funciona

1. Levantás el contenedor manualmente (Portainer o `docker compose --profile vaultmcp up -d vaultmcp`).
2. Desbloqueás en una terminal propia: `docker exec -it vaultmcp vaultmcp unlock`.
3. Claude Code se conecta por HTTP con un bearer token y propone cambios.
4. Aprobás: `docker exec -it vaultmcp vaultmcp approve <plan_id>`.
5. Bloqueás (`vaultmcp lock`) o detenés el contenedor. No queda nada desbloqueado.

## Conexión desde Claude Code (previsto)

```sh
ssh -N -L 8787:127.0.0.1:8787 usuario@host-docker      # túnel recomendado
claude mcp add --transport http vaultmcp http://127.0.0.1:8787/mcp \
  --header "Authorization: Bearer $(cat ~/.config/vaultmcp/token)"
```

## Documentación

- `ARCHITECTURE.md`: diseño, decisiones y contratos.
- `SECURITY.md`: modelo de amenazas y limitaciones.
- `PLAN.md`: fases y criterios de aceptación.
- `TESTING.md`: estrategia y comandos.
- `AGENTS.md` / `CLAUDE.md`: reglas de desarrollo.

Instalación, Compose, Portainer y métricas se completan en la fase 5.

## Licencia

GPL-3.0-only (propuesta; depende de `bitwarden-crypto`).
