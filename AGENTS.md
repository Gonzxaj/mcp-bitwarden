# Reglas para agentes de implementación

Leé `ARCHITECTURE.md` (contratos) y `SECURITY.md` antes de tocar código.

## Alcance

- Trabajá solo en los archivos asignados a tu tarea. Si un contrato de `ARCHITECTURE.md` §4 no alcanza, detenete y reportalo; no lo cambies por tu cuenta.
- Un worktree por agente. El sandbox no permite escribir en `.git`: no hagas commits; el revisor los hace (Conventional Commits, sin atribuciones).
- No hagas push, no publiques imágenes y no toques servidores reales.

## Reglas de seguridad (no negociables)

1. Ningún tipo que contenga datos del servidor implementa `Serialize` ni `Debug` derivado. Usá `Debug` manual que imprima `[redacted]`.
2. Las respuestas MCP se construyen solo con los DTOs de `mcp.rs`.
3. No descifres campos que no estén en `ARCHITECTURE.md` §4.2.
4. Los errores hacia el cliente son solo `PublicError`. Nunca uses `format!("{e}")` de una dependencia en una respuesta o un log.
5. Logs: eventos y conteos. Nunca dominios, nombres de carpeta, ids reales, URLs, tokens ni cuerpos HTTP.
6. Sin `unsafe` (salvo `prctl`/`setrlimit`, aislado en `main.rs`), sin subprocesos y sin leer archivos fuera de los secretos configurados.
7. Ningún endpoint de Bitwarden fuera de la allowlist. Nunca enviar un objeto cipher al servidor.
8. Secretos en `Zeroizing`/`SecretBox`, zeroize al soltarlos.
9. No implementes criptografía. Todo pasa por `bitwarden-crypto`; para HMAC de ids, `hmac` + `sha2`.

## Calidad

- `cargo fmt`, `cargo clippy --all-targets -- -D warnings` y `cargo test` en verde antes de entregar.
- Toda lógica nueva lleva tests. Los tests de seguridad usan canarios (`TESTING.md` §2).
- No agregues dependencias sin justificarlas en el reporte final.

## Entrega

Reporte breve: archivos tocados, tests agregados con la salida real de `cargo test`, decisiones tomadas y dudas abiertas.
