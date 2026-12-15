# Seguridad de VaultMCP

## 1. Activos

| Activo | Dónde existe | Nunca en |
|---|---|---|
| Contraseña maestra | TTY de `docker exec -it` → socket Unix → RAM durante la derivación (zeroize) | env, archivos, logs, imagen, respuestas MCP, config de Claude Code |
| UserKey, claves de organización, private key | RAM del proceso `serve`, mientras la sesión esté desbloqueada | disco, logs, red (salvo cifradas en `/sync`) |
| Access token de Bitwarden | RAM | disco, logs, respuestas |
| Token MCP | archivo secreto montado (0400) + config de Claude Code | logs, respuestas |
| Contenido de ítems (contraseñas, notas, TOTP, passkeys, campos, adjuntos, historial) | cifrado en la respuesta de `/sync`; **nunca se descifra** | — |
| Usuarios de login | se descifran un instante para calcular un HMAC de duplicados; luego zeroize | respuestas, logs |
| URLs completas | se descifran un instante para extraer el dominio registrable | respuestas, logs |

## 2. Actores y confianza

- **Humano operador**: confiable. Tiene acceso a `docker exec` en el host.
- **Agente de IA (cliente MCP)**: semiconfiable. Puede estar manipulado por prompt injection. Solo ve DTOs permitidos y no puede aplicar cambios.
- **Datos de la bóveda** (nombres de carpeta, dominios): no confiables. Pueden contener instrucciones dirigidas al agente.
- **Red entre cliente y VaultMCP**: no confiable si no es loopback o túnel.
- **Servidor Vaultwarden/Bitwarden**: confiable en disponibilidad, no confiable en formato. Las respuestas se validan, con límite de tamaño y timeouts.

## 3. Amenazas y mitigaciones

| # | Amenaza | Mitigación |
|---|---|---|
| T1 | El agente obtiene secretos | Los secretos no se descifran. DTOs de allowlist; los tipos del servidor no implementan `Serialize`. Tests con secretos canario. |
| T2 | El agente escribe sin aprobación | Ninguna tool MCP escribe. Solo `approve` aplica, y exige TTY + código + contraseña maestra. |
| T3 | Prompt injection vía nombres de carpeta o dominios | Saneo (control/bidi/longitud). Los datos van en campos, nunca en texto de instrucciones. Las descripciones de las tools declaran los datos como no confiables. El impacto máximo es un plan incorrecto, y lo frena el humano. |
| T4 | Inyección ANSI en la pantalla de aprobación | Escape de todo carácter no imprimible antes de mostrarlo en la terminal. |
| T5 | Acceso MCP sin autenticar | Bearer obligatorio: sin archivo de token el proceso no arranca. Comparación en tiempo constante. 401 sin detalle. Validación de `Origin` contra DNS rebinding. |
| T6 | Exposición a Internet | El Compose publica `127.0.0.1:${PORT}` por defecto. Sin TLS propio. Documentado: túnel SSH, VPN o proxy HTTPS. |
| T7 | Manipulación de ids | Ids opacos HMAC por sesión. Un id desconocido es `not_found`. Los UUID reales nunca se aceptan desde el cliente. |
| T8 | Modificación concurrente | Snapshot de `revision_date` y `folder_id` en el plan. Re-sync antes de aplicar y abortar ante diferencias. Verificación posterior. |
| T9 | Pérdida de integridad de ítems | Solo `/ciphers/move`: el servidor cambia la relación con la carpeta y el blob cifrado no viaja. Test byte a byte del JSON cifrado antes y después. |
| T10 | Fuga por errores y logs | `PublicError` cerrado. Los logs registran solo eventos y conteos (sin dominios, nombres ni ids reales). Nivel fijo INFO: `RUST_LOG` se ignora a propósito, para que nada active logs verbosos de dependencias (URLs, headers). Test que busca canarios en logs. |
| T11 | Sesión persistente | Solo en RAM. TTL absoluto e inactividad. `lock` manual. SIGTERM bloquea. Sin volúmenes con estado. |
| T12 | Volcado de memoria o swap | `PR_SET_DUMPABLE=0`, `ulimit core=0`, zeroize de claves y `ZeroizingAllocator`. Se recomienda `memswap_limit = mem_limit`. |
| T13 | Abuso de recursos | Límite de body (256 KiB), `item_ids ≤ 500`, `limit ≤ 200`, timeouts HTTP, concurrencia limitada (`tower` layers). |
| T14 | Ejecución de comandos o acceso a archivos | No hay subprocesos ni tools de archivos o entorno. Rootfs read-only, sin capabilities, `no-new-privileges`, sin socket Docker. |
| T15 | Cadena de suministro | `Cargo.lock` versionado, `cargo-deny`/`cargo-audit` en CI, versión exacta de `bitwarden-crypto`, imágenes base fijadas por digest, SBOM y firma (cosign). |

## 4. Limitaciones conocidas (aceptadas, a revisar)

1. **Aprobación frente a un agente con shell en el host Docker.** Si Claude Code corre en el mismo host con permiso para `docker exec`, puede invocar `approve`. Lo frena la contraseña maestra, que el agente no conoce. Si el humano la tipea en una terminal que el agente puede leer o controlar (p. ej. el propio Claude Code con `!`), la garantía desaparece. Recomendación: ejecutar `unlock` y `approve` en una terminal separada y negar `docker exec` en los permisos de Claude Code.
2. **`docker exec` equivale a root en el host.** Quien lo tenga puede leer la memoria del proceso. El aislamiento protege del cliente MCP, no del administrador del host.
3. **Bearer sobre HTTP plano.** Es seguro en loopback o túnel SSH. En LAN sin TLS, el token y los dominios viajan en claro. Documentado como no recomendado.
4. **TOCTOU residual.** Entre la verificación previa y `/ciphers/move` existe una ventana de milisegundos. La verificación posterior la detecta y la informa, pero no la revierte automáticamente.
5. **Movimiento parcial.** Si falla a mitad de un lote, el servidor puede haber movido una parte. Se informa. Reaplicar es idempotente.
6. **Crate interno de Bitwarden.** `bitwarden-crypto` no sigue semver. Se fija `=4.0.0` y se audita cada actualización.
7. **Metadatos visibles para el agente**: dominios registrables, nombres de carpeta, conteos y la existencia de duplicados (no su contenido). Es inherente a la funcionalidad.
8. **Cuentas no soportadas**: SSO, Key Connector y Trusted Device Encryption.

## 5. Reporte de vulnerabilidades

Pendiente: definir un contacto antes de la publicación.
