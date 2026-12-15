# Arquitectura de VaultMCP

Estado: aprobada el 2026-12-15. Implementación pendiente (ver `PLAN.md`).

## 1. Resumen

Un único binario Rust (`vaultmcp`) con dos caras:

- `vaultmcp serve`: proceso de larga vida. Sirve MCP Streamable HTTP (autenticado con bearer token) y un socket Unix administrativo dentro del contenedor.
- `vaultmcp unlock | lock | status | approve | reject | healthcheck`: subcomandos administrativos que un humano ejecuta con `docker exec -it`. Hablan con `serve` por el socket Unix. Nunca se exponen por red.

```
 Claude Code (otra PC)                         Contenedor vaultmcp (read-only, no root)
 ─────────────────────                         ─────────────────────────────────────────
  HTTP + Bearer  ── túnel SSH / LAN / proxy ──▶ :8787/mcp  [auth → rmcp → tools → DTOs]
                                                              │
 Humano en el host                                             ▼
  docker exec -it vaultmcp vaultmcp unlock ──▶ /run/vaultmcp/admin.sock ─▶ Session (RAM)
  docker exec -it vaultmcp vaultmcp approve ─▶        (tmpfs, 0600)          │  keys, token,
                                                                            │  snapshot, plans
                                                                            ▼
                                                     HTTPS (rustls) ─▶ Vaultwarden / Bitwarden
                                                     solo endpoints de una allowlist fija
```

Sin base de datos, sin estado en disco, sin tareas programadas. Detener el contenedor destruye la sesión.

## 2. Decisión técnica principal: cómo hablar con Bitwarden

### Alternativas evaluadas

| Criterio | A. Bitwarden CLI (`bw`, Node) | B. `sdk-internal` completo (`bitwarden-vault`, git) | **C. `bitwarden-crypto` (crates.io) + cliente HTTP mínimo** |
|---|---|---|---|
| Cripto | oficial | oficial | oficial (mismo crate que usa B) |
| Mover ítems | `bw edit item` re-cifra y reenvía el objeto completo: riesgo real de perder campos que la versión del CLI no modele | `move_many` existe, API inestable | `PUT /api/ciphers/move` directo: el servidor cambia solo la relación carpeta; el ítem cifrado no viaja |
| Vaultwarden | sí | sí | sí (rutas verificadas en el código fuente de Vaultwarden, ver §6) |
| Imagen | Node + CLI: ~150–250 MB (estimado, no medido) | binario Rust | binario Rust estático sobre imagen mínima |
| RAM | runtime Node + objetos completos descifrados | Rust | Rust; solo se descifran URIs, nombre de usuario (en memoria, para duplicados) y nombres de carpeta |
| Dependencias | árbol npm grande | ~60 crates internos, solo vía git | 1 crate oficial publicado + reqwest/rustls |
| Multi-arquitectura | binario oficial solo x64; ARM64 vía npm | sí | sí |
| Estabilidad API | estable (CLI) | "Internal crate. Do not use", sin semver | también interno, sin semver: **se fija `=4.0.0`** y se cubre con tests de integración |
| Superficie de ataque | `bw serve` es una API REST sin autenticación; subprocesos | mediana | mínima: ~7 endpoints fijos |

**Decisión: C.** Toda la criptografía (KDF PBKDF2/Argon2, `MasterKey`, `EncString`, claves de usuario/organización, cifrado de nombres de carpeta) viene de `bitwarden-crypto`, el crate oficial de Bitwarden. VaultMCP solo implementa el *glue* HTTP. No hay criptografía propia.

Consecuencias:

- Licencia: `bitwarden-crypto` es `GPL-3.0-only OR LicenseRef-Bitwarden-SDK`. VaultMCP se publica como **GPL-3.0-only** (confirmado).
- MSRV: el workspace de `sdk-internal` 4.0.0 declara `rust-version = 1.94.0`.
- Riesgo: la API del crate puede cambiar entre versiones. Mitigación: versión exacta, actualización deliberada y suite de integración contra Vaultwarden.

### Por qué no se re-cifran ítems

`PUT /api/ciphers/move` (Bitwarden oficial, máx. 500 ids) y `POST|PUT /api/ciphers/move` (Vaultwarden) reciben `{ "ids": [...], "folderId": "<uuid>|null" }`. En Vaultwarden la implementación llama `move_to_folder_without_revision_update`: no toca el blob cifrado. Por eso contraseñas, TOTP, passkeys, adjuntos, historial y campos desconocidos se preservan por construcción, incluidos campos que existan en versiones futuras. VaultMCP nunca envía un objeto cipher al servidor.

## 3. Autenticación: tres capas separadas

| Capa | Qué protege | Mecanismo |
|---|---|---|
| Cliente MCP → VaultMCP | uso de las herramientas | Bearer token aleatorio (≥32 bytes) leído de un archivo montado (`/run/secrets/vaultmcp_token`), comparación en tiempo constante, validación de `Origin`, sin modo "sin auth" |
| VaultMCP → servidor Bitwarden | acceso a la API | login interactivo en `unlock` (email, contraseña maestra y TOTP u OTP de nuevo dispositivo; grant `password`). El access token vive solo en RAM. Ningún secreto de Bitwarden en disco. Device id estable vía `VAULTMCP_DEVICE_ID` (no secreto) |
| Desbloqueo criptográfico | descifrar la bóveda | contraseña maestra tipeada en `docker exec -it ... unlock`. Se deriva `MasterKey`, se descifra la `UserKey` y la contraseña se borra (zeroize). No se almacena. |

## 4. Módulos y contratos

Un solo crate binario. Sin traits ni capas extra salvo donde hace falta reemplazar el servidor en tests.

```
src/
  main.rs        CLI (subcomandos), arranque, señales (SIGTERM → cierre ordenado + lock)
  config.rs      env no secretas + lectura de archivos secretos (permisos verificados)
  bw/
    api.rs       cliente HTTP con allowlist de endpoints, timeouts, límite de tamaño de respuesta
    model.rs     structs serde *mínimos* del JSON del servidor (solo campos usados)
    vault.rs     descifrado con bitwarden-crypto → `VaultSnapshot`
  session.rs     estado desbloqueado en RAM, TTL absoluto e inactividad, lock/zeroize
  domain.rs      normalización de URL → dominio registrable (PSL), clasificación interna/pública
  dupes.rs       detección local de duplicados
  plan.rs        borrador de cambios, plan congelado, validación previa y aplicación
  admin.rs       socket Unix (servidor y cliente), protocolo JSON-lines
  mcp.rs         herramientas rmcp, parámetros validados, DTOs de respuesta
  auth.rs        middleware axum: bearer + Origin + límites de tamaño
  error.rs       `PublicError` (códigos fijos) vs errores internos
```

### 4.1 `bw::api` (Agente Bitwarden)

```rust
pub struct BwApi { /* reqwest::Client, base URLs */ }
impl BwApi {
    pub async fn prelogin(&self, email: &str) -> Result<KdfParams>;
    pub async fn login(&self, creds: LoginCreds) -> Result<LoginOutcome>; // NeedsSecondFactor | Ok(TokenResponse)
    pub async fn sync(&self, token: &AccessToken) -> Result<model::Sync>;  // GET /api/sync?excludeDomains=true
    pub async fn create_folder(&self, t: &AccessToken, enc_name: EncString) -> Result<FolderId>;
    pub async fn rename_folder(&self, t: &AccessToken, id: &FolderId, enc_name: EncString) -> Result<()>;
    pub async fn move_ciphers(&self, t: &AccessToken, ids: &[CipherId], folder: Option<&FolderId>) -> Result<()>; // lotes ≤500
}
```

Endpoints permitidos (lista cerrada): `POST /identity/accounts/prelogin`, `POST /identity/connect/token`, `GET /api/sync`, `POST /api/folders`, `PUT /api/folders/{id}`, `PUT /api/ciphers/move`. Ningún DELETE, ningún PUT de ciphers.

### 4.2 `bw::vault` → `VaultSnapshot` (contrato central)

```rust
pub struct VaultSnapshot {
    pub taken_at: Instant,
    pub folders: Vec<FolderEntry>,       // id, nombre descifrado (no confiable)
    pub logins: Vec<LoginEntry>,
    pub other_item_count: usize,         // notas, tarjetas, identidades, SSH: solo se cuentan
}
pub struct LoginEntry {
    pub id: CipherId,                    // uuid del servidor, nunca sale al cliente
    pub folder_id: Option<FolderId>,
    pub revision_date: String,           // para detectar modificaciones concurrentes
    pub hosts: Vec<HostKind>,            // salida de domain.rs; la URI completa no se guarda
    pub dup_key: Option<Zeroizing<Vec<u8>>>, // HMAC(session_key, usuario normalizado); nunca sale
    pub org_owned: bool,
}
```

Solo se descifran: URIs de login, usuario (para `dup_key`, se descarta enseguida) y nombres de carpeta. Contraseñas, notas, TOTP, campos, passkeys y adjuntos **no se descifran nunca**.

### 4.3 `session`

```rust
pub enum SessionState { Locked, Unlocked(Box<Unlocked>) }
pub struct Unlocked { keys: VaultKeys /* user key, org keys, local auth hash */, token: AccessToken, snapshot: VaultSnapshot,
                      id_key: [u8; 32], draft: Draft, plans: HashMap<PlanId, Plan>,
                      created: Instant, last_used: Instant }
```

- `VAULTMCP_SESSION_TTL` (por defecto 30 min, máximo 60 min: la sesión no puede durar más que el access token) y `VAULTMCP_IDLE_TIMEOUT` (por defecto 10 min). Un timer de tokio bloquea al vencer.
- `lock()` borra todo con zeroize. Se llama en `lock`, expiración, SIGTERM y error de autenticación del servidor.

### 4.4 Identificadores opacos

`item_id = "i_" + base32(HMAC-SHA256(id_key, cipher_uuid))[..16]`. Lo mismo para carpetas (`f_`) y planes (`p_`). `id_key` es aleatoria por sesión. Ventajas: el cliente no ve UUIDs reales, los ids no sirven en otra sesión, y cualquier id manipulado simplemente no existe.

### 4.5 Herramientas MCP (Agente MCP)

Todas las respuestas son DTOs con campos explícitos. Ningún tipo de `bw::model` implementa `Serialize`: la regla la aplica el compilador. Todos los strings provenientes de la bóveda pasan por `sanitize_untrusted()`: quita caracteres de control y bidi, recorta a 128 caracteres y se devuelven dentro de campos de datos, nunca en mensajes.

| Tool | Parámetros | Respuesta | Escribe |
|---|---|---|---|
| `list_domains` | `folder_id?`, `unclassified_only?`, `include_internal?=false`, `cursor?`, `limit?≤200` | `{items:[{id, domain\|null, folder_id\|null, folder_name\|null}], next_cursor}` | no |
| `list_folders` | `cursor?`, `limit?` | `{folders:[{id, name, item_count}], unclassified_count}` | no |
| `create_folder` | `name` | estado del borrador; la carpeta recibe un id temporal `new_N` | no (borrador) |
| `rename_folder` | `folder_id`, `new_name` | estado del borrador | no (borrador) |
| `move_items` | `item_ids[≤500]`, `folder_id` (`f_…`, `new_N` o `none`) | estado del borrador | no (borrador) |
| `preview_changes` | `plan_id?` | sin `plan_id`: congela el borrador en un plan y devuelve `{plan_id, approval_code, operations, conflicts, status}`. Con `plan_id`: estado actual del plan | no |
| `discard_changes` | — | borrador vacío | no |
| `find_duplicates` | `cursor?`, `limit?` | `{groups:[{domain, reason, item_ids}]}` | no |
| `get_stats` | — | `{total_items, login_items, folder_count, items_per_folder, unclassified, duplicate_groups}` | no |

**Ninguna herramienta MCP escribe en la bóveda.** La escritura solo ocurre en `vaultmcp approve` (§5).

Errores públicos: un enum cerrado (`vault_locked`, `invalid_parameter`, `not_found`, `plan_expired`, `conflict`, `upstream_unavailable`, `internal`), con texto fijo. Nunca incluye el mensaje de la dependencia.

### 4.6 `domain`

- Parseo con `url`. Si no hay esquema, se intenta con `https://`. Se descartan userinfo, puerto, ruta, query y fragmento.
- IDNA a punycode. Se devuelve solo el **dominio registrable** (eTLD+1, Public Suffix List compilada en el binario, crate `psl`). Los subdominios nunca salen.
- `Internal` (no se devuelve por defecto, y con `include_internal` se devuelve con `domain: null`): IPv4/IPv6 (todas, no solo privadas: una IP pública tampoco es un dominio), `localhost`, sufijo que no esté en la PSL (`.local`, `.lan`, `.internal`, `.home.arpa`, `.corp`, etc.).
- Esquemas que no sean http/https (`androidapp://`, `ssh://` y otros): sin dominio, quedan sin clasificar.
- Ítem con varias URIs: dominio = el de la primera URI pública válida.

### 4.7 `plan`

```rust
pub struct Plan { id, approval_code /* 6 chars */, ops: Vec<Op>, base: HashMap<CipherId,(Option<FolderId>, String /*revision*/)>,
                  created: Instant, status: Pending|Applied(Report)|Rejected|Failed(PublicError)|Expired }
pub enum Op { CreateFolder{tmp, name}, RenameFolder{id, name}, Move{ids, target: Target} }
```

Aplicación (solo desde `approve`):

1. Re-sync. Si algún ítem cambió de `revision_date` o de `folder_id` respecto de `base`, o una carpeta desapareció: aborta sin escribir y marca `conflict`.
2. Crear carpetas → renombrar → mover en lotes de ≤500.
3. Re-sync y verificación: cada ítem quedó en su destino y su `revision_date` no cambió.
4. Informe por operación. Si falla a mitad (p. ej. red), se informa qué se aplicó. Mover es idempotente, así que reintentar el plan es seguro.

## 5. Aprobación humana

1. El agente arma un borrador y llama `preview_changes`. Recibe `plan_id` y `approval_code`.
2. El agente le pide al humano ejecutar: `docker exec -it vaultmcp vaultmcp approve p_XXXX`.
3. `approve` exige una TTY. Muestra el plan completo, con strings escapados contra secuencias ANSI y de terminal. Pide el `approval_code` y **la contraseña maestra**. La contraseña se verifica localmente contra la clave derivada en memoria, sin red.
4. Solo entonces se aplica. El agente consulta el resultado con `preview_changes(plan_id)`.

Por qué la contraseña maestra: es el único secreto que el agente nunca posee. Un flag booleano, un código mostrado al agente o una confirmación "y/N" pueden ser reproducidos por un agente que tenga shell en el host Docker. Ver `SECURITY.md` §4.

## 6. Compatibilidad verificada (fuentes)

- Vaultwarden `main`, `src/api/core/ciphers.rs`: rutas `POST /ciphers/move` y `PUT /ciphers/move` (`MoveCipherData { ids, folder_id }`) y `PUT /ciphers/<id>/partial`, revisado en el código el 2026-12-15.
- Bitwarden server: `PUT /ciphers/move`, hasta 500 ids.
- `bitwarden-crypto` 4.0.0 en crates.io: exporta `MasterKey`, `EncString`, `UnsignedSharedKey`, `KeyStore`, `PrivateKey`, `UserKey` y `ZeroizingAllocator`.
- `rmcp` 3.15.0: feature `transport-streamable-http-server`.
- Bitwarden cloud oficial: **pendiente**. Solo se puede verificar con una cuenta de prueba que aporte el usuario; nunca con una bóveda real.

## 7. Fuera de alcance (deliberado)

TLS propio (se delega a un túnel SSH o un proxy), OAuth para MCP, SSO/Key Connector/Trusted Device Encryption, colecciones de organización, más de una cuenta, UI, persistencia de planes, borrado y fusión de ítems.
