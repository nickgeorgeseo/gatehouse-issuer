# Reference

Every config key and every endpoint. How to use them is in the
[README](../README.md), [going to production](production.md) and
[administering it](admin.md).

## Configuration

Everything has a secure default; this is the full list.

| Key | Default | |
|---|---|---|
| `issuer` | required | the public URL; https (http only to localhost, or with `--dev`) |
| `upstream` | required | `firebase: <project>`, `oidc: <url>` + `client_id`, or `dev: true` |
| `upstream.session_claims` | `[]` | upstream claims stored with the session, for admission hooks |
| `upstream.login` | off | how `/authorize` signs users in: `{private_key_file \| client_secret_file, client_id, scopes}` for OIDC, `{handoff: <url>}` for a page you host; the dev form with `--dev` |
| `scopes` | | OAuth scope → its permission ceiling |
| `client_metadata` | off | `audiences` (required to turn it on), `scopes`, `allow_hosts`, `tokens` for clients with a metadata document |
| `authorize.default_scopes` | `[]` | used when a client that isn't first-party asks for none |
| `authorize.consent_days` | 30 | how long a consent is remembered; 0 asks every time |
| `admission` | `[]` | hooks, as `module:function` |
| `audiences` | required | every service and MCP server tokens may be for: a URL, or `{url, perms_by_reference: true}` for one whose tokens may name their permission sets |
| `clients` | | `type: public` (sign-in, refresh; with `redirect_uris`, `/authorize`, plus `first_party`, `name`, `ceiling`, `tokens`) or `type: service` (`client_credentials`, with `jwk`/`jwks`/`jwks_url`, `groups`, `org`, `introspects`) |
| `agents` | | `audience`, `resources`, `ceiling`, `needs_user_pin` (patterns cut unless the user pinned the token), `scopes`, and the agent's public key |
| `groups`, `permission_sets`, `members` | | who may do what; members have `id`, `sub_from_upstream`, `groups`, `org`, `metadata`; a group is a list of sets, or `{sets: [...], assignable: true}` |
| `resources` | | the catalog: per resource `scopes`, `actions`, `fields`, `owner_field`, `org_field`, `description`; once it lists one, patterns must name what it has |
| `membership` | `yaml` | `store` keeps members in the store, for the admin API |
| `new_members` | off | with `membership: store`, users join at first sign-in: `groups` (assignable only), optional `email_domains` and `org_from_claim` |
| `policy` | `yaml` | `store` keeps `resources`, `groups` and `permission_sets` in the store, edited in the admin portal; needs `membership: store` |
| `schema_sources` | | databases whose schemas the portal and `policy schema` may read: `{postgres: <dsn>, schema}` or `{sqlite: <path>}` |
| `tokens.access_seconds` | 300 | access-token lifetime |
| `tokens.agent_seconds` | 300 | agent-token lifetime (never past the user's token) |
| `tokens.refresh_idle_seconds` | 3600 | a session ends this long after its last refresh |
| `tokens.session_max_seconds` | 2592000 | and after 30 days whatever happens |
| `tokens.refresh_grace_seconds` | 5 | concurrent refreshes inside this window share a rotation |
| `tokens.leeway_seconds` | 30 | clock skew |
| `tokens.max_bytes` | 8192 | the size budget; a bigger token is refused at issuance |
| `keys.file` | `<data_dir>/keys.json` | |
| `keys.gcp_kms` | | a Cloud KMS CryptoKey instead of the key file |
| `keys.jwks_cache_seconds` | 300 | JWKS `Cache-Control`, and the rotation lead time |
| `store.sqlite` | `<data_dir>/issuer.db` | |
| `store.postgres`, `store.schema` | | Postgres instead (no password in the DSN) |
| `cookies.clients`, `cookies.origins` | off | cookie mode's front ends, and the origins accepted without `Sec-Fetch-Site` |
| `revocations.enabled` | `false` | serve the revocation list at `/revocations`, for strict-mode validators |
| `admin_ui` | `false` | the admin console at `/admin/ui/`; needs `<issuer>/admin` in `audiences`, `upstream.login`, and an https issuer |
| `access_requests` | `false` | keep sign-ins refused for having no member entry, for an admin to approve; needs `admin_ui` |
| `data_dir` | `.gatehouse-issuer` beside the config, or `$GATEHOUSE_ISSUER_DATA_DIR` | with `--dev`, its `dev/` folder |
| `audit.jsonl` | `-` (stdout) | |
| `rate_limits.per_ip`, `.per_client` | 60 a minute with a burst of 30; 120 with 60 | token buckets, per process; an entry needs both `per_minute` (a positive number) and `burst` (a whole number, at least 1) |
| `trusted_proxies` | `[]` | whose `X-Forwarded-For` counts |

## Endpoints

| | |
|---|---|
| `GET /.well-known/oauth-authorization-server` | metadata (RFC 8414); also at `/.well-known/openid-configuration` |
| `GET /.well-known/jwks.json` | public keys |
| `POST /token` | token exchange (sign-in, agents), `refresh_token`, `client_credentials` |
| `POST /revoke` | RFC 7009: a refresh or access token ends its session |
| `POST /introspect` | RFC 7662, for strict-mode validators |
| `GET /authorize` | the authorization code flow, with `upstream.login` set; also `/authorize/callback`, `/authorize/complete`, `/authorize/continue`, `/authorize/consent`, `/authorize/dev` |
| `POST /cookie/sign-in`, `/cookie/refresh`, `/cookie/sign-out` | cookie mode |
| `/admin/members`, `/admin/sessions`, `/admin/consents`, `/admin/policy`, `/admin/access-requests` | the admin API, with `<issuer>/admin` in `audiences` |
| `GET /admin/ui/` | the admin console, with `admin_ui: true` |
| `GET /revocations` | the signed revocation list, with `revocations.enabled` |
| `GET /permission-sets/<v>` | a permission-set document by version, when an audience takes sets by reference |
| `GET /healthz` | signing key, store and directory |
