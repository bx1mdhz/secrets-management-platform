# Secrets Management Platform

Secrets management platform: secrets inventory and owners, vault hardening (TLS, HA, backup, unseal), rotation and TTLs, least-privilege access, CI/CD secret handling, secret scanning, audit logging and break-glass — with risk prioritisation, a phased remediation roadmap, dashboard, history and reports.

By **KADIM Mohamed**. Defensive/offline only: it analyses text you provide
from your own systems, never connects to any server, needs no credentials,
redacts secret-looking values, and never stores the raw input.

![KADIM Mohamed](static/signature.svg)

## Run the web UI (port 3131)

```bash
pip install -r requirements.txt
python app.py          # http://127.0.0.1:3131
```

## CLI

```bash
python cli.py --demo good
python cli.py --demo bad
python cli.py --demo mixed
python cli.py --file my-config.txt --out report.md
python cli.py --text "vault_root_token_used_daily = true" --no-save
python cli.py --list
```

## Tests

```bash
pip install -r requirements-dev.txt
python -m pytest -q
```

## Checks (50)

- [high] No inventory of secrets and where they live (inventory)
- [medium] Orphaned secrets with no owner/system exist (inventory)
- [medium] Not every secret has a named owner (inventory)
- [low] Secrets are not classified by sensitivity (inventory)
- [high] SSH keys are not inventoried/managed (inventory)
- [critical] Secrets have been committed to Git (detection)
- [high] Secret scanning on repos is off (detection)
- [high] Push protection for secrets is off (detection)
- [high] Secrets live in plain .env files on servers (storage)
- [high] Secrets are kept in spreadsheets/docs/chat (storage)
- [high] No central secrets vault is used (storage)
- [medium] Vault has no high availability (storage)
- [high] Vault is not backed up (storage)
- [medium] Vault restore has never been tested (storage)
- [high] Vault backups are not encrypted (storage)
- [high] Kubernetes secrets are not encrypted at rest (storage)
- [low] No external-secrets sync from the vault to Kubernetes (storage)
- [high] TLS private keys are scattered, not centrally managed (storage)
- [critical] Vault API does not use TLS (storage)
- [critical] Vault is publicly exposed to the internet (storage)
- [medium] Vault auto-unseal with KMS/HSM is not used (storage)
- [high] Secrets are shared across teams/apps (access)
- [critical] Vault root token is used for daily work (access)
- [critical] Unseal/recovery keys are held by one person (access)
- [high] MFA is not required for vault administrators (access)
- [high] Vault policies are not least-privilege (access)
- [critical] A vault policy allows a wildcard path (*) (access)
- [high] Kubernetes secret RBAC is overly wide (access)
- [high] Leavers' secret access is not revoked promptly (access)
- [critical] Dev and production share secrets (access)
- [high] Company secrets sit in personal password managers (access)
- [medium] Secret TTLs are longer than 90 days (rotation)
- [high] Automatic secret rotation is off (rotation)
- [high] Secrets are overdue for rotation (rotation)
- [medium] Database credentials are static and long-lived (rotation)
- [high] Long-lived cloud access keys are in use (rotation)
- [medium] API keys never expire (rotation)
- [medium] No alerts before secrets expire (rotation)
- [high] CI secrets are not masked in logs (ci)
- [medium] CI uses static keys instead of OIDC federation (ci)
- [critical] Secrets are exposed to fork pull-request builds (ci)
- [high] Secrets have appeared in build logs (ci)
- [high] Secrets are baked into container images (ci)
- [high] Vault audit logging is off (logging)
- [medium] Audit logs are not shipped to a SIEM (logging)
- [high] No alert on root-token use (logging)
- [medium] No break-glass procedure for vault emergencies (governance)
- [low] Break-glass procedure has never been tested (governance)
- [high] No playbook for a leaked/compromised secret (governance)
- [medium] Last secrets audit was over 12 months ago (governance)

## License

MIT — see [LICENSE](LICENSE).
