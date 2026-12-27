"""Secrets Management Platform — offline auditor.

Analyses only the text you provide, locally, with the Python standard
library. It never connects to any server, never runs the audited software
and needs no credentials. Secret-looking values are redacted from every
finding and the raw input is never stored — only a summary + findings.
"""
import re

SEVERITY_POINTS = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# Each rule: id, title, severity, category, kind, key, values, good, fix.
# kind: eq / contains / missing / lt / gt (see _triggered).
RULES = [{'id': 'no-secrets-inventory', 'title': 'No inventory of secrets and where they live', 'severity': 'high', 'category': 'inventory', 'kind': 'missing', 'key': 'secrets_inventory', 'values': [], 'good': 'inventory-ref', 'fix': 'Inventory every secret, its owner, system and expiry.'}, {'id': 'orphaned-secrets', 'title': 'Orphaned secrets with no owner/system exist', 'severity': 'medium', 'category': 'inventory', 'kind': 'gt', 'key': 'orphaned_secrets_count', 'values': ['0'], 'good': '0', 'fix': 'Revoke orphaned secrets; unknown secrets are unmanaged risk.'}, {'id': 'owner-missing', 'title': 'Not every secret has a named owner', 'severity': 'medium', 'category': 'inventory', 'kind': 'eq', 'key': 'every_secret_has_owner', 'values': ['false'], 'good': 'true', 'fix': 'Assign an owner accountable for rotation and revocation.'}, {'id': 'classification-missing', 'title': 'Secrets are not classified by sensitivity', 'severity': 'low', 'category': 'inventory', 'kind': 'eq', 'key': 'secrets_classified_by_sensitivity', 'values': ['false'], 'good': 'true', 'fix': 'Classify secrets so the crown jewels get the strongest controls.'}, {'id': 'ssh-keys-unmanaged', 'title': 'SSH keys are not inventoried/managed', 'severity': 'high', 'category': 'inventory', 'kind': 'eq', 'key': 'ssh_keys_inventoried', 'values': ['false'], 'good': 'true', 'fix': 'Inventory SSH keys, remove stale ones, prefer certificates.'}, {'id': 'secrets-in-git', 'title': 'Secrets have been committed to Git', 'severity': 'critical', 'category': 'detection', 'kind': 'eq', 'key': 'secrets_committed_to_git', 'values': ['true'], 'good': 'false', 'fix': 'Rotate every committed secret; history rewrite alone is not enough.'}, {'id': 'secret-scanning-off', 'title': 'Secret scanning on repos is off', 'severity': 'high', 'category': 'detection', 'kind': 'eq', 'key': 'secret_scanning_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable secret scanning on all repositories.'}, {'id': 'push-protection-off', 'title': 'Push protection for secrets is off', 'severity': 'high', 'category': 'detection', 'kind': 'eq', 'key': 'push_protection_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Block pushes that contain secrets before they land.'}, {'id': 'secrets-in-env-files', 'title': 'Secrets live in plain .env files on servers', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'secrets_in_plain_env_files', 'values': ['true'], 'good': 'false', 'fix': 'Inject secrets from a vault at runtime, not plain files.'}, {'id': 'secrets-in-docs', 'title': 'Secrets are kept in spreadsheets/docs/chat', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'secrets_in_spreadsheets_or_docs', 'values': ['true'], 'good': 'false', 'fix': 'Move secrets to the vault and delete the copies.'}, {'id': 'no-central-vault', 'title': 'No central secrets vault is used', 'severity': 'high', 'category': 'storage', 'kind': 'missing', 'key': 'central_secrets_vault', 'values': [], 'good': 'vault.internal', 'fix': 'Adopt a central vault (e.g. HashiCorp Vault / cloud KMS-backed).'}, {'id': 'vault-ha-off', 'title': 'Vault has no high availability', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'vault_high_availability', 'values': ['false'], 'good': 'true', 'fix': 'Run the vault HA so an outage does not stop every app.'}, {'id': 'vault-backup-off', 'title': 'Vault is not backed up', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'vault_backup_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Back up the vault (encrypted) on a schedule.'}, {'id': 'vault-restore-untested', 'title': 'Vault restore has never been tested', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'vault_restore_tested', 'values': ['false'], 'good': 'true', 'fix': 'Test restoring the vault before you need it in anger.'}, {'id': 'vault-backup-unencrypted', 'title': 'Vault backups are not encrypted', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'vault_backup_encrypted', 'values': ['false'], 'good': 'true', 'fix': 'Encrypt vault backups and store keys separately.'}, {'id': 'k8s-secrets-plain', 'title': 'Kubernetes secrets are not encrypted at rest', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'kubernetes_secrets_encrypted_at_rest', 'values': ['false'], 'good': 'true', 'fix': 'Enable etcd encryption for Kubernetes secrets.'}, {'id': 'external-secrets-unused', 'title': 'No external-secrets sync from the vault to Kubernetes', 'severity': 'low', 'category': 'storage', 'kind': 'eq', 'key': 'external_secrets_operator_used', 'values': ['false'], 'good': 'true', 'fix': 'Sync from the vault with External Secrets Operator instead of YAML secrets.'}, {'id': 'tls-keys-scattered', 'title': 'TLS private keys are scattered, not centrally managed', 'severity': 'high', 'category': 'storage', 'kind': 'eq', 'key': 'tls_private_keys_centrally_managed', 'values': ['false'], 'good': 'true', 'fix': 'Manage certificates/keys centrally with automated renewal.'}, {'id': 'vault-tls-off', 'title': 'Vault API does not use TLS', 'severity': 'critical', 'category': 'storage', 'kind': 'eq', 'key': 'vault_tls_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Serve the vault over TLS with a valid certificate.'}, {'id': 'vault-public', 'title': 'Vault is publicly exposed to the internet', 'severity': 'critical', 'category': 'storage', 'kind': 'eq', 'key': 'vault_publicly_exposed', 'values': ['true'], 'good': 'false', 'fix': 'Keep the vault private; reach it via VPN/private network.'}, {'id': 'auto-unseal-off', 'title': 'Vault auto-unseal with KMS/HSM is not used', 'severity': 'medium', 'category': 'storage', 'kind': 'eq', 'key': 'auto_unseal_with_kms', 'values': ['false'], 'good': 'true', 'fix': 'Use KMS/HSM auto-unseal so restarts do not need manual keys.'}, {'id': 'shared-secrets', 'title': 'Secrets are shared across teams/apps', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'shared_secrets_across_teams', 'values': ['true'], 'good': 'false', 'fix': 'One secret per app/team so revocation does not break everyone.'}, {'id': 'root-token-daily', 'title': 'Vault root token is used for daily work', 'severity': 'critical', 'category': 'access', 'kind': 'eq', 'key': 'vault_root_token_used_daily', 'values': ['true'], 'good': 'false', 'fix': 'Revoke the root token; use scoped policies, root only break-glass.'}, {'id': 'unseal-keys-shared', 'title': 'Unseal/recovery keys are held by one person', 'severity': 'critical', 'category': 'access', 'kind': 'eq', 'key': 'unseal_keys_shared_one_person', 'values': ['true'], 'good': 'false', 'fix': 'Split unseal keys among several trusted people (Shamir).'}, {'id': 'mfa-admins-off', 'title': 'MFA is not required for vault administrators', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'mfa_for_vault_admins', 'values': ['false'], 'good': 'true', 'fix': 'Require MFA for vault admin access.'}, {'id': 'least-privilege-off', 'title': 'Vault policies are not least-privilege', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'least_privilege_policies', 'values': ['false'], 'good': 'true', 'fix': 'Scope policies to the exact paths/apps each identity needs.'}, {'id': 'wildcard-policy', 'title': 'A vault policy allows a wildcard path (*)', 'severity': 'critical', 'category': 'access', 'kind': 'contains', 'key': 'vault_policy_path', 'values': ['*'], 'good': 'secret/data/team-app', 'fix': 'Replace wildcard policies with exact secret paths.'}, {'id': 'k8s-secret-rbac-wide', 'title': 'Kubernetes secret RBAC is overly wide', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'kubernetes_secret_rbac_wide', 'values': ['true'], 'good': 'false', 'fix': 'Limit who/what can read secrets per namespace.'}, {'id': 'leaver-access', 'title': "Leavers' secret access is not revoked promptly", 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'leaver_secret_access_revoked', 'values': ['false'], 'good': 'true', 'fix': 'Revoke access and rotate shared secrets when people leave.'}, {'id': 'dev-prod-shared', 'title': 'Dev and production share secrets', 'severity': 'critical', 'category': 'access', 'kind': 'eq', 'key': 'dev_and_prod_share_secrets', 'values': ['true'], 'good': 'false', 'fix': 'Separate secrets per environment; dev leaks must not hit prod.'}, {'id': 'personal-managers', 'title': 'Company secrets sit in personal password managers', 'severity': 'high', 'category': 'access', 'kind': 'eq', 'key': 'secrets_in_personal_password_managers', 'values': ['true'], 'good': 'false', 'fix': 'Keep company secrets in the company vault only.'}, {'id': 'ttl-long', 'title': 'Secret TTLs are longer than 90 days', 'severity': 'medium', 'category': 'rotation', 'kind': 'gt', 'key': 'secret_ttl_days', 'values': ['90'], 'good': '30', 'fix': 'Shorten TTLs; short-lived secrets limit leak damage.'}, {'id': 'rotation-off', 'title': 'Automatic secret rotation is off', 'severity': 'high', 'category': 'rotation', 'kind': 'eq', 'key': 'automatic_rotation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Automate rotation for database/cloud/API credentials.'}, {'id': 'rotation-overdue', 'title': 'Secrets are overdue for rotation', 'severity': 'high', 'category': 'rotation', 'kind': 'gt', 'key': 'secrets_overdue_for_rotation', 'values': ['0'], 'good': '0', 'fix': 'Rotate overdue secrets now and alert before due dates.'}, {'id': 'db-creds-static', 'title': 'Database credentials are static and long-lived', 'severity': 'medium', 'category': 'rotation', 'kind': 'eq', 'key': 'database_credentials_static', 'values': ['true'], 'good': 'false', 'fix': 'Use dynamic, short-lived database credentials from the vault.'}, {'id': 'cloud-keys-long-lived', 'title': 'Long-lived cloud access keys are in use', 'severity': 'high', 'category': 'rotation', 'kind': 'eq', 'key': 'long_lived_cloud_keys_in_use', 'values': ['true'], 'good': 'false', 'fix': 'Replace static cloud keys with short-lived role credentials.'}, {'id': 'api-keys-no-expiry', 'title': 'API keys never expire', 'severity': 'medium', 'category': 'rotation', 'kind': 'eq', 'key': 'api_keys_expire', 'values': ['false'], 'good': 'true', 'fix': 'Set expiry on API keys and rotate before they lapse.'}, {'id': 'expiry-alerts-off', 'title': 'No alerts before secrets expire', 'severity': 'medium', 'category': 'rotation', 'kind': 'eq', 'key': 'expiry_alerts_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Alert owners ahead of expiry to avoid outages and rushed fixes.'}, {'id': 'ci-secrets-unmasked', 'title': 'CI secrets are not masked in logs', 'severity': 'high', 'category': 'ci', 'kind': 'eq', 'key': 'ci_secrets_masked', 'values': ['false'], 'good': 'true', 'fix': 'Mask secrets in CI output and forbid echoing them.'}, {'id': 'ci-oidc-off', 'title': 'CI uses static keys instead of OIDC federation', 'severity': 'medium', 'category': 'ci', 'kind': 'eq', 'key': 'ci_oidc_federation_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Use OIDC federation so CI gets short-lived cloud credentials.'}, {'id': 'fork-pr-secrets', 'title': 'Secrets are exposed to fork pull-request builds', 'severity': 'critical', 'category': 'ci', 'kind': 'eq', 'key': 'secrets_exposed_to_fork_prs', 'values': ['true'], 'good': 'false', 'fix': 'Never give secrets to untrusted fork PR workflows.'}, {'id': 'build-logs-leak', 'title': 'Secrets have appeared in build logs', 'severity': 'high', 'category': 'ci', 'kind': 'eq', 'key': 'secrets_printed_in_build_logs', 'values': ['true'], 'good': 'false', 'fix': 'Rotate leaked secrets and fix the job that printed them.'}, {'id': 'image-secrets', 'title': 'Secrets are baked into container images', 'severity': 'high', 'category': 'ci', 'kind': 'eq', 'key': 'secrets_baked_into_images', 'values': ['true'], 'good': 'false', 'fix': 'Inject secrets at runtime; image layers are forever.'}, {'id': 'audit-log-off', 'title': 'Vault audit logging is off', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'vault_audit_logging_enabled', 'values': ['false'], 'good': 'true', 'fix': 'Enable audit devices; know who read every secret.'}, {'id': 'audit-shipping-off', 'title': 'Audit logs are not shipped to a SIEM', 'severity': 'medium', 'category': 'logging', 'kind': 'eq', 'key': 'audit_logs_shipped_to_siem', 'values': ['false'], 'good': 'true', 'fix': 'Ship audit logs off-box so tampering is visible.'}, {'id': 'root-use-alert-off', 'title': 'No alert on root-token use', 'severity': 'high', 'category': 'logging', 'kind': 'eq', 'key': 'alert_on_root_token_use', 'values': ['false'], 'good': 'true', 'fix': 'Alert immediately whenever the root token is used.'}, {'id': 'break-glass-missing', 'title': 'No break-glass procedure for vault emergencies', 'severity': 'medium', 'category': 'governance', 'kind': 'missing', 'key': 'break_glass_procedure', 'values': [], 'good': 'procedure-ref', 'fix': 'Document emergency access when the vault/IdP is down.'}, {'id': 'break-glass-untested', 'title': 'Break-glass procedure has never been tested', 'severity': 'low', 'category': 'governance', 'kind': 'eq', 'key': 'break_glass_tested', 'values': ['false'], 'good': 'true', 'fix': 'Test break-glass so it works during a real incident.'}, {'id': 'compromise-playbook-missing', 'title': 'No playbook for a leaked/compromised secret', 'severity': 'high', 'category': 'governance', 'kind': 'missing', 'key': 'secret_compromise_playbook', 'values': [], 'good': 'playbook-ref', 'fix': 'Write the revoke-and-rotate playbook before a leak happens.'}, {'id': 'audit-stale', 'title': 'Last secrets audit was over 12 months ago', 'severity': 'medium', 'category': 'governance', 'kind': 'gt', 'key': 'months_since_secrets_audit', 'values': ['12'], 'good': '6', 'fix': 'Audit secrets, access and rotation at least yearly.'}]

def canon(k):
    return k.strip().strip('"').strip("'").lower().replace("-", "_")


def redact(text):
    """Redact secret-looking values from evidence text."""
    if not text:
        return ""
    out = str(text)
    out = re.sub(
        r"(?i)\b([\w-]*(?:password|passwd|private_?key|preshared_?key|secret|"
        r"cookie|token|api_?key|credential|basic_auth)[\w-]*)\s*[=:]\s*\S+",
        r"\1=[REDACTED]", out)
    out = re.sub(r"[A-Za-z0-9+/]{40,}={0,2}", "[REDACTED]", out)
    return " ".join(out.split())[:220]


def parse(text):
    """Parse 'key = value' / 'key: value' / 'key value' lines into a dict."""
    data = {}
    for raw in (text or "").splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            continue
        line = line.split(" #", 1)[0].split(" ;", 1)[0].strip()
        if "=" in line:
            k, v = line.split("=", 1)
        elif ":" in line and "://" not in line:
            k, v = line.split(":", 1)
        else:
            parts = line.split(None, 1)
            k = parts[0]
            v = parts[1] if len(parts) > 1 else ""
        k = canon(k)
        v = v.strip().strip(",").strip('"').strip("'")
        if k:
            data.setdefault(k, []).append(v)
    return data


def _num(v):
    m = re.search(r"-?\d+(\.\d+)?", str(v).replace(",", ""))
    return float(m.group()) if m else None


def _triggered(rule, data):
    vals = data.get(canon(rule["key"]), [])
    kind = rule["kind"]
    targets = [str(t).lower() for t in rule["values"]]
    if kind == "missing":
        return not vals
    if kind == "missing_or_empty":
        return (not vals) or all(not v.strip() for v in vals)
    if kind == "present":
        return bool(vals)
    if kind == "duplicate":
        return len(vals) > 1
    if not vals:
        return False
    low = [v.lower().strip().strip('"').strip("'") for v in vals]
    if kind == "eq":
        return any(v in targets for v in low)
    if kind == "contains":
        return any(t in v for v in low for t in targets)
    if kind == "notin_contains":
        return not any(t in v for v in low for t in targets)
    if kind in ("lt", "gt"):
        lim = float(targets[0])
        for v in vals:
            n = _num(v)
            if n is None:
                continue
            if kind == "lt" and n < lim:
                return True
            if kind == "gt" and n > lim:
                return True
        return False
    return False


def audit_text(text, name="Audit"):
    """Audit config/posture text and return score, grade and findings."""
    text = text or ""
    data = parse(text)
    findings = []
    for rule in RULES:
        if _triggered(rule, data):
            vals = data.get(canon(rule["key"]), [])
            ev = f"{rule['key']}={vals[0]}" if vals else f"{rule['key']} is missing"
            findings.append({"id": rule["id"], "title": rule["title"],
                             "severity": rule["severity"], "category": rule["category"],
                             "fix": rule["fix"], "evidence": redact(ev)})
    if not text.strip():
        findings.append({"id": "empty-input", "title": "Empty input", "severity": "info",
                         "category": "input",
                         "fix": "Paste a config / answers to audit.", "evidence": ""})
    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["id"]))
    score = max(0, 100 - sum(SEVERITY_POINTS[f["severity"]] for f in findings))
    grade = "A" if score >= 90 else "B" if score >= 75 else "C" if score >= 60 else "D" if score >= 40 else "F"
    cats = {}
    for rule in RULES:
        cats.setdefault(rule["category"], {"total": 0, "failed": 0})
    for rule in RULES:
        cats[rule["category"]]["total"] += 1
    for f in findings:
        if f["category"] in cats:
            cats[f["category"]]["failed"] += 1
    for c in cats.values():
        c["score"] = round(100 * (c["total"] - c["failed"]) / c["total"]) if c["total"] else 100
    return {"name": name or "Audit", "score": score, "grade": grade,
            "findings": findings, "categories": cats,
            "summary": {"keys_found": len(data), "rules_checked": len(RULES),
                        "findings": len(findings)}}
