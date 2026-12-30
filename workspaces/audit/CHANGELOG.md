# Changelog

## 2.0.3 (2026-12-30)

security: sessions, tokens and users the center revokes (security-399), the catalog of what a service checks (security-400), audit kind hold

## 2.0.2 (2026-12-30)

security: the tenant of the call from a verified claim (SECURITY_JWT_TENANT_CLAIM) or the verifier of a key or a password; audit events name it (caller-507)

## 2.0.1 (2026-12-30)

audit: sign-ins, sign-outs and settings changed from the hub are recorded; an event tells a digest of the session, never its id; passport tells refused sign-ins (security-395)

## 2.0.0 (2026-12-30)

audit: @leyyo/security-audit, the audit events of a service handed over one way; @Audited, audit.record, refused calls, delivery through an outbox (security-392, security-393, security-394)
