# Changelog

## 2.0.67 (2026-12-30)

security: a revoked session or token is told to what keeps calls open (websocket-272)

## 2.0.66 (2026-12-30)

security: sessions, tokens and users the center revokes (security-399), the catalog of what a service checks (security-400), audit kind hold

## 2.0.65 (2026-12-29)

security: the field rules kept per class; one warning per class for the routes without a rule

## 2.0.64 (2026-12-28)

leyyo build and leyyo extract in place of the build chain and leyyo gen (cli-1087)

## 2.0.63 (2026-12-28)

jobs of queue and delayed take the security middleware again; RecordClassRef and ContainsRecord name the record rules (common-2286); leyyo extract in the hints (cli-1087)

## 2.0.62 (2026-12-28)

the leyyo files stand in src/leyyo/ and names are FQN.of (fil.2); the system files are the ones every repository shares (tol.3.1); every lint rule of leyyo is on

## 2.0.61 (2026-12-27)

security: HasRole, DenyRole, HasGroup and DenyGroup keep RoleName and GroupName in the published types, so SecurityNames reaches the rules (nvl-1032, security-t386)

## 2.0.60 (2026-12-26)

security: under the default deny a path field stays open like a key, its own rules still hold (nvl-1017, security-t384, t385)

## 2.0.58 (2026-12-25)

security: field rules, facets, record markers and @FieldAccess hold in types made from a class (security-t379..t383)

## 2.0.57 (2026-12-25)

security: the test of many rows has time enough under coverage

## 2.0.56 (2026-12-25)

security: @Authorize checks the records in the fields of a record; claims, remote keys and sign-in hold on failures

## 2.0.55 (2026-12-25)

security: SECURITY_TRUSTED_ACTORS takes the baggage of a user token exchanged by a listed service (security-t311 to security-t313)

## 2.0.50 (2026-12-24)

a self-securing rule on a controller stays under a method's @Public (core 2.0.277)

## 2.0.49 (2026-12-23)

a rule that secures its route by itself is no caller rule: a signed webhook starts under @leyyo/security (nvl-t1005)

## 2.0.48 (2026-12-23)

the project group's fix text names dist/leyyo.summary.json

## 2.0.47 (2026-12-18)

security: claims mappers per identity provider, token grants, Passport-style sign-in, mcp context (security-5)

## 2.0.46 (2026-12-17)

Check at start that @Policy('fqn') names a record (security-262)

## 2.0.45 (2026-12-17)

Record and field rules on interface DTOs: @Policy by FQN (security-185, security-186)

## 2.0.44 (2026-12-17)

Refuse credentials sent in plain text (PlainTextCredentialsError)

## 2.0.43 (2026-12-16)

Add permissionLoad and subjectLoad with a replaceable apply

## 2.0.42 (2026-12-16)

Security: api-key sources per scheme; schemes described to the API documents (security-6)

## 2.0.41 (2026-12-16)

@leyyo/security/testing: TestSecurityProvider for secured routes without a JWT (security-177)

## 2.0.40 (2026-12-16)

@GateHandler of a unit loaded after the start registers its gate (security-217)

## 2.0.39 (2026-12-14)

Judge a caller given for another viewer by its own grants; a deny without a provider asks denyPermission (security-220)

## 2.0.38 (2026-12-14)

Check the field rules of Set and Map elements; a changed Set or Map is never taken as the same (security-205)

## 2.0.37 (2026-12-14)

Look records, gates and boundaries up by own keys only (security-203, security-204)

## 2.0.36 (2026-12-14)

Name the external standards the code follows with @see tags (common-155)

## 2.0.35 (2026-12-11)

security: trust baggage from machine-token calls

## 2.0.34 (2026-12-07)

Docs: a null on a field whose type has no null reads as left out in the input check

## 2.0.33 (2026-12-03)

Document policyOf

## 2.0.32 (2026-12-03)

Check the write rules of a handler input by its write (common-1726)
