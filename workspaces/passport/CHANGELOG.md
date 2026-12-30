# Changelog

## 2.0.7 (2026-12-30)

audit: sign-ins, sign-outs and settings changed from the hub are recorded; an event tells a digest of the session, never its id; passport tells refused sign-ins (security-395)

## 2.0.6 (2026-12-28)

leyyo build and leyyo extract in place of the build chain and leyyo gen (cli-1087)

## 2.0.5 (2026-12-28)

jobs of queue and delayed take the security middleware again; RecordClassRef and ContainsRecord name the record rules (common-2286); leyyo extract in the hints (cli-1087)

## 2.0.4 (2026-12-28)

the leyyo files stand in src/leyyo/ and names are FQN.of (fil.2); the system files are the ones every repository shares (tol.3.1); every lint rule of leyyo is on

## 2.0.3 (2026-12-25)

security: @Authorize checks the records in the fields of a record; claims, remote keys and sign-in hold on failures

## 2.0.0 (2026-12-18)

security: claims mappers per identity provider, token grants, Passport-style sign-in, mcp context (security-5)
