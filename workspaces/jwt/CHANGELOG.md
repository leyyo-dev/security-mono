# Changelog

## 2.0.22 (2026-12-14)

Refuse JWT algorithms that do not fit the key; a token the key cannot verify is a 401, not a 503 (security-200)

## 2.0.21 (2026-12-14)

Name the external standards the code follows with @see tags (common-155)

## 2.0.20 (2026-12-03)

Raise the @leyyo/security peer of security-jwt to the version it imports from
