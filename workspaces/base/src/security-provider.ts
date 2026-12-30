import {
  AUTH_SCHEME,
  config,
  DeveloperError,
  GROUPS,
  PERMISSIONS,
  Provider,
  ProviderSetup,
  ROLES,
  type HandlerContext,
} from '@leyyo/core';
import { SecurityConfig } from './config/security.config.ts';
import type { AuthScheme } from './auth-schemes.ts';
import type { ClaimsMapper } from './claims-mappers.ts';
import type { FacetQuestion } from './facet-resolution.ts';
import type { GateCheck } from './gates.ts';
import type { PermissionScope } from './permission-evaluation.ts';
import type { PolicySubject } from './policy.ts';
import type { RecordQuestion, RecordSubject } from './record-access.ts';

/** The Leyyo options of every security provider (`.security(...)`). */
export interface SecurityOptions {
  /**
   * The schemes of a bare `@Authenticate()`; `['jwt']` when not given. Every name must be a scheme
   * of the provider or of `schemes`, checked at start.
   */
  readonly defaultSchemes?: readonly string[];
  /**
   * Schemes added to the provider's own (`basicAuth.scheme(...)`, `apiKeyAuth.scheme(...)`, a
   * scheme of the application), by name. A name the provider has already is a `DeveloperError`.
   */
  readonly schemes?: Readonly<Record<string, AuthScheme>>;
  /**
   * The claims mapper of each identity provider whose tokens carry grants, by issuer (`iss`):
   * `{ 'https://id.acme.example/realms/acme': claimsMappers.keycloak() }`. Read by
   * `tokenGrants.of(ctx)`; nothing is written to `PERMISSIONS`, `ROLES` or `GROUPS` unless
   * `loadPermissions` hands them over.
   */
  readonly claimsMappers?: Readonly<Record<string, ClaimsMapper>>;
}

/** The options a security setup collects, by setup method. */
export interface SecuritySetupOptions {
  readonly security?: SecurityOptions;
}

/**
 * What IAM grants the caller, answered by `loadPermissions`; a list left out is written empty
 * (the groups keep what a scheme wrote from the token).
 */
export interface CallerGrants {
  /** Written to `PERMISSIONS`. */
  readonly permissions?: readonly string[];
  /** Written to `ROLES`. */
  readonly roles?: readonly string[];
  /** Written to `GROUPS`. */
  readonly groups?: readonly string[];
}

/**
 * The setup of a security provider: `.security(...)`, the technology's own method, `.attach()`.
 * Setups of providers built on it extend it (`JwtSecuritySetup extends SecuritySetup`).
 */
export class SecuritySetup<
  P extends SecurityProvider,
  O extends SecuritySetupOptions = SecuritySetupOptions,
> extends ProviderSetup<P, O> {
  /** The options every security provider takes. */
  security(options: SecurityOptions): this {
    return this.set('security', options);
  }
}

/** The scheme name of a bare `@Authenticate()` when `defaultSchemes` is not given. */
const DEFAULT_SCHEMES: readonly string[] = Object.freeze(['jwt']);

/**
 * The provider of the `security` area: one object that answers every security decorator that
 * needs code, one method per decorator, named after it (`@LoadPermissions` -> `loadPermissions`).
 * A method with a default works without being overridden (the comparisons of names); a method
 * without one (`loadPermissions`, `loadSubject`, `recordSubject`, `verifyBinding`) must be
 * overridden when its decorator is used, or the start fails. Providers build on each other by
 * inheritance: `JwtSecurityProvider` of `@leyyo/security-jwt` adds the `jwt` scheme, and the
 * provider of a product extends it with the answers of its IAM. The application attaches one:
 * `JwtSecurityProvider.create().jwt({ ... }).security({ defaultSchemes: ['jwt'] }).attach()`.
 */
export abstract class SecurityProvider<N = unknown> extends Provider<N> {
  readonly area = 'security';
  /** The schemes of a bare `@Authenticate()`. */
  readonly defaultSchemes: readonly string[];
  private readonly _added: Readonly<Record<string, AuthScheme>>;
  private readonly _claimsMappers: ReadonlyMap<string, ClaimsMapper>;
  private _schemes: ReadonlyMap<string, AuthScheme> | undefined;

  /** Takes the technology, the name and the options every security provider shares. */
  protected constructor(tech: string, name: string | undefined, options: SecurityOptions = {}) {
    super(tech, name);
    this.defaultSchemes = Object.freeze([...(options.defaultSchemes ?? DEFAULT_SCHEMES)]);
    this._added = { ...options.schemes };
    this._claimsMappers = new Map(Object.entries(options.claimsMappers ?? {}));
  }

  /**
   * The schemes `@Authenticate` chooses from: the provider's own (`schemes()`) and those of
   * `.security({ schemes })`, by name. Built once, on the first read.
   * @throws {DeveloperError} `leyyo.security.auth.scheme-set` when a name is given twice.
   */
  get schemeMap(): ReadonlyMap<string, AuthScheme> {
    if (this._schemes === undefined) {
      const map = new Map(Object.entries(this.schemes()));
      for (const [name, scheme] of Object.entries(this._added)) {
        if (map.has(name)) {
          throw new DeveloperError(
            'leyyo.security.auth.scheme-set',
            `The scheme ${name} is given twice`,
            {
              scheme: name,
              provider: this.label,
              hint: 'One name stands for one way of reading and verifying credentials; the provider has its own scheme of this name.',
              fix: `Drop ${name} from .security({ schemes }), or add yours under another name.`,
            },
          );
        }
        map.set(name, scheme);
      }
      this._schemes = map;
    }
    return this._schemes;
  }

  /** The provider's own schemes, by name (`{ jwt: ... }`); none by default. */
  schemes(): Readonly<Record<string, AuthScheme>> {
    return {};
  }

  /**
   * The claims mapper of the tokens of an issuer (`tokenGrants.of`): the one of
   * `.security({ claimsMappers })` by default. A product's provider overrides it to know its
   * identity provider without a setting.
   */
  claimsMapper(issuer: string): ClaimsMapper | undefined {
    return this._claimsMappers.get(issuer);
  }

  /**
   * `@LoadPermissions`: what IAM grants the caller, written (by `permissionLoad`) to `PERMISSIONS`, `ROLES` and
   * `GROUPS`; `false` answers 403, a thrown error (IAM down) passes as it is. Should cache. No
   * default: a provider whose application uses `@LoadPermissions` must override it.
   */
  loadPermissions(ctx: HandlerContext): CallerGrants | false | Promise<CallerGrants | false> {
    throw notImplemented(this, 'loadPermissions', ctx.host.name);
  }

  /**
   * Forgets the grants kept for a user, so the next `loadPermissions` asks IAM again: called on
   * every pod when the central application revokes them (`revocations`, kind `grants`). Does
   * nothing by default; a provider that caches what `loadPermissions` answers overrides it.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the default keeps nothing; an override reads it
  dropGrants(_userId: string): void | Promise<void> {
    // Nothing is kept here.
  }

  /**
   * `@LoadSubject`: the caller as policies see it, written to `SUBJECT`; `false` answers 403. No
   * default.
   */
  loadSubject(ctx: HandlerContext): PolicySubject | false | Promise<PolicySubject | false> {
    throw notImplemented(this, 'loadSubject', ctx.host.name);
  }

  /**
   * `@HasPermission`, the field rules and `permissionCheck` of leyyo/core: whether the caller
   * holds `action` on `resource` (the `@Resource` of the class, a project group for `this:`;
   * `undefined` when the permission names it all). The default compares names in `PERMISSIONS`:
   * `<resource>:<action>`, the action alone without a resource, `glo:<action>` for every
   * resource. A grant that carries gates should allow only when `gates.passes(...)` does.
   */
  hasPermission(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    const permissions = scope.find(PERMISSIONS) ?? [];
    return (
      permissions.includes(resource === undefined ? action : `${resource}:${action}`) ||
      permissions.includes(`glo:${action}`)
    );
  }

  /**
   * `@DenyPermission` and the `permission` of `@Deny*` field rules: whether the caller holds the
   * denied permission; `hasPermission` by default. With the default `hasPermission`, an
   * authenticated caller whose `PERMISSIONS` were never loaded is a developer error, not a caller
   * without the permission: a deny must not pass because nothing was read. The field rules catch
   * it and deny the field (`fieldAccess`); an endpoint rule answers 500.
   * @throws {DeveloperError} `leyyo.security.auth.grants-not-loaded`.
   */
  denyPermission(action: string, resource: string | undefined, scope: PermissionScope): boolean {
    if (this.hasPermission === SecurityProvider.prototype.hasPermission) {
      this._requireLoaded(PERMISSIONS, scope, 'DenyPermission', 'hasPermission');
    }
    return this.hasPermission(action, resource, scope);
  }

  /** `@HasRole` and the `role` of field rules: whether the caller holds one of the roles (`ROLES`). */
  hasRole(roles: readonly string[], scope: PermissionScope): boolean {
    const held = scope.find(ROLES) ?? [];
    return roles.some((r) => held.includes(r));
  }

  /**
   * `@DenyRole` and the `role` of `@Deny*` field rules: whether the caller holds one of the denied
   * roles; `hasRole` by default, which refuses an authenticated caller whose `ROLES` were never
   * loaded, like `denyPermission`.
   * @throws {DeveloperError} `leyyo.security.auth.grants-not-loaded`.
   */
  denyRole(roles: readonly string[], scope: PermissionScope): boolean {
    if (this.hasRole === SecurityProvider.prototype.hasRole) {
      this._requireLoaded(ROLES, scope, 'DenyRole', 'hasRole');
    }
    return this.hasRole(roles, scope);
  }

  /** `@HasGroup` and the `group` of field rules: whether the caller is in one of the groups (`GROUPS`). */
  hasGroup(groups: readonly string[], scope: PermissionScope): boolean {
    const held = scope.find(GROUPS) ?? [];
    return groups.some((g) => held.includes(g));
  }

  /**
   * `@DenyGroup` and the `group` of `@Deny*` field rules: whether the caller is in one of the
   * denied groups; `hasGroup` by default, which refuses an authenticated caller whose `GROUPS` were
   * never loaded, like `denyPermission`.
   * @throws {DeveloperError} `leyyo.security.auth.grants-not-loaded`.
   */
  denyGroup(groups: readonly string[], scope: PermissionScope): boolean {
    if (this.hasGroup === SecurityProvider.prototype.hasGroup) {
      this._requireLoaded(GROUPS, scope, 'DenyGroup', 'hasGroup');
    }
    return this.hasGroup(groups, scope);
  }

  /**
   * Whether the schemes write `GROUPS` from the token at authentication, so the group rules need
   * no `@LoadPermissions` in their chain (checked at start); `false` by default.
   * `JwtSecurityProvider` answers `true` when `groupsClaim` is set.
   */
  groupsFromToken(): boolean {
    return false;
  }

  /**
   * `@Facet`: whether the caller may do the operation on the facet, decided by data (the grants
   * of a product). Every facet is closed by default.
   */
  // eslint-disable-next-line @typescript-eslint/no-unused-vars -- the default closes every facet; an override reads it
  facet(_question: FacetQuestion): boolean {
    return false;
  }

  /**
   * `@AuthorizeQuery` and `@AuthorizeRecord`: the caller as the record rules see it for one action
   * on one record class (from the IAM snapshot of the user); `'all'` when no rule applies,
   * `'none'` when the caller may act on no record. No default.
   */
  recordSubject(
    question: RecordQuestion,
  ): RecordSubject | 'all' | 'none' | Promise<RecordSubject | 'all' | 'none'> {
    throw notImplemented(this, 'recordSubject', question.cls.name);
  }

  /**
   * `@Gate`: the gates the provider brings (`mfa-recent`, `work-hours`, ...), by name, next to the
   * `@GateHandler` methods of the application; none by default.
   */
  gates(): Readonly<Record<string, GateCheck>> {
    return {};
  }

  /**
   * `@AllowM2m` and `@RequireM2m`: whether the claims are of a machine (a client with no user).
   * By default a `sub` equal to `azp` / `client_id`, or no `sub` when `SECURITY_IS_SUBLESS_MACHINE`
   * is on (off by default).
   * @see RFC 7519 4.1.2
   */
  isMachine(claims: Readonly<Record<string, unknown>>): boolean {
    const sub = claims['sub'];
    if (sub === undefined) {
      return config.isLoaded && config.get(SecurityConfig).isSublessMachine;
    }
    const client = claims['azp'] ?? claims['client_id'];
    return client !== undefined && sub === client;
  }

  /**
   * `@RequireBoundToken`: whether the proof of a bound token holds (a DPoP proof, the client
   * certificate of mTLS); a `cnf` claim alone proves nothing. No default.
   * @see RFC 8705 3.1
   */
  verifyBinding(ctx: HandlerContext, cnf: Readonly<Record<string, unknown>>): boolean {
    throw notImplemented(this, 'verifyBinding', ctx.host.name, Object.keys(cnf).join(','));
  }

  /**
   * Refuses a deny rule that would read a list of grants that was never written for an
   * authenticated caller: the default answers read a missing list as empty, so the deny would
   * pass. Without a caller (no `AUTH_SCHEME`: an anonymous call, work outside a call) there are no
   * grants to deny by.
   */
  private _requireLoaded(
    token: typeof PERMISSIONS,
    scope: PermissionScope,
    rule: string,
    answer: string,
  ): void {
    if (scope.find(token) !== undefined || scope.find(AUTH_SCHEME) === undefined) {
      return;
    }
    throw new DeveloperError(
      'leyyo.security.auth.grants-not-loaded',
      `@${rule} reads ${token.fqn}, which was never loaded for the caller`,
      {
        rule,
        // Not `token`: logs redact a param of that name.
        list: token.fqn,
        provider: this.label,
        hint: 'Permissions, roles and groups are written by @LoadPermissions; a deny rule that reads none would let a caller who holds the denied grant through.',
        fix: `Put @LoadPermissions() in the chain of the route (or for the app: pipeline.use(registry.get(LoadPermissions))), or override ${answer} to read the grants from where your IAM keeps them.`,
      },
    );
  }
}

/** A method without a default called on a provider that did not override it. */
function notImplemented(
  value: SecurityProvider,
  method: string,
  where: string,
  detail?: string,
): DeveloperError {
  return new DeveloperError(
    'leyyo.security.provider.missing-hook',
    `The security provider ${value.label} does not answer ${method}`,
    {
      provider: value.label,
      method,
      where,
      ...(detail === undefined || detail === '' ? {} : { detail }),
      hint: 'The decorator that asks it has no default answer; its provider must give one, usually the provider of your IAM.',
      fix: `Attach a provider that overrides ${method} (extend the provider you use and override it).`,
    },
  );
}
