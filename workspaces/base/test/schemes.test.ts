import { afterEach, describe, expect, it } from 'vitest';
import {
  AUTH_CLAIMS,
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  PipelineSettings,
  type AnyClass,
  type DeveloperError,
  type HandlerContext,
} from '@leyyo/core';
import { Authenticate, authSchemes, CredentialsInvalidError } from '@leyyo/security';

const hostDef = defineHost({ fqn: 'schemes-test.Api', context: 'http' });
const Api = hostDef.factory(() => hostDef.decorate());
const getDef = defineEndpoint<string>({ fqn: 'schemes-test.Get', context: 'http' });
const Get = getDef.factory((path: string) => getDef.decorate(path));

type Raw = Record<string, string | undefined>;

/** A scheme reading `raw[name]`; the credential `bad` is refused. */
function scheme(name: string) {
  return {
    extract: (ctx: HandlerContext) => (ctx.raw as Raw | undefined)?.[name],
    verify: (credential: string, ctx: HandlerContext) => {
      if (credential === 'bad') {
        throw new CredentialsInvalidError();
      }
      ctx.set(AUTH_CLAIMS, { sub: credential });
    },
  };
}

@Api()
class SchemeApi {
  @Get('/both')
  @Authenticate('jwt', 'api-key')
  both(): string {
    return 'both';
  }

  @Get('/plain')
  @Authenticate()
  plain(): string {
    return 'plain';
  }
}

function run(member: string, raw: Raw, cls: AnyClass = SchemeApi) {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline: new PipelineSettings(),
  }).invoke(raw);
}

afterEach(() => {
  authSchemes.$testReset();
});

describe('[11.1] authentication schemes', () => {
  it('[11.1.1] the one credential of the listed schemes decides; none is 401, two are 400', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    expect(await run('both', { jwt: 'u1' })).toMatchObject({ ok: true });
    expect(await run('both', { 'api-key': 'k1' })).toMatchObject({ ok: true });
    expect(await run('both', {})).toMatchObject({ status: 401 });
    expect(await run('both', { jwt: 'u1', 'api-key': 'k1' })).toMatchObject({
      status: 400,
      body: { name: 'leyyo.security.MultipleCredentialsError' },
    });
  });

  it('[11.1.2] an invalid credential never falls through to the next scheme', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    expect(await run('both', { jwt: 'bad' })).toMatchObject({
      status: 401,
      body: { name: 'leyyo.security.CredentialsInvalidError' },
    });
  });

  it('[11.1.3] a bare @Authenticate() uses the defaults', async () => {
    authSchemes.register('jwt', scheme('jwt'));
    authSchemes.register('api-key', scheme('api-key'));
    expect(authSchemes.defaults).toEqual(['jwt']);
    expect(await run('plain', { 'api-key': 'k1' })).toMatchObject({ status: 401 });
    authSchemes.useDefaults('api-key');
    expect(await run('plain', { 'api-key': 'k1' })).toMatchObject({ ok: true });
  });

  it('[11.1.4] an unknown scheme fails at start; a name is registered once', () => {
    authSchemes.register('jwt', scheme('jwt'));
    expect(() => {
      authSchemes.verify();
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.auth.unknown-scheme' }) as DeveloperError,
    );
    authSchemes.register('api-key', scheme('api-key'));
    authSchemes.verify();
    expect(() => {
      authSchemes.register('jwt', scheme('jwt'));
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.auth.scheme-set' }) as DeveloperError,
    );
    expect(() => {
      authSchemes.useDefaults();
    }).toThrow(
      expect.objectContaining({ code: 'leyyo.security.auth.no-scheme' }) as DeveloperError,
    );
  });
});
