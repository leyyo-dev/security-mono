import {
  compileHandler,
  Container,
  defineEndpoint,
  defineHost,
  PipelineSettings,
  type AnyClass,
} from '@leyyo/core';

/**
 * Defines the HTTP host and endpoint decorators of a test file under its own FQNs:
 * `const { Api, Get } = httpFixture('claims-test')`, then `@Api()` and `@Get('/path')`.
 */
export function httpFixture(prefix: string) {
  const hostDef = defineHost({ fqn: `${prefix}.Api`, context: 'http' });
  const getDef = defineEndpoint<string>({ fqn: `${prefix}.Get`, context: 'http' });
  return {
    Api: hostDef.factory(() => hostDef.decorate()),
    Get: getDef.factory((path: string) => getDef.decorate(path)),
  };
}

/** Compiles the handler of a method with its own container and runs it with the raw input. */
export function invokeHandler(
  cls: AnyClass,
  member: string,
  raw: unknown,
  pipeline = new PipelineSettings(),
): ReturnType<ReturnType<typeof compileHandler>['invoke']> {
  return compileHandler(cls, member, {
    container: new Container({ classes: [cls] }),
    pipeline,
  }).invoke(raw);
}
