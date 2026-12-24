import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';
import { testMatch } from '@leyyo/core/testing';

const here = dirname(fileURLToPath(import.meta.url));

/**
 * The errors tsc gives for `text`, a file of this folder compiled alone with the workspace's
 * options: its `declare module` reaches no other file of the tests.
 */
function diagnosticsOf(text: string): { code: number; text: string }[] {
  const parsed = ts.getParsedCommandLineOfConfigFile(
    join(here, '..', 'tsconfig.json'),
    {},
    {
      ...ts.sys,
      onUnRecoverableConfigFileDiagnostic: () => undefined,
    },
  );
  assert.ok(parsed !== undefined);
  const file = join(here, 'role-names.virtual.ts');
  const options: ts.CompilerOptions = { ...parsed.options, noEmit: true, skipLibCheck: true };
  const host = ts.createCompilerHost(options);
  const getSourceFile = host.getSourceFile.bind(host);
  host.getSourceFile = (name, version, ...rest) =>
    name === file
      ? ts.createSourceFile(name, text, version)
      : getSourceFile(name, version, ...rest);
  const fileExists = host.fileExists.bind(host);
  host.fileExists = (name) => name === file || fileExists(name);
  const program = ts.createProgram([file], options, host);
  const source = program.getSourceFile(file);
  return [
    ...program.getSyntacticDiagnostics(source),
    ...program.getSemanticDiagnostics(source),
  ].map((d) => ({
    code: d.code,
    text:
      source === undefined || d.start === undefined
        ? ''
        : text.slice(d.start, d.start + (d.length ?? 0)),
  }));
}

const RULES = `
import '@leyyo/core';
import { DenyGroup, DenyRole, HasGroup, HasRole } from '@leyyo/security';

export class Orders {
  @HasRole('admin')
  list(): void {}

  @HasRole('admn')
  remove(): void {}

  @DenyRole('clerk', 'gest')
  close(): void {}

  @HasGroup('staff')
  @DenyGroup('partnrs')
  open(): void {}
}
`;

describe('role and group names', () => {
  test('[security-t290] the names the application declares in SecurityNames are the only ones the rules take', () => {
    const found = diagnosticsOf(
      `${RULES}
declare module '@leyyo/security' {
  interface SecurityNames {
    roles: 'admin' | 'clerk' | 'guest';
    groups: 'staff' | 'partners';
  }
}
`,
    );
    testMatch.same(found, [
      { code: 2345, text: "'admn'" },
      { code: 2345, text: "'gest'" },
      { code: 2345, text: "'partnrs'" },
    ]);
  }, 60_000);

  test('[security-t291] without SecurityNames every text compiles; roles alone leave the groups open', () => {
    testMatch.same(diagnosticsOf(RULES), []);
    const rolesOnly = diagnosticsOf(
      `${RULES}
declare module '@leyyo/security' {
  interface SecurityNames {
    roles: 'admin' | 'clerk' | 'guest';
  }
}
`,
    );
    testMatch.same(rolesOnly, [
      { code: 2345, text: "'admn'" },
      { code: 2345, text: "'gest'" },
    ]);
  }, 60_000);
});
