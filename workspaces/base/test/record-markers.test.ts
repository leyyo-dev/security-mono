import { describe, test } from 'vitest';
import { strict as assert } from 'node:assert';
import { testMatch } from '@leyyo/core/testing';
import {
  Boundary,
  Classification,
  ContainsRecord,
  Owner,
  Parent,
  recordMarking,
} from '@leyyo/security';

class Task {
  @Owner()
  ownerId?: string;
  @Parent()
  projectId?: string;
}

@ContainsRecord(Task)
@ContainsRecord(() => Comment)
class Project {
  @Owner()
  ownerId?: string;
  @Classification()
  tag?: string;
  @Boundary('location')
  locationId?: string;
  @Boundary('customer')
  customerId?: string;
}

class Comment {
  @Parent()
  parentId?: string;
}

class SubProject extends Project {
  @Parent()
  parentId?: string;
}

describe('record markers', () => {
  test('[security-t97] the reader gives the fields of each marker and the contained classes', () => {
    testMatch.same(recordMarking.of(Project), {
      owner: 'ownerId',
      parent: undefined,
      classification: 'tag',
      boundaries: { location: 'locationId', customer: 'customerId' },
      contains: testMatch.someOf([Task, Comment]),
    });
    assert.equal(recordMarking.of(Project).contains.length, 2);
    testMatch.like(recordMarking.of(Task), { owner: 'ownerId', parent: 'projectId' });
    assert.equal(recordMarking.of(Project), recordMarking.of(Project));
  });

  test('[security-t241] the boundaries hold only the marked models: an IAM model such as constructor finds no field', () => {
    const { boundaries } = recordMarking.of(Project);
    for (const model of ['constructor', 'toString', '__proto__', 'hasOwnProperty']) {
      assert.equal(boundaries[model], undefined, model);
    }
    assert.equal(boundaries['location'], 'locationId');
  });

  test('[security-t98] a subclass keeps the markers of its parent class', () => {
    testMatch.like(recordMarking.of(SubProject), {
      owner: 'ownerId',
      parent: 'parentId',
      contains: testMatch.someOf([Task, Comment]),
    });
    assert.equal(recordMarking.isMarked(SubProject), true);
    class Plain {
      name?: string;
    }
    assert.equal(recordMarking.isMarked(Plain), false);
  });

  test('[security-t99] a marker on two fields, an empty model or a missing class is a developer error', () => {
    class TwoOwners {
      @Owner()
      a?: string;
      @Owner()
      b?: string;
    }
    assert.throws(
      () => recordMarking.of(TwoOwners),
      testMatch.error({ code: 'leyyo.security.record.marker-twice' }),
    );
    class TwoLocations {
      @Boundary('location')
      a?: string;
      @Boundary('location')
      b?: string;
    }
    assert.throws(
      () => recordMarking.of(TwoLocations),
      testMatch.error({ code: 'leyyo.security.record.marker-twice' }),
    );
    assert.throws(() => Boundary(''), testMatch.error({ code: 'leyyo.security.record.no-model' }));
    assert.throws(
      () => ContainsRecord(undefined as never),
      testMatch.error({ code: 'leyyo.security.record.no-class' }),
    );
  });
});
