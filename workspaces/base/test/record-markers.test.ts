import { describe, expect, it } from 'vitest';
import type { DeveloperError } from '@leyyo/core';
import { Boundary, Classification, Contains, Owner, Parent, recordMarking } from '@leyyo/security';

class Task {
  @Owner() ownerId?: string;
  @Parent() projectId?: string;
}

@Contains(Task)
@Contains(() => Comment)
class Project {
  @Owner() ownerId?: string;
  @Classification() tag?: string;
  @Boundary('location') locationId?: string;
  @Boundary('customer') customerId?: string;
}

class Comment {
  @Parent() parentId?: string;
}

class SubProject extends Project {
  @Parent() parentId?: string;
}

describe('[13.1] record markers', () => {
  it('[13.1.1] the reader gives the fields of each marker and the contained classes', () => {
    expect(recordMarking.of(Project)).toEqual({
      owner: 'ownerId',
      parent: undefined,
      classification: 'tag',
      boundaries: { location: 'locationId', customer: 'customerId' },
      contains: expect.arrayContaining([Task, Comment]) as unknown,
    });
    expect(recordMarking.of(Project).contains).toHaveLength(2);
    expect(recordMarking.of(Task)).toMatchObject({ owner: 'ownerId', parent: 'projectId' });
    expect(recordMarking.of(Project)).toBe(recordMarking.of(Project));
  });

  it('[13.1.2] a subclass keeps the markers of its parent class', () => {
    expect(recordMarking.of(SubProject)).toMatchObject({
      owner: 'ownerId',
      parent: 'parentId',
      contains: expect.arrayContaining([Task, Comment]) as unknown,
    });
    expect(recordMarking.isMarked(SubProject)).toBe(true);
    class Plain {
      name?: string;
    }
    expect(recordMarking.isMarked(Plain)).toBe(false);
  });

  it('[13.1.3] a marker on two fields, an empty model or a missing class is a developer error', () => {
    class TwoOwners {
      @Owner() a?: string;
      @Owner() b?: string;
    }
    expect(() => recordMarking.of(TwoOwners)).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.marker-twice' }) as DeveloperError,
    );
    class TwoLocations {
      @Boundary('location') a?: string;
      @Boundary('location') b?: string;
    }
    expect(() => recordMarking.of(TwoLocations)).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.marker-twice' }) as DeveloperError,
    );
    expect(() => Boundary('')).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.no-model' }) as DeveloperError,
    );
    expect(() => Contains(undefined as never)).toThrow(
      expect.objectContaining({ code: 'leyyo.security.record.no-class' }) as DeveloperError,
    );
  });
});
