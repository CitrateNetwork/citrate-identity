/**
 * R-2 (0.6.2 devnet): schema creation at boot is serialized in the process, and a create that
 * loses to another process is re-run (it then finds the object made). Red first.
 */
import { describe, expect, it } from 'vitest';

import { isConcurrentCreateError, serializeSchema } from '../src/pg-schema.js';

const pgError = (code: string, constraint?: string): Error =>
  Object.assign(new Error(`pg ${code}`), { code, ...(constraint ? { constraint } : {}) });

const tick = (ms = 5): Promise<void> => new Promise((r) => setTimeout(r, ms));

describe('serializeSchema', () => {
  it('runs one schema step at a time across the whole process', async () => {
    let inside = 0;
    let most = 0;
    const step = async (): Promise<void> => {
      inside += 1;
      most = Math.max(most, inside);
      await tick();
      inside -= 1;
    };
    await Promise.all(Array.from({ length: 8 }, () => serializeSchema(step)));
    expect(most).toBe(1);
  });

  it('a step that calls another schema step inside it does not wait on itself', async () => {
    const order: string[] = [];
    await serializeSchema(async () => {
      order.push('outer');
      await serializeSchema(async () => {
        order.push('inner');
      });
    });
    expect(order).toEqual(['outer', 'inner']);
  });

  it('re-runs a step that lost a create race, and returns its result', async () => {
    let calls = 0;
    const r = await serializeSchema(
      async () => {
        calls += 1;
        if (calls === 1) throw pgError('23505', 'pg_type_typname_nsp_index');
        if (calls === 2) throw pgError('42P07');
        return 'made';
      },
      { baseDelayMs: 1 },
    );
    expect(r).toBe('made');
    expect(calls).toBe(3);
  });

  it('does not re-run any other failure, and gives up on a race after its attempts', async () => {
    let calls = 0;
    await expect(
      serializeSchema(async () => {
        calls += 1;
        throw pgError('28P01');
      }),
    ).rejects.toThrow('pg 28P01');
    expect(calls).toBe(1);

    calls = 0;
    await expect(
      serializeSchema(
        async () => {
          calls += 1;
          throw pgError('42P07');
        },
        { attempts: 3, baseDelayMs: 1 },
      ),
    ).rejects.toThrow('pg 42P07');
    expect(calls).toBe(3);
  });

  it('a failed step does not block the next one', async () => {
    await expect(serializeSchema(async () => { throw new Error('boom'); })).rejects.toThrow('boom');
    await expect(serializeSchema(async () => 1)).resolves.toBe(1);
  });
});

describe('isConcurrentCreateError', () => {
  it('names the catalog collisions of two creators, and nothing else', () => {
    expect(isConcurrentCreateError(pgError('23505', 'pg_type_typname_nsp_index'))).toBe(true);
    expect(isConcurrentCreateError(pgError('23505', 'pg_class_relname_nsp_index'))).toBe(true);
    expect(isConcurrentCreateError(pgError('42P07'))).toBe(true);
    expect(isConcurrentCreateError(pgError('42710'))).toBe(true);
    // A unique violation on a data table is a real conflict, not a schema race.
    expect(isConcurrentCreateError(pgError('23505', 'kyc_cases_pkey'))).toBe(false);
    expect(isConcurrentCreateError(pgError('57P03'))).toBe(false);
    expect(isConcurrentCreateError(new Error('x'))).toBe(false);
    expect(isConcurrentCreateError(undefined)).toBe(false);
  });
});
