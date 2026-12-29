// Issue #138: a synced active commitment whose outbox entry was dropped before landing on chain
// must be detected and re-enqueued during tick(), then land on chain.
import { describe, expect, it } from 'vitest';
import { getAddress, type Hex } from 'viem';

import type { AttestorClient, AttestorOutbox, FlushReport } from '../../src/attestor/attestor-client.js';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import type { PgStarkCommitmentStore, StarkCommitmentRow } from '../../src/attestor/stark-commitment-store.js';
import { StarkMembershipService } from '../../src/attestor/stark-membership.js';

const ATTESTOR = getAddress('0xc0969503a43d6369eab40c955ced6c5dd737834f');
const COMMITMENT = `0x${'ab'.repeat(48)}` as Hex;

describe('StarkMembershipService synced commitment reconciliation (#138)', () => {
  it('re-enqueues a synced active commitment whose outbox entry was dropped and lands it on chain', async () => {
    const row: StarkCommitmentRow = {
      personId: 'person-1',
      sub: 'sub-1',
      commitment: COMMITMENT,
      status: 'active',
      synced: true,
      createdAt: 1_000,
      updatedAt: 1_000,
    };

    const onChain = new Set<string>();
    const adds: Hex[] = [];
    const revokes: Hex[] = [];

    const outbox = {
      pending: async () => ({ adds: [...adds], revokes: [...revokes] }),
      oldest: async () => (adds.length > 0 ? 1_000 : undefined),
    } as unknown as AttestorOutbox;

    const client = {
      attestor: ATTESTOR,
      status: async (_scope: number, c: Hex) =>
        onChain.has(c.toLowerCase())
          ? { state: 'live' as const, index: 0, root: `0x${'22'.repeat(32)}` as Hex, path: { siblings: [], index: 0 } }
          : { state: 'absent' as const },
      enqueueCommit: async (_scope: number, c: Hex) => {
        if (!adds.includes(c)) adds.push(c);
      },
      enqueueRevoke: async (_scope: number, c: Hex) => {
        if (!revokes.includes(c)) revokes.push(c);
      },
      flush: async (): Promise<FlushReport> => {
        const landed = adds.splice(0, adds.length);
        for (const c of landed) onChain.add(c.toLowerCase());
        return { scope: KYC, landed, gaveUp: false, paused: false } as unknown as FlushReport;
      },
    } as unknown as AttestorClient;

    const store = {
      activeWithRevokedPerson: async () => [],
      unsynced: async () => [],
      syncedActive: async () => [row],
    } as unknown as PgStarkCommitmentStore;

    const svc = new StarkMembershipService({
      config: { batch: 1, flushMs: 1_000, rotateMinMs: 60_000 },
      store,
      outbox,
      client,
      audit: { record: async () => undefined } as never,
      cases: {} as never,
      dedup: {} as never,
      paid: {} as never,
      now: () => 5_000,
    });

    // Outbox is empty and chain does not hold the commitment, yet DB says synced=true.
    expect(onChain.has(COMMITMENT)).toBe(false);

    const report = await svc.tick();
    expect(report).not.toBeNull();
    expect(onChain.has(COMMITMENT)).toBe(true);

    // Subsequent tick sees the commitment live on chain and does not re-enqueue it.
    const second = await svc.tick();
    expect(second).toBeNull();
    expect(adds).toEqual([]);
  });
});
