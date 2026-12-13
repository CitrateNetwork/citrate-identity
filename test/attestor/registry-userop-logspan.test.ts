// Rule 2: a node limit of 1,000 heights per eth_getLogs (citrate-chain MAX_LOG_BLOCK_RANGE) must
// never fail the registry history read; ATTESTOR-FIX 2026-12-13.
import { describe, expect, it } from 'vitest';
import { getAddress, type PublicClient } from 'viem';
import { SCOPE_KYC_INDIVIDUAL as KYC } from '../../src/attestor/registry-port.js';
import { AttestorConfigError, MAX_LOG_SPAN, userOpAttestorRegistry } from '../../src/attestor/registry-userop.js';
import type { UserOpTransport } from '../../src/sbt/chain.js';
import { attestorKey } from '../sbt/doubles.js';

const REGISTRY = getAddress('0x5bf351473d0cb68806325e97d617e1ff68b8e87a');
const ATTESTOR = getAddress('0xc0969503a43d6369eab40c955ced6c5dd737834f');

function nodeWithLimit(head: bigint, posted = true) {
  const ranges: [bigint, bigint][] = [];
  const client = {
    getBlockNumber: async () => head,
    // The registry's counters and logs: non-zero once the attestor has posted.
    async readContract(a: { functionName: string }) {
      if (!posted) return a.functionName.endsWith('Count') ? 0n : `0x${'00'.repeat(32)}`;
      return a.functionName.endsWith('Count') ? 1n : `0x${'11'.repeat(32)}`;
    },
    async getContractEvents(a: { fromBlock: bigint; toBlock: bigint }) {
      ranges.push([a.fromBlock, a.toBlock]);
      if (a.toBlock - a.fromBlock > 1_000n) throw new Error('Request exceeds defined limit.');
      return [];
    },
  } as unknown as PublicClient;
  return { client, ranges };
}

const cfg = (logSpan?: bigint) => ({
  chainId: 40204, entryPoint: ATTESTOR, attestor: ATTESTOR, attestorFactoryData: '0x' as const, paymaster: ATTESTOR,
  signerIndex: 0, registry: REGISTRY, fromBlock: 0n, ...(logSpan !== undefined ? { logSpan } : {}),
});

describe('registry history paging', () => {
  it('reads 0..head in pages a Citrate node accepts, with no gap or overlap', async () => {
    const head = 129_866n;
    const { client, ranges } = nodeWithLimit(head);
    const port = userOpAttestorRegistry(cfg(), { client, transport: {} as UserOpTransport, key: attestorKey() });
    expect(await port.history(ATTESTOR, KYC)).toEqual([]);
    expect(ranges[0]?.[0]).toBe(0n);
    expect(ranges.at(-1)?.[1]).toBe(head);
    for (let i = 0; i < ranges.length; i++) {
      const [f, t] = ranges[i]!;
      expect(t - f).toBeLessThanOrEqual(MAX_LOG_SPAN - 1n);
      if (i > 0) expect(f).toBe(ranges[i - 1]![1] + 1n);
    }
  });

  it('skips the page scan when the registry shows the attestor never posted (counters and logs zero at head)', async () => {
    const { client, ranges } = nodeWithLimit(129_866n, false);
    const seen: [bigint, bigint][] = [];
    const port = userOpAttestorRegistry({ ...cfg(), onHistoryProgress: (r, h) => seen.push([r, h]) }, { client, transport: {} as UserOpTransport, key: attestorKey() });
    expect(await port.history(ATTESTOR, KYC)).toEqual([]);
    expect(ranges).toEqual([]);
    expect(seen).toEqual([[129_866n, 129_866n]]);
  });

  it('reports progress per page and stops between pages once its signal is aborted', async () => {
    const { client, ranges } = nodeWithLimit(5_500n);
    const ac = new AbortController();
    const seen: bigint[] = [];
    const port = userOpAttestorRegistry(
      { ...cfg(), signal: ac.signal, onHistoryProgress: (r) => { seen.push(r); if (seen.length === 2) ac.abort(); } },
      { client, transport: {} as UserOpTransport, key: attestorKey() },
    );
    await expect(port.history(ATTESTOR, KYC)).rejects.toThrow(/STARK_ATTESTOR_SYNC_MAX_SEC/);
    expect(seen).toEqual([999n, 1_999n]);
    expect(ranges).toHaveLength(2);
  });

  it('refuses a configured span the node would reject', () => {
    const { client } = nodeWithLimit(10n);
    expect(() => userOpAttestorRegistry(cfg(10_000n), { client, transport: {} as UserOpTransport, key: attestorKey() })).toThrow(AttestorConfigError);
  });
});
