/**
 * MEMBER-TOKEN-064 E-8 (E2E-PROOF-064): the relay's pre-send simulation names its gas. Without
 * it the node used its 1,000,000 default and every member token mint read as `would_revert`.
 */
import { describe, expect, it } from 'vitest';
import { getAddress, type Hex } from 'viem';

import { relaySimulation } from '../../src/attestor/stark-routes.js';
import { MAX_OP_GAS } from '../../src/sbt/sponsored-op.js';

const ATT = getAddress('0x00000000000000000000000000000000000a77e5');
const SBT = getAddress('0xb35848ea81b1070849641d382b6052b486c7ad3c');

describe('relaySimulation', () => {
  it('eth_calls the exact data to the SBT from the attestor with the per-op cap as gas', async () => {
    const calls: unknown[] = [];
    const sim = relaySimulation({ call: async (a) => void calls.push(a) }, ATT, SBT);
    await sim('0x0c8e0e23' as Hex);
    expect(calls).toEqual([{ account: ATT, to: SBT, data: '0x0c8e0e23', gas: MAX_OP_GAS }]);
    expect(MAX_OP_GAS).toBe(28_000_000n);
  });

  it('a revert still throws (the relay answers would_revert)', async () => {
    const sim = relaySimulation({ call: async () => Promise.reject(new Error('execution reverted')) }, ATT, SBT);
    await expect(sim('0x00')).rejects.toThrow(/reverted/);
  });
});
