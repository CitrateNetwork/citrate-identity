/**
 * Reading a UserOp receipt from the bundler: one helper for every caller, so each of the
 * bundler's answers has one meaning everywhere. The answers go through the real JSON-RPC client
 * and transport; only the HTTP exchange is a double. Hashes are synthetic.
 */
import { describe, expect, it } from 'vitest';
import type { Hex } from 'viem';

import { RECEIPT_NO_RECEIPT_CODE, RpcError, jsonRpc, readReceipt, rpcUserOpTransport } from '../../src/sbt/chain.js';
import { ENTRY_POINT, CHAIN_ID, bundlerNoReceipt } from './doubles.js';

const HASH = `0x${'11'.repeat(32)}` as Hex;
const TX = `0x${'ab'.repeat(32)}` as Hex;

/** A transport whose bundler answers one JSON-RPC body to every request. */
function bundlerAnswering(body: Record<string, unknown>) {
  const f = (async () => new Response(JSON.stringify({ jsonrpc: '2.0', id: 1, ...body }))) as unknown as typeof fetch;
  const rpc = jsonRpc('https://bundler.example/rpc', { fetchImpl: f });
  return rpcUserOpTransport({ bundler: rpc, sponsor: rpc, entryPoint: ENTRY_POINT, chainId: CHAIN_ID });
}
const noReceipt = (message: string, data?: unknown) => bundlerAnswering({ error: { code: -32004, message, ...(data === undefined ? {} : { data }) } });

describe('one meaning for each answer to a receipt read', () => {
  it('a receipt is included, with its outcome and transaction', async () => {
    expect(await readReceipt(bundlerAnswering({ result: { success: true, receipt: { transactionHash: TX } } }), HASH)).toEqual({ kind: 'included', success: true, txHash: TX });
    expect(await readReceipt(bundlerAnswering({ result: { success: false, receipt: { transactionHash: TX } } }), HASH)).toEqual({ kind: 'included', success: false, txHash: TX });
  });

  it('null is waiting: a bundler that answers null for everything it has no receipt for keeps working', async () => {
    expect(await readReceipt(bundlerAnswering({ result: null }), HASH)).toEqual({ kind: 'waiting' });
  });

  it('the no-receipt code is 32004 below zero', () => {
    expect(RECEIPT_NO_RECEIPT_CODE).toBe(-32004);
  });

  it('bundle_refused is held: the operation is still with the bundler', async () => {
    const t = noReceipt('bundle_refused: the node said no', { reason: 'the node said no', dropped: false, failures: 1, known: true });
    expect(await readReceipt(t, HASH)).toEqual({ kind: 'held' });
  });

  it('op_dropped is dropped: the bundler will not send it again', async () => {
    const t = noReceipt('op_dropped: no longer valid at bundling', { reason: 'no longer valid at bundling', dropped: true, failures: 0, known: true });
    expect(await readReceipt(t, HASH)).toEqual({ kind: 'dropped' });
  });

  it('op_unknown is no record: not a failure and not a success', async () => {
    const t = noReceipt('op_unknown: this bundler has no record of the operation', { reason: 'op_unknown', dropped: false, failures: 0, known: false });
    expect(await readReceipt(t, HASH)).toEqual({ kind: 'no_record' });
  });

  it('the first word decides; words inside the text that follows are not read', async () => {
    expect(await readReceipt(noReceipt('bundle_refused: op_dropped: op_unknown: text of the node'), HASH)).toEqual({ kind: 'held' });
    expect(await readReceipt(noReceipt('op_dropped: the last send was refused: bundle_refused'), HASH)).toEqual({ kind: 'dropped' });
    expect(await readReceipt(noReceipt(`op_dropped: ${'x'.repeat(400)}`), HASH)).toEqual({ kind: 'dropped' });
  });

  it('a message without a word is read from the data; with neither it is no record', async () => {
    expect(await readReceipt(noReceipt('something new', { dropped: true, known: true }), HASH)).toEqual({ kind: 'dropped' });
    expect(await readReceipt(noReceipt('something new', { dropped: false, known: false }), HASH)).toEqual({ kind: 'no_record' });
    expect(await readReceipt(noReceipt('something new', { dropped: true, known: false }), HASH)).toEqual({ kind: 'no_record' });
    expect(await readReceipt(noReceipt('something new'), HASH)).toEqual({ kind: 'no_record' });
    expect(await readReceipt(noReceipt('op_droppedish: not the word'), HASH)).toEqual({ kind: 'no_record' });
    expect(await readReceipt(noReceipt('something new', 'text'), HASH)).toEqual({ kind: 'no_record' });
  });

  it('the error as the test doubles raise it reads the same way', async () => {
    for (const [word, kind] of [
      ['bundle_refused', 'held'],
      ['op_dropped', 'dropped'],
      ['op_unknown', 'no_record'],
      ['op_other', 'no_record'],
    ] as const) {
      const transport = { receipt: async () => Promise.reject(bundlerNoReceipt(word)) };
      expect(await readReceipt(transport, HASH)).toEqual({ kind });
    }
  });

  it('any other error is still an error: another code, a failed request, a malformed receipt', async () => {
    const other = await readReceipt(bundlerAnswering({ error: { code: -32603, message: 'internal error: op_unknown' } }), HASH).catch((e: unknown) => e);
    expect(other).toBeInstanceOf(RpcError);
    expect((other as RpcError).code).toBe(-32603);
    await expect(readReceipt({ receipt: async () => Promise.reject(new Error('timeout')) }, HASH)).rejects.toThrow('timeout');
    await expect(readReceipt(bundlerAnswering({ result: { success: true, receipt: {} } }), HASH)).rejects.toThrow('receipt without a transaction hash');
  });
});
