/**
 * Cross-check of POST /aa/pq-account's new-user config rule against the contract (CORE-MINT
 * finding, 2026-12-10): `checkNewUserConfig` must never accept a config `PQAccount._validateConfig`
 * reverts on (the account could never be deployed), and must accept the guardianless account every
 * wallet makes (recovery delay 0).
 *
 * `contractRefusal` below is a line-by-line port of citrate-chain
 * contracts/src/aa/pq/PQAccount.sol `_validateConfig` (main, last changed dd37c96e; lines 454-527),
 * returning the `InvalidConfig(code)` it would revert with, or null. Test-only: identity's own
 * policy is stricter (one hybrid signer pair, threshold 1, guardians 0 or >= 2).
 */
import { describe, expect, it } from 'vitest';
import { getAddress, type Address, type Hex } from 'viem';

import { checkNewUserConfig } from '../../src/pq-account/account.js';
import { MODE_HYBRID, type PqConfigV2 } from '../../src/pq-recovery/config-v2.js';
import { DAY, device, userConfig } from './fixtures.js';

const MAX_SIGNERS = 16;
const MAX_GUARDIANS = 16;
const MIN_RECOVERY_DELAY = 14 * DAY;
const MAX_RECOVERY_DELAY = 90 * DAY;
const ZERO = '0x0000000000000000000000000000000000000000';

function contractRefusal(cfg: PqConfigV2): number | null {
  const ns = cfg.signers.length;
  if (ns === 0 || ns > MAX_SIGNERS) return 1;
  for (let i = 0; i < ns; i++) {
    if (BigInt(cfg.signers[i] as Hex) === 0n || (i > 0 && BigInt(cfg.signers[i] as Hex) <= BigInt(cfg.signers[i - 1] as Hex))) return 2;
  }
  if (cfg.threshold === 0 || cfg.threshold > ns) return 3;
  if (cfg.mode === MODE_HYBRID) {
    if (cfg.signerCosigners.length !== ns) return 4;
    for (let i = 0; i < ns; i++) {
      if ((cfg.signerCosigners[i] as string).toLowerCase() === ZERO) return 13;
      for (let j = 0; j < i; j++) if ((cfg.signerCosigners[i] as string).toLowerCase() === (cfg.signerCosigners[j] as string).toLowerCase()) return 15;
    }
  } else if (cfg.signerCosigners.length !== 0) {
    return 5;
  }
  const ng = cfg.guardians.length;
  if (ng > MAX_GUARDIANS) return 6;
  for (let i = 0; i < ng; i++) {
    if (BigInt(cfg.guardians[i] as Hex) === 0n || (i > 0 && BigInt(cfg.guardians[i] as Hex) <= BigInt(cfg.guardians[i - 1] as Hex))) return 7;
    for (let j = 0; j < ns; j++) if (cfg.guardians[i] === cfg.signers[j]) return 10;
  }
  if (cfg.guardianCosigners.length !== ng) return 11;
  for (let i = 0; i < ng; i++) if ((cfg.guardianCosigners[i] as string).toLowerCase() === ZERO) return 12;
  for (let i = 1; i < ng; i++) {
    for (let j = 0; j < i; j++) if ((cfg.guardianCosigners[i] as string).toLowerCase() === (cfg.guardianCosigners[j] as string).toLowerCase()) return 16;
  }
  for (const g of cfg.guardianCosigners) {
    for (const s of cfg.signerCosigners) if ((g as string).toLowerCase() === (s as string).toLowerCase()) return 17;
  }
  if (ng === 0) {
    if (cfg.guardianThreshold !== 0) return 8;
    if (cfg.recoveryDelay !== 0) return 9;
  } else {
    if (cfg.guardianThreshold === 0 || cfg.guardianThreshold > ng) return 8;
    if (cfg.guardianThreshold < 2) return 14;
    if (cfg.recoveryDelay < MIN_RECOVERY_DELAY || cfg.recoveryDelay > MAX_RECOVERY_DELAY) return 9;
  }
  return null;
}

const DELAYS = [0, 1, 7 * DAY, 14 * DAY - 1, 14 * DAY, 30 * DAY, 90 * DAY, 90 * DAY + 1, 2 ** 32 - 1];

describe('checkNewUserConfig vs PQAccount._validateConfig', () => {
  const d = device();

  it('never accepts a config the contract reverts on (guardians 0..4 x thresholds x delays)', () => {
    const accepted: string[] = [];
    for (const ng of [0, 1, 2, 3, 4]) {
      for (const gt of [0, 1, 2, 3]) {
        for (const delay of DELAYS) {
          const cfg = userConfig(d, ng, { guardianThreshold: gt, recoveryDelay: delay });
          const mine = checkNewUserConfig(cfg);
          const chain = contractRefusal(cfg);
          if (mine === null && chain !== null) accepted.push(`ng=${ng} gt=${gt} delay=${delay} -> InvalidConfig(${chain})`);
        }
      }
    }
    expect(accepted).toEqual([]);
  });

  it('accepts every config the contract accepts within identity\'s shape (one hybrid pair, guardians 0 or >= 2)', () => {
    const refused: string[] = [];
    for (const ng of [0, 2, 3, 4]) {
      for (const gt of [0, 2, 3, 4]) {
        for (const delay of DELAYS) {
          const cfg = userConfig(d, ng, { guardianThreshold: gt, recoveryDelay: delay });
          if (contractRefusal(cfg) === null && checkNewUserConfig(cfg) !== null) refused.push(`ng=${ng} gt=${gt} delay=${delay}`);
        }
      }
    }
    expect(refused).toEqual([]);
  });

  it('the guardianless account wallets make (delay 0) is accepted; a guardianless delay is refused', () => {
    const none = userConfig(d, 0, { recoveryDelay: 0 });
    expect(contractRefusal(none)).toBeNull();
    expect(checkNewUserConfig(none)).toBeNull();
    const withDelay = userConfig(d, 0, { recoveryDelay: 14 * DAY });
    expect(contractRefusal(withDelay)).toBe(9);
    expect(checkNewUserConfig(withDelay)).toBe('config_recovery_delay');
  });

  it('the port matches the contract on its own documented codes (sanity)', () => {
    const c = userConfig(d, 2);
    expect(contractRefusal(c)).toBeNull();
    expect(contractRefusal({ ...c, guardianThreshold: 1 })).toBe(14);
    expect(contractRefusal({ ...c, recoveryDelay: 14 * DAY - 1 })).toBe(9);
    expect(contractRefusal({ ...c, guardianCosigners: [c.signerCosigners[0] as Address, c.guardianCosigners[1] as Address] })).toBe(17);
    expect(contractRefusal({ ...c, signerCosigners: [getAddress(ZERO)] })).toBe(13);
  });
});
