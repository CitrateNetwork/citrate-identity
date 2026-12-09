/**
 * ERC-4337 v0.7 UserOperation helpers for the attestor-path SBT mint.
 *
 * MemberSBTv2.mintByAttestor authorises by msg.sender: the caller must be the KYC-individual
 * attestor registered in AttestorRegistry (the block-0 role:InitialAttestor PQAccount). So the
 * UserOp's sender is the ATTESTOR's PQAccount; the member's PQAccount is the `to` argument (it
 * may still be counterfactual: an ERC-721 `_mint` needs no code at `to`). The call is
 * `PQAccount.execute(MemberSBTv2, 0, mintByAttestor(memberAccount, personTag))`.
 *
 * Sources of truth (citrate-chain): contracts/src/aa/pq/PQAccount.sol (execute, CTX_USEROP,
 * signature = abi.encode(PQSig[], bytes[])), lib/account-abstraction v0.7 EntryPoint
 * (getUserOpHash over the packed op), contracts/src/identity/MemberSBTv2.sol (mintByAttestor).
 */
import {
  concat,
  encodeAbiParameters,
  encodeFunctionData,
  getAddress,
  keccak256,
  pad,
  toHex,
  type Address,
  type Hex,
} from 'viem';

import { SIGNATURE_PARAMS } from '../pq-account/account.js';

/** PQAccount CTX_USEROP (FIPS 204 context of a UserOp signature). */
export const CTX_USEROP = 'citrate-pq-account/v1/userop';

export const SBT_MINT_ABI = [
  {
    type: 'function',
    name: 'mintByAttestor',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'to', type: 'address' },
      { name: 'personTag', type: 'bytes32' },
    ],
    outputs: [{ name: 'tokenId', type: 'uint256' }],
  },
] as const;

export const ACCOUNT_EXECUTE_ABI = [
  {
    type: 'function',
    name: 'execute',
    stateMutability: 'nonpayable',
    inputs: [
      { name: 'dest', type: 'address' },
      { name: 'value', type: 'uint256' },
      { name: 'data', type: 'bytes' },
    ],
    outputs: [],
  },
] as const;

/** The fields of a v0.7 op in its unpacked (JSON-RPC) form. */
export interface UserOp {
  sender: Address;
  nonce: bigint;
  factory?: Address;
  factoryData?: Hex;
  callData: Hex;
  callGasLimit: bigint;
  verificationGasLimit: bigint;
  preVerificationGas: bigint;
  maxFeePerGas: bigint;
  maxPriorityFeePerGas: bigint;
  paymaster?: Address;
  paymasterVerificationGasLimit?: bigint;
  paymasterPostOpGasLimit?: bigint;
  paymasterData?: Hex;
  signature: Hex;
}

const U128 = (1n << 128n) - 1n;

function u128(x: bigint, what: string): bigint {
  if (x < 0n || x > U128) throw new RangeError(`${what} does not fit 128 bits`);
  return x;
}

/** `mintByAttestor(to, personTag)` calldata. */
export function mintByAttestorData(member: Address, personTag: Hex): Hex {
  return encodeFunctionData({ abi: SBT_MINT_ABI, functionName: 'mintByAttestor', args: [getAddress(member), personTag] });
}

/** The attestor account's `execute(sbt, 0, mintByAttestor(member, personTag))`. */
export function attestorMintCallData(sbt: Address, member: Address, personTag: Hex): Hex {
  return encodeFunctionData({
    abi: ACCOUNT_EXECUTE_ABI,
    functionName: 'execute',
    args: [getAddress(sbt), 0n, mintByAttestorData(member, personTag)],
  });
}

/**
 * EntryPoint v0.7 2D nonce key for a person's mint: the top 192 bits of the person tag. Each
 * person gets an independent nonce lane on the attestor account, so one stuck mint never
 * blocks another, and two submissions for the same person race on the same sequence number
 * (at most one can ever execute).
 */
export function mintNonceKey(personTag: Hex): bigint {
  return BigInt(personTag) >> 64n;
}

export function initCode(op: UserOp): Hex {
  return op.factory ? concat([op.factory, op.factoryData ?? '0x']) : '0x';
}

export function paymasterAndData(op: UserOp): Hex {
  if (!op.paymaster) return '0x';
  return concat([
    op.paymaster,
    pad(toHex(u128(op.paymasterVerificationGasLimit ?? 0n, 'paymasterVerificationGasLimit')), { size: 16 }),
    pad(toHex(u128(op.paymasterPostOpGasLimit ?? 0n, 'paymasterPostOpGasLimit')), { size: 16 }),
    op.paymasterData ?? '0x',
  ]);
}

function packedGas(hi: bigint, lo: bigint, what: string): Hex {
  return pad(toHex((u128(hi, what) << 128n) | u128(lo, what)), { size: 32 });
}

/** EntryPoint v0.7 `getUserOpHash(op)`. */
export function userOpHash(op: UserOp, entryPoint: Address, chainId: number): Hex {
  const inner = keccak256(
    encodeAbiParameters(
      [
        { type: 'address' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'bytes32' },
        { type: 'uint256' },
        { type: 'bytes32' },
        { type: 'bytes32' },
      ],
      [
        getAddress(op.sender),
        op.nonce,
        keccak256(initCode(op)),
        keccak256(op.callData),
        packedGas(op.verificationGasLimit, op.callGasLimit, 'account gas limits'),
        op.preVerificationGas,
        packedGas(op.maxPriorityFeePerGas, op.maxFeePerGas, 'gas fees'),
        keccak256(paymasterAndData(op)),
      ],
    ),
  );
  return keccak256(
    encodeAbiParameters([{ type: 'bytes32' }, { type: 'address' }, { type: 'uint256' }], [inner, getAddress(entryPoint), BigInt(chainId)]),
  );
}

/** PQAccount signature `abi.encode(PQSig[], bytes[])` for one hybrid signer. */
export function encodeHybridSignature(index: number, mldsaPk: Hex, mldsaSig: Hex, ecdsaSig: Hex): Hex {
  return encodeAbiParameters(SIGNATURE_PARAMS, [[{ index, pk: mldsaPk, sig: mldsaSig }], [ecdsaSig]]);
}

/**
 * A signature of the right shape (one hybrid signer, real key, zero signature bytes), for gas
 * estimation and the paymaster stub only. It never validates.
 */
export function dummyHybridSignature(index: number, mldsaPk: Hex): Hex {
  return encodeHybridSignature(index, mldsaPk, toHex(new Uint8Array(3309)), toHex(new Uint8Array(65)));
}

const q = (x: bigint) => toHex(x);

/** The op in ERC-4337 v0.7 JSON-RPC form (eth_sendUserOperation, ERC-7677). */
export function toRpc(op: UserOp): Record<string, Hex | Address> {
  const r: Record<string, Hex | Address> = {
    sender: getAddress(op.sender),
    nonce: q(op.nonce),
    callData: op.callData,
    callGasLimit: q(op.callGasLimit),
    verificationGasLimit: q(op.verificationGasLimit),
    preVerificationGas: q(op.preVerificationGas),
    maxFeePerGas: q(op.maxFeePerGas),
    maxPriorityFeePerGas: q(op.maxPriorityFeePerGas),
    signature: op.signature,
  };
  if (op.factory) {
    r.factory = getAddress(op.factory);
    r.factoryData = op.factoryData ?? '0x';
  }
  if (op.paymaster) {
    r.paymaster = getAddress(op.paymaster);
    r.paymasterVerificationGasLimit = q(op.paymasterVerificationGasLimit ?? 0n);
    r.paymasterPostOpGasLimit = q(op.paymasterPostOpGasLimit ?? 0n);
    r.paymasterData = op.paymasterData ?? '0x';
  }
  return r;
}
