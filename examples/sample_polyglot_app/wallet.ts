// Comments mentioning RSA, X25519, and ECDSA must produce zero findings.
import { generateKeyPairSync as genKey } from 'node:crypto';
import { ethers } from 'ethers';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { slh_dsa_sha2_128f } from '@noble/post-quantum/slh-dsa';

export function provisionLegacyKey() {
  console.log("Auditing RSA and secp256k1 keys");
  return genKey('rsa', { modulusLength: 2048 });
}

export function createLegacyEthWallet() {
  return ethers.Wallet.createRandom();
}

export function signPostQuantumHybrid(msg: Uint8Array) {
  const mldsa = ml_dsa65.keygen();
  const slh = slh_dsa_sha2_128f.keygen();
  return {
    latticeSig: ml_dsa65.sign(mldsa.secretKey, msg),
    hashFallbackSig: slh_dsa_sha2_128f.sign(slh.secretKey, msg),
  };
}
