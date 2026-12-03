// SPDX-License-Identifier: MIT
pragma solidity ^0.8.28;

import "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";

contract LegacyTreasuryVault {
    address public owner;

    constructor(address _owner) {
        owner = _owner;
    }

    // Vulnerable to Shor's algorithm once public key is exposed on-chain
    function executeWithSig(bytes32 digest, uint8 v, bytes32 r, bytes32 s) external view returns (bool) {
        address recovered = ecrecover(digest, v, r, s);
        return recovered == owner;
    }

    function verifyOpenZeppelin(bytes32 hash, bytes memory signature) external view returns (bool) {
        return ECDSA.recover(hash, signature) == owner;
    }
}
