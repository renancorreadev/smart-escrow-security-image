// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {VaultTest} from "../Vault.t.sol";

/// @title Echidna adapter for the vault invariants
/// @dev Echidna (foundry test mode) calls setUp() and checks invariant_ functions, but fuzzes only the public functions
/// of this contract: they forward to the handler, so Echidna explores the same actions as Foundry.
contract Vault_Echidna is VaultTest {
    function deposit(uint256 userIndex, uint256 amount) external {
        handler.deposit(userIndex, amount);
    }

    function withdraw(uint256 userIndex, uint256 amount) external {
        handler.withdraw(userIndex, amount);
    }
}
