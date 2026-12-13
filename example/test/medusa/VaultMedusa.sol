// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vault} from "../../src/Vault.sol";
import {VaultHandler} from "../Vault.t.sol";

/// @title Medusa harness for the vault invariants
/// @dev Medusa does not call setUp() and only counts properties that return bool, so it cannot reuse the Echidna
/// adapter: the setup goes in the constructor and each invariant is a property_ function. The actions are the same
/// handler the Foundry and Echidna suites drive.
contract VaultMedusa {
    Vault internal vault;
    VaultHandler internal handler;

    constructor() {
        vault = new Vault();
        handler = new VaultHandler(vault);
    }

    function deposit(uint256 userIndex, uint256 amount) external {
        handler.deposit(userIndex, amount);
    }

    function withdraw(uint256 userIndex, uint256 amount) external {
        handler.withdraw(userIndex, amount);
    }

    function property_TotalEqualsSumOfBalances() external view returns (bool) {
        return vault.totalDeposits() == handler.sumOfBalances() && vault.totalDeposits() == handler.ghostSum();
    }
}
