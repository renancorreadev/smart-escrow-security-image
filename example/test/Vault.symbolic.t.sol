// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vault} from "../src/Vault.sol";

/// @title Vault symbolic properties (Halmos: every input, not a sample)
contract VaultSymbolicTest {
    Vault internal vault;

    function setUp() public {
        vault = new Vault();
    }

    /// @dev Whatever is deposited and withdrawn, nobody withdraws more than they put in.
    function check_WithdrawNeverExceedsDeposit(uint256 deposited, uint256 withdrawn) external {
        if (deposited == 0 || deposited > type(uint128).max) return;
        vault.deposit(deposited);
        try vault.withdraw(withdrawn) {
            assert(withdrawn <= deposited);
            assert(vault.totalDeposits() == deposited - withdrawn);
        } catch {
            assert(withdrawn == 0 || withdrawn > deposited);
        }
    }
}
