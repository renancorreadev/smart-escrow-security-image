// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

import {Vault} from "../src/Vault.sol";

/// @dev Drives the vault from three fixed accounts and keeps the expected sum of their balances.
contract VaultHandler {
    Vault public immutable VAULT;
    VaultUser[3] public users;
    uint256 public ghostSum;

    constructor(Vault vault) {
        VAULT = vault;
        for (uint256 i; i < 3; ++i) {
            users[i] = new VaultUser(vault);
        }
    }

    function deposit(uint256 userIndex, uint256 amount) external {
        amount = amount % 1e30 + 1;
        users[userIndex % 3].deposit(amount);
        ghostSum += amount;
    }

    function withdraw(uint256 userIndex, uint256 amount) external {
        VaultUser user = users[userIndex % 3];
        uint256 available = VAULT.balanceOf(address(user));
        if (available == 0) return;
        amount = amount % available + 1;
        user.withdraw(amount);
        ghostSum -= amount;
    }

    function sumOfBalances() external view returns (uint256 sum) {
        for (uint256 i; i < 3; ++i) {
            sum += VAULT.balanceOf(address(users[i]));
        }
    }
}

contract VaultUser {
    Vault internal immutable VAULT;

    constructor(Vault vault) {
        VAULT = vault;
    }

    function deposit(uint256 amount) external {
        VAULT.deposit(amount);
    }

    function withdraw(uint256 amount) external {
        VAULT.withdraw(amount);
    }
}

/// @title Vault fuzz and invariant tests (no forge-std, so the example needs no dependency)
/// @dev Foundry fuzzes the contracts deployed in setUp (the handler and its users); `sec foundry` runs these.
contract VaultTest {
    /// @dev Marks a test contract, as forge-std's Test does. Echidna (foundry test mode) only calls setUp() on a
    /// contract that has it.
    bool public constant IS_TEST = true;

    Vault internal vault;
    VaultHandler internal handler;

    function setUp() public {
        vault = new Vault();
        handler = new VaultHandler(vault);
    }

    /// @dev Read by Foundry's invariant runner (the same function forge-std's targetContract fills): only the handler
    /// is called, so every vault change goes through the ghost sum.
    function targetContracts() public view returns (address[] memory targets) {
        targets = new address[](1);
        targets[0] = address(handler);
    }

    /// @dev Relative to the state before the call: Echidna runs this in the middle of a sequence of handler actions.
    function testFuzz_DepositThenWithdrawRestoresBalance(uint128 amount) external {
        if (amount == 0) return;
        uint256 balanceBefore = vault.balanceOf(address(this));
        uint256 totalBefore = vault.totalDeposits();
        vault.deposit(amount);
        vault.withdraw(amount);
        require(vault.balanceOf(address(this)) == balanceBefore, "balance restored");
        require(vault.totalDeposits() == totalBefore, "total restored");
    }

    function invariant_TotalEqualsSumOfBalances() external view {
        require(vault.totalDeposits() == handler.sumOfBalances(), "total == sum of balances");
        require(vault.totalDeposits() == handler.ghostSum(), "total == ghost sum");
    }
}
