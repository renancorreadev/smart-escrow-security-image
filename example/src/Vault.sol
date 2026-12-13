// SPDX-License-Identifier: MIT
pragma solidity 0.8.39;

/// @title Minimal accounting vault
/// @notice Smoke-test target of the image: every tool of `sec` has one property about it. No tokens move; balances
/// are plain bookkeeping, so the properties stay about logic, not about external calls.
contract Vault {
    mapping(address account => uint256 amount) public balanceOf;
    uint256 public totalDeposits;

    error InsufficientBalance(uint256 available, uint256 requested);
    error ZeroAmount();

    event Deposited(address indexed account, uint256 amount);
    event Withdrawn(address indexed account, uint256 amount);

    function deposit(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        balanceOf[msg.sender] += amount;
        totalDeposits += amount;
        emit Deposited(msg.sender, amount);
    }

    function withdraw(uint256 amount) external {
        if (amount == 0) revert ZeroAmount();
        uint256 available = balanceOf[msg.sender];
        if (amount > available) revert InsufficientBalance(available, amount);
        balanceOf[msg.sender] = available - amount;
        totalDeposits -= amount;
        emit Withdrawn(msg.sender, amount);
    }
}
