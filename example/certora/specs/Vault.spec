// Formal properties of the example Vault, proved by the local Certora Prover.

methods {
    function deposit(uint256) external;
    function withdraw(uint256) external;
    function balanceOf(address) external returns (uint256) envfree;
    function totalDeposits() external returns (uint256) envfree;
}

/// A deposit credits exactly the caller and the total.
rule depositCreditsCallerAndTotal(env e, uint256 amount) {
    uint256 balanceBefore = balanceOf(e.msg.sender);
    uint256 totalBefore = totalDeposits();

    deposit(e, amount);

    assert to_mathint(balanceOf(e.msg.sender)) == balanceBefore + amount;
    assert to_mathint(totalDeposits()) == totalBefore + amount;
}

/// A withdrawal debits exactly the caller and the total.
rule withdrawDebitsCallerAndTotal(env e, uint256 amount) {
    uint256 balanceBefore = balanceOf(e.msg.sender);
    uint256 totalBefore = totalDeposits();

    withdraw(e, amount);

    assert to_mathint(balanceOf(e.msg.sender)) == balanceBefore - amount;
    assert to_mathint(totalDeposits()) == totalBefore - amount;
}

/// Nobody withdraws more than their balance.
rule withdrawBoundedByBalance(env e, uint256 amount) {
    uint256 balanceBefore = balanceOf(e.msg.sender);

    withdraw@withrevert(e, amount);

    assert amount > balanceBefore => lastReverted;
}

/// No call changes another account's balance.
rule noThirdPartyEffect(env e, method f, calldataarg args, address other) {
    require other != e.msg.sender;
    uint256 before = balanceOf(other);

    f(e, args);

    assert balanceOf(other) == before;
}
