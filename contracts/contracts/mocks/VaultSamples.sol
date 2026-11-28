// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/**
 * @title VaultV1
 * @notice Baseline upgradeable-compatible vault implementation for testing ChainRelease.
 */
contract VaultV1 {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;

    event Deposited(address indexed account, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero address");
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }
}

/**
 * @title VaultV2Compatible
 * @notice Safe upgrade appending storage strictly after existing slots.
 */
contract VaultV2Compatible {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    uint256 public withdrawalFeeBps;

    event Deposited(address indexed account, uint256 amount);
    event OwnershipTransferred(address indexed previousOwner, address indexed newOwner);
    event FeeUpdated(uint256 feeBps);

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
        totalDeposits += msg.value;
        emit Deposited(msg.sender, msg.value);
    }

    function transferOwnership(address newOwner) external onlyOwner {
        require(newOwner != address(0), "Zero address");
        address prev = owner;
        owner = newOwner;
        emit OwnershipTransferred(prev, newOwner);
    }

    function setWithdrawalFeeBps(uint256 feeBps) external onlyOwner {
        require(feeBps <= 500, "Fee too high");
        withdrawalFeeBps = feeBps;
        emit FeeUpdated(feeBps);
    }
}

/**
 * @title VaultV2Collision
 * @notice Intentionally dangerous storage layout inserting feeBps before owner.
 */
contract VaultV2Collision {
    uint256 public withdrawalFeeBps;
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function setWithdrawalFeeBps(uint256 feeBps) external onlyOwner {
        withdrawalFeeBps = feeBps;
    }
}

/**
 * @title VulnerableVault
 * @notice Intentionally vulnerable test fixture for ChainRelease security analyzers.
 */
contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
        balances[msg.sender] -= amount;
    }

    function emergencyWithdraw(address payable recipient) external {
        require(tx.origin == owner, "Origin mismatch");
        (bool ok, ) = recipient.call{value: address(this).balance}("");
        require(ok, "Failed");
    }
}
