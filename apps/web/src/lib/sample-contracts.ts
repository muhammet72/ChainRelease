export const SAMPLE_VAULT_V1 = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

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

    function upgradeTo(address newImplementation) external onlyOwner {
        require(newImplementation != address(0), "Zero impl");
    }
}`;

export const SAMPLE_VAULT_V2_COMPATIBLE = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract VaultV1 {
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;
    uint256 public withdrawalFeeBps;

    event Deposited(address indexed account, uint256 amount);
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

    function setWithdrawalFeeBps(uint256 feeBps) external onlyOwner {
        require(feeBps <= 500, "Max 5%");
        withdrawalFeeBps = feeBps;
        emit FeeUpdated(feeBps);
    }

    function upgradeTo(address newImplementation) external onlyOwner {
        require(newImplementation != address(0), "Zero impl");
    }
}`;

export const SAMPLE_VAULT_V2_COLLISION = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract VaultV1 {
    uint256 public withdrawalFeeBps;
    address public owner;
    uint256 public totalDeposits;
    mapping(address => uint256) public balances;

    function setWithdrawalFeeBps(uint256 feeBps) external {
        withdrawalFeeBps = feeBps;
    }
}`;

export const SAMPLE_VULNERABLE_VAULT = `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

contract VulnerableVault {
    address public owner;
    mapping(address => uint256) public balances;

    constructor() {
        owner = msg.sender;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "Insufficient");
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "Transfer failed");
        balances[msg.sender] -= amount;
    }

    function emergencyWithdraw(address payable to) external {
        require(tx.origin == owner, "Origin check");
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok);
    }
}`;
