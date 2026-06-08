// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

contract IntegerOverflow {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    function mint(address to, uint256 amount) public {
        balances[to] += amount;
        totalSupply += amount;
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(balances[msg.sender] >= amount);
        
        balances[msg.sender] -= amount;
        balances[to] += amount;
        
        return true;
    }

    function batchTransfer(address[] memory recipients, uint256 amount) public {
        uint256 total = amount * recipients.length;
        require(balances[msg.sender] >= total);
        
        for (uint256 i = 0; i < recipients.length; i++) {
            balances[msg.sender] -= amount;
            balances[recipients[i]] += amount;
        }
    }

    function getBalance(address account) public view returns (uint256) {
        return balances[account];
    }
}
