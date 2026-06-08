// SPDX-License-Identifier: MIT
pragma solidity ^0.6.0;

contract AccessControlVulnerable {
    address public owner;
    uint256 public totalSupply;
    mapping(address => uint256) public balances;

    constructor() public {
        owner = msg.sender;
        totalSupply = 1000000;
        balances[msg.sender] = totalSupply;
    }

    function mint(address to, uint256 amount) public {
        balances[to] += amount;
        totalSupply += amount;
    }

    function setOwner(address newOwner) public {
        owner = newOwner;
    }

    function transfer(address to, uint256 amount) public returns (bool) {
        require(balances[msg.sender] >= amount);
        
        balances[msg.sender] -= amount;
        balances[to] += amount;
        
        return true;
    }

    function withdrawAll() public {
        uint256 balance = address(this).balance;
        msg.sender.transfer(balance);
    }

    function destroy() public {
        selfdestruct(msg.sender);
    }

    function withdrawToken(uint256 amount) public {
        require(balances[msg.sender] >= amount);
        
        balances[msg.sender] -= amount;
        totalSupply -= amount;
        
        (bool success, ) = msg.sender.call{value: amount}("");
        require(success);
    }
}
