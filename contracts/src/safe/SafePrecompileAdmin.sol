// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    IAllowList,
    INativeMinter,
    IRewardManager
} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Safe L1 governance wrapper protecting all Subnet-EVM stateful precompile admin calls.
contract SafePrecompileGovernor {
    INativeMinter public constant NATIVE_MINTER =
        INativeMinter(0x0200000000000000000000000000000000000001);
    IAllowList public constant TX_ALLOW_LIST =
        IAllowList(0x0200000000000000000000000000000000000002);
    IRewardManager public constant REWARD_MANAGER =
        IRewardManager(0x0200000000000000000000000000000000000004);

    address public owner;

    modifier onlyOwner() {
        require(msg.sender == owner, "Not owner");
        _;
    }

    constructor() {
        owner = msg.sender;
    }

    function mintGas(address recipient, uint256 amount) external onlyOwner {
        NATIVE_MINTER.mintNativeCoin(recipient, amount);
    }

    function whitelist(address account) external {
        require(TX_ALLOW_LIST.readAllowList(msg.sender) >= 2, "Not allowlist manager");
        TX_ALLOW_LIST.setEnabled(account);
    }

    function updateRewardRecipient(address recipient) external onlyOwner {
        REWARD_MANAGER.setRewardAddress(recipient);
    }

    function checkRole(address account) external view returns (uint256) {
        return TX_ALLOW_LIST.readAllowList(account);
    }
}
