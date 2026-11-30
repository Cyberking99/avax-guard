// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ITeleporterReceiver} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Vulnerable ICM receiver: validates origin parameters but forgets to check msg.sender.
contract VulnerableICMReceiver is ITeleporterReceiver {
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    mapping(address => uint256) public credits;

    constructor(bytes32 trustedChainID_, address trustedSender_) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) external override {
        require(sourceBlockchainID == trustedChainID, "Untrusted chain");
        require(originSenderAddress == trustedSender, "Untrusted sender");

        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        credits[recipient] += amount;
    }
}
