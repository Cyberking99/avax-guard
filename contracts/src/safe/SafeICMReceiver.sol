// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    ITeleporterReceiver,
    TeleporterRegistryApp
} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Safe ICM receiver using an explicit TeleporterMessenger modifier.
contract SafeICMReceiverDirect is ITeleporterReceiver {
    address public immutable teleporterMessenger;
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    mapping(address => uint256) public credits;

    modifier onlyTeleporter() {
        require(msg.sender == teleporterMessenger, "Caller is not TeleporterMessenger");
        _;
    }

    constructor(address teleporterMessenger_, bytes32 trustedChainID_, address trustedSender_) {
        teleporterMessenger = teleporterMessenger_;
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) external override onlyTeleporter {
        require(sourceBlockchainID == trustedChainID, "Untrusted chain");
        require(originSenderAddress == trustedSender, "Untrusted sender");

        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        credits[recipient] += amount;
    }
}

/// @notice Safe ICM receiver inheriting from TeleporterRegistryApp.
contract SafeICMReceiverRegistry is TeleporterRegistryApp {
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    mapping(address => uint256) public credits;

    constructor(
        address registryAddress,
        uint256 minVersion,
        bytes32 trustedChainID_,
        address trustedSender_
    ) TeleporterRegistryApp(registryAddress, minVersion) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) internal override {
        require(sourceBlockchainID == trustedChainID, "Untrusted chain");
        require(originSenderAddress == trustedSender, "Untrusted sender");

        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        credits[recipient] += amount;
    }
}
