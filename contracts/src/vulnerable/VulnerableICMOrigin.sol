// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TeleporterRegistryApp} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Vulnerable ICM receiver: protects msg.sender via TeleporterRegistryApp,
/// but validates neither sourceBlockchainID nor originSenderAddress.
contract VulnerableICMNoOriginCheck is TeleporterRegistryApp {
    mapping(address => uint256) public minted;

    constructor(address registry, uint256 minVersion)
        TeleporterRegistryApp(registry, minVersion)
    {}

    function _receiveTeleporterMessage(
        bytes32,
        address,
        bytes calldata message
    ) internal override {
        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        minted[recipient] += amount;
    }
}

/// @notice Vulnerable ICM receiver: validates sourceBlockchainID only,
/// allowing any contract on that chain to forge cross-L1 messages.
contract VulnerableICMPartialOriginCheck is TeleporterRegistryApp {
    bytes32 public immutable trustedChainID;
    mapping(address => uint256) public minted;

    constructor(address registry, uint256 minVersion, bytes32 trustedChainID_)
        TeleporterRegistryApp(registry, minVersion)
    {
        trustedChainID = trustedChainID_;
    }

    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address,
        bytes calldata message
    ) internal override {
        require(sourceBlockchainID == trustedChainID, "Untrusted chain");
        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        minted[recipient] += amount;
    }
}
