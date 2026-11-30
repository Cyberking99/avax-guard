// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {TeleporterRegistryApp} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Safe ICM receiver validating (sourceBlockchainID -> originSenderAddress) via mapping.
contract SafeICMOriginMapping is TeleporterRegistryApp {
    mapping(bytes32 => address) public trustedRemotes;
    mapping(address => uint256) public minted;

    constructor(
        address registry,
        uint256 minVersion,
        bytes32 remoteChainID,
        address remoteContract
    ) TeleporterRegistryApp(registry, minVersion) {
        trustedRemotes[remoteChainID] = remoteContract;
    }

    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) internal override {
        address expected = trustedRemotes[sourceBlockchainID];
        require(expected != address(0) && expected == originSenderAddress, "Untrusted origin");

        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        minted[recipient] += amount;
    }
}

/// @notice Safe ICM receiver validating both origin arguments inside an internal helper.
contract SafeICMOriginHelper is TeleporterRegistryApp {
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    mapping(address => uint256) public minted;

    constructor(
        address registry,
        uint256 minVersion,
        bytes32 trustedChainID_,
        address trustedSender_
    ) TeleporterRegistryApp(registry, minVersion) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) internal override {
        _assertTrustedOrigin(sourceBlockchainID, originSenderAddress);
        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        minted[recipient] += amount;
    }

    function _assertTrustedOrigin(bytes32 chainID, address sender) internal view {
        if (chainID != trustedChainID || sender != trustedSender) {
            revert("Untrusted origin");
        }
    }
}
