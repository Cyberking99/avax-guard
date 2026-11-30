// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

/// @notice Minimal canonical Avalanche ICM, Warp, and Subnet-EVM precompile interfaces
/// aligned with ava-labs/icm-services and ava-labs/subnet-evm.

struct TeleporterFeeInfo {
    address feeTokenAddress;
    uint256 amount;
}

struct TeleporterMessageInput {
    bytes32 destinationBlockchainID;
    address destinationAddress;
    TeleporterFeeInfo feeInfo;
    uint256 requiredGasLimit;
    address[] allowedRelayerAddresses;
    bytes message;
}

interface ITeleporterMessenger {
    function sendCrossChainMessage(TeleporterMessageInput calldata messageInput)
        external
        returns (bytes32 messageID);

    function messageReceived(bytes32 messageID) external view returns (bool);
}

interface ITeleporterReceiver {
    function receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) external;
}

interface ITeleporterRegistry {
    function getLatestTeleporter() external view returns (ITeleporterMessenger);

    function getVersionFromAddress(address protocolAddress) external view returns (uint256);

    function getAddressFromVersion(uint256 version) external view returns (address);
}

/// @notice Reference base contract mirroring ava-labs/icm-services TeleporterRegistryApp.
abstract contract TeleporterRegistryApp is ITeleporterReceiver {
    ITeleporterRegistry public immutable teleporterRegistry;
    uint256 private minTeleporterVersion;

    constructor(address teleporterRegistryAddress, uint256 minTeleporterVersion_) {
        require(teleporterRegistryAddress != address(0), "TeleporterRegistryApp: zero registry");
        teleporterRegistry = ITeleporterRegistry(teleporterRegistryAddress);
        minTeleporterVersion = minTeleporterVersion_;
    }

    function receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) external override {
        uint256 senderVersion = teleporterRegistry.getVersionFromAddress(msg.sender);
        require(senderVersion >= minTeleporterVersion, "TeleporterRegistryApp: invalid teleporter");
        _receiveTeleporterMessage(sourceBlockchainID, originSenderAddress, message);
    }

    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) internal virtual;

    function _getTeleporterMessenger() internal view returns (ITeleporterMessenger) {
        return teleporterRegistry.getLatestTeleporter();
    }
}

struct WarpMessage {
    bytes32 sourceChainID;
    address originSenderAddress;
    bytes payload;
}

struct WarpBlockHash {
    bytes32 sourceChainID;
    bytes32 blockHash;
}

/// @notice Subnet-EVM / Coreth Warp Messenger precompile at 0x0200000000000000000000000000000000000005.
interface IWarpMessenger {
    function getBlockchainID() external view returns (bytes32 blockchainID);

    function sendWarpMessage(bytes calldata payload) external returns (bytes32 messageID);

    function getVerifiedWarpMessage(uint32 index)
        external
        view
        returns (WarpMessage memory message, bool valid);

    function getVerifiedWarpBlockHash(uint32 index)
        external
        view
        returns (WarpBlockHash memory warpBlockHash, bool valid);
}

/// @notice Subnet-EVM AllowList interface shared by ContractDeployerAllowList (0x0200...0000),
/// NativeMinter (0x0200...0001), TxAllowList (0x0200...0002), FeeManager (0x0200...0003),
/// and RewardManager (0x0200...0004).
interface IAllowList {
    function setAdmin(address addr) external;

    function setManager(address addr) external;

    function setEnabled(address addr) external;

    function setNone(address addr) external;

    function readAllowList(address addr) external view returns (uint256 role);
}

interface INativeMinter is IAllowList {
    function mintNativeCoin(address addr, uint256 amount) external;
}

interface IFeeManager is IAllowList {
    function setFeeConfig(
        uint256 gasLimit,
        uint256 targetBlockRate,
        uint256 minBaseFee,
        uint256 targetGas,
        uint256 baseFeeChangeDenominator,
        uint256 minBlockGasCost,
        uint256 maxBlockGasCost,
        uint256 blockGasCostStep
    ) external;

    function getFeeConfig()
        external
        view
        returns (
            uint256 gasLimit,
            uint256 targetBlockRate,
            uint256 minBaseFee,
            uint256 targetGas,
            uint256 baseFeeChangeDenominator,
            uint256 minBlockGasCost,
            uint256 maxBlockGasCost,
            uint256 blockGasCostStep
        );
}

interface IRewardManager is IAllowList {
    function setRewardAddress(address addr) external;

    function allowFeeRecipients() external;

    function disableRewards() external;

    function currentRewardAddress() external view returns (address);
}
