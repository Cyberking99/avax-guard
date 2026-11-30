// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    IWarpMessenger,
    WarpBlockHash,
    WarpMessage
} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Safe Warp message consumer validating `valid`, `sourceChainID`, and `originSenderAddress`.
contract SafeWarpMessageConsumer {
    IWarpMessenger public constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    mapping(bytes32 => bool) public processed;
    bytes public lastPayload;

    constructor(bytes32 trustedChainID_, address trustedSender_) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function consume(uint32 index) external {
        (WarpMessage memory warpMsg, bool valid) = WARP.getVerifiedWarpMessage(index);
        require(valid, "Invalid warp message");
        require(warpMsg.sourceChainID == trustedChainID, "Untrusted chain");
        require(warpMsg.originSenderAddress == trustedSender, "Untrusted sender");

        bytes32 msgHash = keccak256(
            abi.encode(warpMsg.sourceChainID, warpMsg.originSenderAddress, warpMsg.payload)
        );
        require(!processed[msgHash], "Already processed");
        processed[msgHash] = true;
        lastPayload = warpMsg.payload;
    }
}

/// @notice Safe Warp block hash consumer validating `valid` and `sourceChainID`.
contract SafeWarpBlockHashConsumer {
    IWarpMessenger public constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);
    bytes32 public immutable trustedChainID;
    bytes32 public latestBlockHash;

    constructor(bytes32 trustedChainID_) {
        trustedChainID = trustedChainID_;
    }

    function recordBlockHash(uint32 index) external {
        (WarpBlockHash memory wb, bool valid) = WARP.getVerifiedWarpBlockHash(index);
        if (!valid || wb.sourceChainID != trustedChainID) {
            revert("Invalid warp block hash");
        }
        latestBlockHash = wb.blockHash;
    }
}
