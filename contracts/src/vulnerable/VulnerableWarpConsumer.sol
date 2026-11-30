// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IWarpMessenger, WarpMessage} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Vulnerable Warp consumer: discards the `valid` boolean completely.
contract VulnerableWarpDiscardsValid {
    IWarpMessenger public constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    bytes public lastPayload;

    constructor(bytes32 trustedChainID_, address trustedSender_) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function consume(uint32 index) external {
        (WarpMessage memory warpMsg, ) = WARP.getVerifiedWarpMessage(index);
        require(warpMsg.sourceChainID == trustedChainID, "Bad chain");
        require(warpMsg.originSenderAddress == trustedSender, "Bad sender");
        lastPayload = warpMsg.payload;
    }
}

/// @notice Vulnerable Warp consumer: unpacks `valid` but never checks it.
contract VulnerableWarpIgnoresValid {
    IWarpMessenger public constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);
    bytes32 public immutable trustedChainID;
    address public immutable trustedSender;
    bytes public lastPayload;

    constructor(bytes32 trustedChainID_, address trustedSender_) {
        trustedChainID = trustedChainID_;
        trustedSender = trustedSender_;
    }

    function consume(uint32 index) external {
        (WarpMessage memory warpMsg, bool valid) = WARP.getVerifiedWarpMessage(index);
        // Bug: `valid` is unused in any guard!
        valid;
        require(warpMsg.sourceChainID == trustedChainID, "Bad chain");
        require(warpMsg.originSenderAddress == trustedSender, "Bad sender");
        lastPayload = warpMsg.payload;
    }
}

/// @notice Vulnerable Warp consumer: checks `valid` but skips origin validation.
contract VulnerableWarpNoOriginCheck {
    IWarpMessenger public constant WARP =
        IWarpMessenger(0x0200000000000000000000000000000000000005);
    bytes public lastPayload;

    function consume(uint32 index) external {
        (WarpMessage memory warpMsg, bool valid) = WARP.getVerifiedWarpMessage(index);
        require(valid, "Invalid warp message");
        lastPayload = warpMsg.payload;
    }
}
