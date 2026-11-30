// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {
    IAllowList,
    INativeMinter,
    IRewardManager
} from "../interfaces/IAvalancheInterfaces.sol";

/// @notice Vulnerable L1 treasury: unprotected external entrypoint reaches NativeMinter via helper.
contract VulnerableGasFaucet {
    INativeMinter public constant NATIVE_MINTER =
        INativeMinter(0x0200000000000000000000000000000000000001);

    function mintGas(address recipient, uint256 amount) external {
        _mintInternal(recipient, amount);
    }

    function _mintInternal(address recipient, uint256 amount) internal {
        NATIVE_MINTER.mintNativeCoin(recipient, amount);
    }
}

/// @notice Vulnerable L1 admin proxy exposing TxAllowList and RewardManager without access control.
contract VulnerableAllowListManager {
    IAllowList public constant TX_ALLOW_LIST =
        IAllowList(0x0200000000000000000000000000000000000002);
    IRewardManager public constant REWARD_MANAGER =
        IRewardManager(0x0200000000000000000000000000000000000004);

    function whitelist(address account) external {
        TX_ALLOW_LIST.setEnabled(account);
    }

    function updateRewardRecipient(address recipient) external {
        REWARD_MANAGER.setRewardAddress(recipient);
    }
}
