"""Canonical Avalanche addresses, interfaces, and cryptographic constants."""

from __future__ import annotations

# Subnet-EVM / Coreth stateful precompile addresses (0x0200... prefix)
CONTRACT_DEPLOYER_ALLOW_LIST_ADDR = "0x0200000000000000000000000000000000000000"
NATIVE_MINTER_ADDR = "0x0200000000000000000000000000000000000001"
TX_ALLOW_LIST_ADDR = "0x0200000000000000000000000000000000000002"
FEE_MANAGER_ADDR = "0x0200000000000000000000000000000000000003"
REWARD_MANAGER_ADDR = "0x0200000000000000000000000000000000000004"
WARP_MESSENGER_ADDR = "0x0200000000000000000000000000000000000005"

ADMIN_PRECOMPILE_ADDRESSES: dict[str, str] = {
    CONTRACT_DEPLOYER_ALLOW_LIST_ADDR: "ContractDeployerAllowList",
    NATIVE_MINTER_ADDR: "NativeMinter",
    TX_ALLOW_LIST_ADDR: "TxAllowList",
    FEE_MANAGER_ADDR: "FeeManager",
    REWARD_MANAGER_ADDR: "RewardManager",
}

ADMIN_PRECOMPILE_INTERFACES: set[str] = {
    "IAllowList",
    "INativeMinter",
    "IFeeManager",
    "IRewardManager",
    "IContractDeployerAllowList",
    "ITxAllowList",
}

PRIVILEGED_PRECOMPILE_FUNCTIONS: set[str] = {
    # IAllowList (shared across 0x0200...0000 - 0x0200...0004)
    "setAdmin",
    "setManager",
    "setEnabled",
    "setNone",
    # INativeMinter
    "mintNativeCoin",
    # IFeeManager
    "setFeeConfig",
    # IRewardManager
    "setRewardAddress",
    "allowFeeRecipients",
    "disableRewards",
}

# Avalanche Granite upgrade (ACP-204 / EIP-7951) secp256r1 precompile
P256_VERIFY_ADDR = "0x0000000000000000000000000000000000000100"
P256_VERIFY_INT = 0x100

# NIST P-256 (secp256r1) curve order N and half-order N/2 (floor)
P256_ORDER_N = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551
P256_HALF_ORDER = 0x7FFFFFFF800000007FFFFFFFFFFFFFFFDE737D56D38BCF4279DCE5617E3192A8

# Canonical Avalanche ICM / Teleporter names
TELEPORTER_RECEIVE_EXTERNAL = "receiveTeleporterMessage"
TELEPORTER_RECEIVE_INTERNAL = "_receiveTeleporterMessage"

SAFE_TELEPORTER_BASE_CONTRACTS: set[str] = {
    "TeleporterRegistryApp",
    "TeleporterOwnerUpgradeable",
    "TeleporterRegistryOwnableApp",
}

WARP_VERIFIED_FUNCTIONS: set[str] = {
    "getVerifiedWarpMessage",
    "getVerifiedWarpBlockHash",
}
