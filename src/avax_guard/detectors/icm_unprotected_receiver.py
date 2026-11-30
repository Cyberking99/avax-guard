"""Detector for Avalanche ICM/Teleporter receivers missing msg.sender validation."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.utils.output import Output

from avax_guard.constants import (
    SAFE_TELEPORTER_BASE_CONTRACTS,
    TELEPORTER_RECEIVE_EXTERNAL,
)
from avax_guard.utils import is_msg_sender_checked


class ICMUnprotectedReceiver(AbstractDetector):
    """Detect receiveTeleporterMessage implementations without Teleporter caller validation."""

    ARGUMENT = "avax-icm-unprotected-receiver"
    HELP = "Avalanche ICM receiveTeleporterMessage missing TeleporterMessenger caller check"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://github.com/Cyberking99/avax-guard#avax-icm-unprotected-receiver"
    WIKI_TITLE = "Unprotected Avalanche ICM / Teleporter Receiver"
    WIKI_DESCRIPTION = (
        "A contract implementing `ITeleporterReceiver.receiveTeleporterMessage` does not restrict "
        "`msg.sender` to the canonical `TeleporterMessenger` or a valid `TeleporterRegistry` entry. "
        "Any external account on the destination chain can invoke `receiveTeleporterMessage` "
        "directly and forge arbitrary cross-L1 messages."
    )
    WIKI_EXPLOIT_SCENARIO = """
```solidity
contract VulnerableVault is ITeleporterReceiver {
    function receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) external override {
        // Missing: require(msg.sender == address(teleporterMessenger));
        (address recipient, uint256 amount) = abi.decode(message, (address, uint256));
        _credit(recipient, amount);
    }
}
```
An attacker calls `receiveTeleporterMessage` directly on the destination Avalanche L1 with spoofed
`sourceBlockchainID` and `originSenderAddress` values, bypassing Avalanche Warp Messaging entirely.
"""
    WIKI_RECOMMENDATION = (
        "Inherit from `TeleporterRegistryApp` or `TeleporterOwnerUpgradeable` (from "
        "`ava-labs/icm-services`) and implement `_receiveTeleporterMessage`, or explicitly enforce "
        "`require(msg.sender == address(teleporterMessenger))` in `receiveTeleporterMessage`."
    )

    def _detect(self) -> list[Output]:
        results: list[Output] = []

        for contract in self.compilation_unit.contracts_derived:
            if contract.is_interface or contract.is_library or contract.is_abstract:
                continue

            for func in contract.functions:
                if func.name != TELEPORTER_RECEIVE_EXTERNAL:
                    continue
                if not func.is_implemented or func.visibility not in ("external", "public"):
                    continue
                # Inherited unmodified from canonical TeleporterRegistryApp / Upgradeable base
                if func.contract_declarer.name in SAFE_TELEPORTER_BASE_CONTRACTS:
                    continue

                if not is_msg_sender_checked(func):
                    info = [
                        func,
                        (
                            " implements Avalanche ICM `receiveTeleporterMessage` without "
                            "restricting `msg.sender` to `TeleporterMessenger` or "
                            "`TeleporterRegistry`.\n"
                        ),
                    ]
                    results.append(self.generate_result(info))

        return results
