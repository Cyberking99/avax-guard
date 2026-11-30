"""Detector for Avalanche ICM/Teleporter receivers missing source chain or sender validation."""

from __future__ import annotations

from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.utils.output import Output

from avax_guard.constants import (
    SAFE_TELEPORTER_BASE_CONTRACTS,
    TELEPORTER_RECEIVE_EXTERNAL,
    TELEPORTER_RECEIVE_INTERNAL,
)
from avax_guard.utils import has_state_write_or_external_call, is_parameter_validated


class ICMUnvalidatedOrigin(AbstractDetector):
    """Detect ICM handlers that mutate state without validating sourceBlockchainID & originSender."""

    ARGUMENT = "avax-icm-unvalidated-origin"
    HELP = "Avalanche ICM handler missing sourceBlockchainID or originSenderAddress validation"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://github.com/Cyberking99/avax-guard#avax-icm-unvalidated-origin"
    WIKI_TITLE = "Unvalidated Avalanche ICM Source Chain or Origin Sender"
    WIKI_DESCRIPTION = (
        "An Avalanche ICM receiver (`receiveTeleporterMessage` or `_receiveTeleporterMessage`) "
        "mutates contract state or performs external calls without validating both "
        "`sourceBlockchainID` and `originSenderAddress`. Even when `msg.sender` is restricted to "
        "`TeleporterMessenger`, Teleporter delivers messages from *any* contract on *any* connected "
        "Avalanche L1 unless the destination contract enforces an origin allowlist."
    )
    WIKI_EXPLOIT_SCENARIO = """
```solidity
contract VulnerableBridge is TeleporterRegistryApp {
    function _receiveTeleporterMessage(
        bytes32 sourceBlockchainID,
        address originSenderAddress,
        bytes calldata message
    ) internal override {
        // Missing validation of sourceBlockchainID and originSenderAddress!
        (address to, uint256 amount) = abi.decode(message, (address, uint256));
        _mint(to, amount);
    }
}
```
An attacker deploys a malicious contract on any Avalanche L1 (or on the trusted chain if only
`sourceBlockchainID` is checked) and sends a Teleporter message to mint arbitrary tokens.
"""
    WIKI_RECOMMENDATION = (
        "Validate both `sourceBlockchainID` and `originSenderAddress` before any state changes, "
        "for example via `require(trustedRemotes[sourceBlockchainID] == originSenderAddress && "
        "originSenderAddress != address(0))`."
    )

    def _detect(self) -> list[Output]:
        results: list[Output] = []

        for contract in self.compilation_unit.contracts_derived:
            if contract.is_interface or contract.is_library or contract.is_abstract:
                continue

            for func in contract.functions:
                if func.name not in (TELEPORTER_RECEIVE_EXTERNAL, TELEPORTER_RECEIVE_INTERNAL):
                    continue
                if not func.is_implemented or len(func.parameters) < 2:
                    continue
                # Skip inherited TeleporterRegistryApp.receiveTeleporterMessage wrapper;
                # its concrete subclass implements _receiveTeleporterMessage.
                if (
                    func.name == TELEPORTER_RECEIVE_EXTERNAL
                    and func.contract_declarer.name in SAFE_TELEPORTER_BASE_CONTRACTS
                ):
                    continue
                if not has_state_write_or_external_call(func):
                    continue

                source_chain_param = func.parameters[0]
                origin_sender_param = func.parameters[1]

                chain_checked = is_parameter_validated(func, source_chain_param)
                sender_checked = is_parameter_validated(func, origin_sender_param)

                missing: list[str] = []
                if not chain_checked:
                    missing.append(f"`{source_chain_param.name or 'sourceBlockchainID'}`")
                if not sender_checked:
                    missing.append(f"`{origin_sender_param.name or 'originSenderAddress'}`")

                if missing:
                    missing_str = " and ".join(missing)
                    info = [
                        func,
                        (
                            f" processes an Avalanche ICM message without validating "
                            f"{missing_str} before modifying state or making external calls.\n"
                        ),
                    ]
                    results.append(self.generate_result(info))

        return results
