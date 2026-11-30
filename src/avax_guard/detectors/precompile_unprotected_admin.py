"""Detector for unprotected calls to Avalanche Subnet-EVM stateful admin precompiles."""

from __future__ import annotations

from slither.core.declarations import Function
from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.slithir.operations import HighLevelCall, LowLevelCall
from slither.utils.output import Output

from avax_guard.constants import (
    ADMIN_PRECOMPILE_ADDRESSES,
    ADMIN_PRECOMPILE_INTERFACES,
    PRIVILEGED_PRECOMPILE_FUNCTIONS,
)
from avax_guard.utils import (
    is_msg_sender_checked,
    iter_reachable_nodes,
    resolve_constant_address,
)


class PrecompileUnprotectedAdmin(AbstractDetector):
    """Detect unprotected entrypoints invoking privileged Subnet-EVM stateful precompiles."""

    ARGUMENT = "avax-precompile-unprotected-admin"
    HELP = "Unprotected call to Avalanche Subnet-EVM stateful precompile (NativeMinter/AllowList/Fee/Reward)"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://github.com/Cyberking99/avax-guard#avax-precompile-unprotected-admin"
    WIKI_TITLE = "Unprotected Avalanche Subnet-EVM Stateful Precompile Call"
    WIKI_DESCRIPTION = (
        "On custom Avalanche L1s (Subnet-EVM), contracts granted Admin/Enabled roles on stateful "
        "precompiles — `ContractDeployerAllowList` (`0x0200...0000`), `NativeMinter` "
        "(`0x0200...0001`), `TxAllowList` (`0x0200...0002`), `FeeManager` (`0x0200...0003`), "
        "and `RewardManager` (`0x0200...0004`) — can mint infinite native gas tokens or rewrite "
        "chain-level fee/allowlist policy. Because precompiles authenticate `msg.sender` as the "
        "calling contract, any unprotected external entrypoint that reaches a privileged "
        "precompile function lets any caller hijack chain-level permissions."
    )
    WIKI_EXPLOIT_SCENARIO = """
```solidity
contract GasTreasury {
    INativeMinter constant MINTER = INativeMinter(0x0200000000000000000000000000000000000001);

    function mintGas(address to, uint256 amount) external {
        // Missing access control! Because GasTreasury is Enabled on NativeMinter,
        // anyone can mint unlimited native L1 gas tokens.
        MINTER.mintNativeCoin(to, amount);
    }
}
```
An attacker calls `mintGas(attacker, type(uint256).max)` and inflates the L1's native token supply.
"""
    WIKI_RECOMMENDATION = (
        "Guard every external/public entrypoint that can reach a privileged Subnet-EVM precompile "
        "with strict access control (`onlyOwner`, `AccessControl`, multisig/timelock, or an "
        "`IAllowList.readAllowList(msg.sender)` role check)."
    )

    def _describe_privileged_precompile_call(
        self,
        ir: HighLevelCall | LowLevelCall,
        entry_func: Function,
    ) -> str | None:
        dest = ir.destination
        resolved_addr = resolve_constant_address(dest, entry_func, entry_func.contract)

        if isinstance(ir, HighLevelCall):
            if ir.function_name not in PRIVILEGED_PRECOMPILE_FUNCTIONS:
                return None
            dest_type = str(getattr(dest, "type", ""))
            if resolved_addr in ADMIN_PRECOMPILE_ADDRESSES:
                precompile_name = ADMIN_PRECOMPILE_ADDRESSES[resolved_addr]
                return f"{precompile_name}.{ir.function_name}()"
            for iface in ADMIN_PRECOMPILE_INTERFACES:
                if iface in dest_type:
                    return f"{iface}.{ir.function_name}()"
            return None

        if isinstance(ir, LowLevelCall):
            if ir.function_name == "staticcall":
                return None
            if resolved_addr in ADMIN_PRECOMPILE_ADDRESSES:
                precompile_name = ADMIN_PRECOMPILE_ADDRESSES[resolved_addr]
                return f"{precompile_name} ({resolved_addr}) via {ir.function_name}()"

        return None

    def _detect(self) -> list[Output]:
        results: list[Output] = []

        for contract in self.compilation_unit.contracts_derived:
            if contract.is_interface or contract.is_library or contract.is_abstract:
                continue

            for entry_func in contract.functions_entry_points:
                if (
                    not entry_func.is_implemented
                    or entry_func.is_constructor
                    or entry_func.view
                    or entry_func.pure
                ):
                    continue
                if is_msg_sender_checked(entry_func):
                    continue

                flagged_calls: list[tuple[str, object]] = []
                seen_labels: set[str] = set()

                for node in iter_reachable_nodes(entry_func):
                    for ir in node.irs:
                        if not isinstance(ir, (HighLevelCall, LowLevelCall)):
                            continue
                        call_label = self._describe_privileged_precompile_call(ir, entry_func)
                        if call_label is not None and call_label not in seen_labels:
                            seen_labels.add(call_label)
                            flagged_calls.append((call_label, node))

                for call_label, node in flagged_calls:
                    info = [
                        entry_func,
                        (
                            f" invokes privileged Avalanche Subnet-EVM precompile "
                            f"`{call_label}` at "
                        ),
                        node,
                        " without restricting `msg.sender`.\n",
                    ]
                    results.append(self.generate_result(info))

        return results
