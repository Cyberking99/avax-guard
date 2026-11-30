"""Detector for unchecked Avalanche Warp Messaging (AWM) precompile calls."""

from __future__ import annotations

from slither.core.declarations import Function
from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.slithir.operations import HighLevelCall, Member, Return, Unpack
from slither.utils.output import Output

from avax_guard.constants import WARP_MESSENGER_ADDR, WARP_VERIFIED_FUNCTIONS
from avax_guard.utils import (
    collect_derived_vars,
    has_state_write_or_external_call,
    is_guard_node,
    resolve_constant_address,
)


class WarpUncheckedVerifiedMessage(AbstractDetector):
    """Detect direct IWarpMessenger calls that ignore `valid` or omit origin validation."""

    ARGUMENT = "avax-warp-unchecked-verified-msg"
    HELP = "Direct IWarpMessenger call ignores `valid` flag or omits Warp origin checks"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://github.com/Cyberking99/avax-guard#avax-warp-unchecked-verified-msg"
    WIKI_TITLE = "Unchecked Avalanche Warp Precompile Message"
    WIKI_DESCRIPTION = (
        "Direct calls to the Avalanche Warp Messenger precompile "
        "(`0x0200000000000000000000000000000000000005`) via `getVerifiedWarpMessage(uint32)` "
        "or `getVerifiedWarpBlockHash(uint32)` return `(data, bool valid)`. Unlike a revert-on-error "
        "API, when no verified Warp message is present at `index`, the precompile returns an empty "
        "struct with `valid == false`. Discarding or failing to check `valid` — or mutating state "
        "without checking `sourceChainID` / `originSenderAddress` — enables forged cross-chain "
        "execution."
    )
    WIKI_EXPLOIT_SCENARIO = """
```solidity
IWarpMessenger constant WARP = IWarpMessenger(0x0200000000000000000000000000000000000005);

function claim(uint32 idx) external {
    (WarpMessage memory msg_, ) = WARP.getVerifiedWarpMessage(idx);
    // `valid` is discarded; if no Warp message exists, msg_ is zero-initialized!
    _execute(msg_.payload);
}
```
An attacker submits a transaction without a valid Warp predicate at `idx`, causing the precompile
to return `(empty, false)` and allowing unauthenticated execution or empty-payload exploitation.
"""
    WIKI_RECOMMENDATION = (
        "Always check `require(valid, ...)` on the boolean returned by `getVerifiedWarpMessage` / "
        "`getVerifiedWarpBlockHash`, verify `sourceChainID` (and `originSenderAddress` for "
        "messages), and track message hashes/nonces to prevent replay — or build on top of "
        "`TeleporterMessenger` / `TeleporterRegistryApp`."
    )

    def _is_warp_call(self, ir: HighLevelCall, func: Function) -> bool:
        if ir.function_name not in WARP_VERIFIED_FUNCTIONS:
            return False
        dest = ir.destination
        dest_type = str(getattr(dest, "type", ""))
        if "IWarpMessenger" in dest_type or "WarpMessenger" in dest_type:
            return True
        resolved = resolve_constant_address(dest, func, func.contract)
        return resolved == WARP_MESSENGER_ADDR

    def _var_reaches_guard(self, func: Function, var: object) -> bool:
        tainted = collect_derived_vars(func, [var])
        for node in func.nodes:
            if not is_guard_node(node):
                continue
            for v in node.variables_read:
                if v in tainted:
                    return True
            for ir in node.irs:
                if any(r in tainted for r in ir.read):
                    return True
        return False

    def _var_is_returned(self, func: Function, var: object) -> bool:
        tainted = collect_derived_vars(func, [var])
        for node in func.nodes:
            for ir in node.irs:
                if isinstance(ir, Return) and any(v in tainted for v in ir.values):
                    return True
        return False

    def _member_field_reaches_guard(
        self, func: Function, struct_var: object, field_name: str
    ) -> bool:
        field_vars: list[object] = []
        struct_tainted = collect_derived_vars(func, [struct_var])
        for node in func.nodes:
            for ir in node.irs:
                if (
                    isinstance(ir, Member)
                    and ir.variable_left in struct_tainted
                    and str(ir.variable_right) == field_name
                    and ir.lvalue is not None
                ):
                    field_vars.append(ir.lvalue)

        if not field_vars:
            return False

        field_tainted = collect_derived_vars(func, field_vars)
        for node in func.nodes:
            if not is_guard_node(node):
                continue
            for v in node.variables_read:
                if v in field_tainted:
                    return True
            for ir in node.irs:
                if any(r in field_tainted for r in ir.read):
                    return True
        return False

    def _detect(self) -> list[Output]:
        results: list[Output] = []

        for contract in self.compilation_unit.contracts_derived:
            if contract.is_interface or contract.is_library or contract.is_abstract:
                continue

            for func in contract.functions:
                if not func.is_implemented:
                    continue

                for node in func.nodes:
                    for ir in node.irs:
                        if not isinstance(ir, HighLevelCall) or not self._is_warp_call(ir, func):
                            continue

                        tuple_lval = ir.lvalue
                        struct_var = None
                        valid_var = None

                        if tuple_lval is not None:
                            for scan_node in func.nodes:
                                for scan_ir in scan_node.irs:
                                    if isinstance(scan_ir, Unpack) and scan_ir.tuple == tuple_lval:
                                        if scan_ir.index == 0:
                                            struct_var = scan_ir.lvalue
                                        elif scan_ir.index == 1:
                                            valid_var = scan_ir.lvalue

                        issues: list[str] = []

                        if valid_var is None:
                            issues.append("discards the returned `valid` boolean")
                        elif not self._var_reaches_guard(func, valid_var) and not (
                            self._var_is_returned(func, valid_var)
                        ):
                            issues.append("never checks the returned `valid` boolean")

                        # For state-mutating consumers, also require origin field validation
                        if struct_var is not None and has_state_write_or_external_call(func):
                            if not self._member_field_reaches_guard(
                                func, struct_var, "sourceChainID"
                            ):
                                issues.append("does not validate `sourceChainID`")
                            if ir.function_name == "getVerifiedWarpMessage" and (
                                not self._member_field_reaches_guard(
                                    func, struct_var, "originSenderAddress"
                                )
                            ):
                                issues.append("does not validate `originSenderAddress`")

                        if issues:
                            issue_text = "; ".join(issues)
                            info = [
                                func,
                                (
                                    f" calls `IWarpMessenger.{ir.function_name}` at "
                                ),
                                node,
                                f" but {issue_text}.\n",
                            ]
                            results.append(self.generate_result(info))

        return results
