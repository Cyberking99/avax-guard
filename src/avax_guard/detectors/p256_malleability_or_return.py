"""Detector for Avalanche Granite (ACP-204 / EIP-7951) P256Verify precompile misuse."""

from __future__ import annotations

import re

from slither.core.declarations import Contract, Function
from slither.detectors.abstract_detector import AbstractDetector, DetectorClassification
from slither.slithir.operations import (
    Binary,
    Length,
    LowLevelCall,
    SolidityCall,
    Unpack,
)
from slither.utils.output import Output

from avax_guard.constants import P256_HALF_ORDER, P256_ORDER_N, P256_VERIFY_ADDR
from avax_guard.utils import (
    collect_derived_vars,
    extract_constant_int,
    is_guard_node,
    iter_reachable_functions,
    resolve_constant_address,
)

_P256_HALF_HEX = f"{P256_HALF_ORDER:064x}"
_P256_ORDER_HEX = f"{P256_ORDER_N:064x}"
_ASM_P256_CALL_RE = re.compile(
    r"staticcall\s*\([^,]+,\s*(0x0*100|256)\b",
    re.IGNORECASE,
)


class P256MalleabilityOrReturn(AbstractDetector):
    """Detect unsafe usage of Avalanche Granite's ACP-204 P256Verify precompile (0x0100)."""

    ARGUMENT = "avax-p256-malleability-or-return"
    HELP = "Granite ACP-204 P256Verify (0x100) missing s <= N/2 check or unsafe returndata handling"
    IMPACT = DetectorClassification.HIGH
    CONFIDENCE = DetectorClassification.HIGH

    WIKI = "https://github.com/Cyberking99/avax-guard#avax-p256-malleability-or-return"
    WIKI_TITLE = "Unsafe Avalanche Granite ACP-204 P256Verify Precompile Usage"
    WIKI_DESCRIPTION = (
        "Avalanche's Granite upgrade (ACP-204 / EIP-7951) activates the native `P256Verify` "
        "(`secp256r1`) precompile at `0x0000000000000000000000000000000000000100`. Two critical "
        "footguns affect contracts calling it directly:\n"
        "1. **Empty returndata on invalid signature:** On verification failure, `P256Verify` does "
        "not revert — `staticcall` succeeds (`ok == true`) and returns 0 bytes. Checking only `ok` "
        "accepts forged signatures! Callers must verify `ok && ret.length == 32 && "
        "abi.decode(ret, (uint256)) == 1`.\n"
        "2. **Signature malleability:** Per FIPS 186-5 and EIP-7951/ACP-204, the precompile does "
        "not reject high-`s` signatures (`s > N/2`). Smart accounts and replay-sensitive verifiers "
        "must enforce `s <= N/2` (`0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`)."
    )
    WIKI_EXPLOIT_SCENARIO = """
```solidity
function verify(bytes32 hash, uint256 r, uint256 s, uint256 x, uint256 y) external view returns (bool) {
    (bool ok, ) = address(0x100).staticcall(abi.encode(hash, r, s, x, y));
    return ok; // BUG: returns true even when the signature is completely invalid!
}
```
Because `P256Verify` returns empty bytes instead of reverting on invalid signatures, `ok` is `true`
for arbitrary invalid `(r, s)` inputs, bypassing passkey/WebAuthn authentication completely.
"""
    WIKI_RECOMMENDATION = (
        "Before calling `0x0100`, enforce `if (s > P256_N_DIV_2) return false;` where "
        "`P256_N_DIV_2 = 0x7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8`. "
        "After `staticcall`, verify `ok && ret.length == 32 && abi.decode(ret, (uint256)) == 1`."
    )

    def _has_low_s_malleability_check(self, func: Function, contract: Contract) -> bool:
        """Check if func (or reachable helpers) compares against secp256r1 N/2."""
        # Collect names of contract constants initialized with N/2 or N
        curve_const_vars: set[object] = set()
        for sv in contract.state_variables:
            expr_str = str(sv.expression or "").lower()
            if _P256_HALF_HEX in expr_str or _P256_ORDER_HEX in expr_str:
                curve_const_vars.add(sv)
            else:
                val = extract_constant_int(sv.expression)
                if val in (P256_HALF_ORDER, P256_ORDER_N):
                    curve_const_vars.add(sv)

        for fn_or_mod in iter_reachable_functions(func):
            tainted_consts = collect_derived_vars(fn_or_mod, curve_const_vars)
            for node in fn_or_mod.nodes:
                node_text = str(node.expression or "").lower()
                # Direct hex literal check in a comparison / guard
                if (_P256_HALF_HEX in node_text or _P256_ORDER_HEX in node_text) and (
                    is_guard_node(node) or any(op in node_text for op in ("<=", ">", "<", ">="))
                ):
                    return True

                for ir in node.irs:
                    if isinstance(ir, Binary) and ir.type_str in ("<", "<=", ">", ">="):
                        for operand in (ir.variable_left, ir.variable_right):
                            if operand in tainted_consts:
                                return True
                            lit = extract_constant_int(operand)
                            if lit in (P256_HALF_ORDER, P256_ORDER_N):
                                return True
        return False

    def _inspect_staticcall_return_handling(
        self,
        func: Function,
        call_ir: LowLevelCall,
    ) -> list[str]:
        """Verify that both returndata length and decoded value == 1 are checked."""
        issues: list[str] = []
        tuple_lval = call_ir.lvalue
        ret_var = None

        if tuple_lval is not None:
            for node in func.nodes:
                for ir in node.irs:
                    if isinstance(ir, Unpack) and ir.tuple == tuple_lval and ir.index == 1:
                        ret_var = ir.lvalue
                        break

        if ret_var is None:
            issues.append(
                "discards `staticcall` returndata (invalid P-256 signatures still return `ok == true`)"
            )
            return issues

        ret_tainted = collect_derived_vars(func, [ret_var])
        checks_length = False
        checks_decoded_value = False

        for node in func.nodes:
            for ir in node.irs:
                if isinstance(ir, Length) and ir.value in ret_tainted:
                    checks_length = True
                if (
                    isinstance(ir, SolidityCall)
                    and "abi.decode" in ir.function.name
                    and any(arg in ret_tainted for arg in ir.arguments)
                ):
                    checks_decoded_value = True
                # Also allow inline assembly mload / returndatasize on ret
                if node.inline_asm:
                    asm = node.inline_asm.lower()
                    if "returndatasize" in asm or "mload" in asm:
                        checks_length = True
                        checks_decoded_value = True

            # Check if decoded return data flows into a comparison or return statement
            node_expr = str(node.expression or "")
            if ".length" in node_expr and any(v in ret_tainted for v in node.variables_read):
                checks_length = True

        if not checks_length:
            issues.append(
                "does not verify `returndata.length == 32` before interpreting `P256Verify` output"
            )
        if not checks_decoded_value:
            issues.append(
                "does not decode and verify `P256Verify` returndata equals `1`"
            )
        return issues

    def _detect(self) -> list[Output]:
        results: list[Output] = []

        for contract in self.compilation_unit.contracts_derived:
            if contract.is_interface or contract.is_library or contract.is_abstract:
                continue

            for func in contract.functions:
                if not func.is_implemented:
                    continue

                low_s_checked = self._has_low_s_malleability_check(func, contract)

                for node in func.nodes:
                    # 1. Solidity low-level staticcall to 0x0100
                    for ir in node.irs:
                        if not isinstance(ir, LowLevelCall):
                            continue
                        if ir.function_name not in ("staticcall", "call"):
                            continue
                        dest_addr = resolve_constant_address(ir.destination, func, contract)
                        if dest_addr != P256_VERIFY_ADDR:
                            continue

                        issues = self._inspect_staticcall_return_handling(func, ir)
                        if not low_s_checked:
                            issues.append(
                                "omits `s <= N/2` check against secp256r1 signature malleability"
                            )

                        if issues:
                            issue_text = "; ".join(issues)
                            info = [
                                func,
                                (
                                    " calls Avalanche Granite `ACP-204` `P256Verify` precompile "
                                    "(`0x0100`) at "
                                ),
                                node,
                                f" and {issue_text}.\n",
                            ]
                            results.append(self.generate_result(info))

                    # 2. Inline assembly staticcall to 0x100 / 256
                    if node.inline_asm and _ASM_P256_CALL_RE.search(node.inline_asm):
                        asm_issues: list[str] = []
                        asm_lower = node.inline_asm.lower()
                        if "returndatasize" not in asm_lower:
                            asm_issues.append(
                                "does not check `returndatasize()` on inline-assembly `P256Verify`"
                            )
                        if not low_s_checked:
                            asm_issues.append(
                                "omits `s <= N/2` check against secp256r1 signature malleability"
                            )
                        if asm_issues:
                            info = [
                                func,
                                (
                                    " calls Avalanche Granite `ACP-204` `P256Verify` precompile "
                                    "in assembly at "
                                ),
                                node,
                                f" and {'; '.join(asm_issues)}.\n",
                            ]
                            results.append(self.generate_result(info))

        return results
