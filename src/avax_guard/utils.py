"""Shared Slither AST, CFG, and SlithIR helpers for Avalanche security detectors."""

from __future__ import annotations

from collections.abc import Iterable

from slither.analyses.data_dependency.data_dependency import is_dependent
from slither.core.cfg.node import Node, NodeType
from slither.core.declarations import Contract, Function, Modifier, SolidityVariableComposed
from slither.core.variables.variable import Variable
from slither.slithir.operations import (
    Binary,
    Condition,
    HighLevelCall,
    InternalCall,
    LowLevelCall,
    SolidityCall,
    TypeConversion,
)
from slither.slithir.variables import Constant

MSG_SENDER_VAR = SolidityVariableComposed("msg.sender")


def normalize_address(value: int | str) -> str | None:
    """Normalize an integer or hex string to a lowercase 40-hex-char 0x address."""
    try:
        if isinstance(value, bool):
            return None
        int_val = value if isinstance(value, int) else int(str(value).strip(), 0)
        if int_val < 0 or int_val >= 1 << 160:
            return None
        return f"0x{int_val:040x}"
    except (ValueError, TypeError):
        return None


def extract_constant_int(expr_or_var: object) -> int | None:
    """Extract an integer constant from a SlithIR Constant or numeric literal."""
    if isinstance(expr_or_var, Constant):
        val = expr_or_var.value
        if isinstance(val, int) and not isinstance(val, bool):
            return val
        if isinstance(val, str):
            try:
                return int(val, 0)
            except ValueError:
                return None
    if isinstance(expr_or_var, int) and not isinstance(expr_or_var, bool):
        return expr_or_var
    if isinstance(expr_or_var, str):
        try:
            return int(expr_or_var, 0)
        except ValueError:
            return None
    return None


def _unwrap_internal_call(call: object) -> Function | None:
    """Extract the target Function from a Slither internal_calls entry."""
    if isinstance(call, InternalCall) and isinstance(call.function, Function):
        return call.function
    if isinstance(call, Function):
        return call
    return None


def iter_reachable_functions(
    func: Function,
    visited: set[Function | Modifier] | None = None,
) -> list[Function | Modifier]:
    """Return func, all its modifiers, and all transitively reachable internal calls."""
    if visited is None:
        visited = set()
    if func in visited:
        return []
    visited.add(func)

    result: list[Function | Modifier] = [func]
    for mod in func.modifiers:
        if mod not in visited:
            visited.add(mod)
            result.append(mod)
            for internal in mod.internal_calls:
                target = _unwrap_internal_call(internal)
                if target is not None:
                    result.extend(iter_reachable_functions(target, visited))

    for internal in func.internal_calls:
        target = _unwrap_internal_call(internal)
        if target is not None:
            result.extend(iter_reachable_functions(target, visited))

    return result


def iter_reachable_nodes(func: Function) -> list[Node]:
    """Collect all CFG nodes across func, its modifiers, and internal helpers."""
    nodes: list[Node] = []
    for fn_or_mod in iter_reachable_functions(func):
        nodes.extend(fn_or_mod.nodes)
    return nodes


def is_guard_node(node: Node) -> bool:
    """Return True if a CFG node represents a conditional guard (if / require / assert)."""
    if node.type in (NodeType.IF, NodeType.IFLOOP):
        return True
    if node.contains_require_or_assert():
        return True
    for ir in node.irs:
        if isinstance(ir, Condition):
            return True
        if isinstance(ir, SolidityCall) and ir.function.name in (
            "require(bool)",
            "require(bool,string)",
            "require(bool,error)",
            "assert(bool)",
        ):
            return True
    return False


def collect_derived_vars(
    fn: Function | Modifier,
    seeds: Iterable[object],
) -> set[object]:
    """Compute intra-procedural SlithIR dataflow closure starting from `seeds`.

    Unlike Slither's built-in `is_dependent`, this explicitly propagates taint through
    mapping/array `Index` operations, struct `Member` accesses, and intermediate
    `ReferenceVariable` / `TemporaryVariable` nodes.
    """
    tainted: set[object] = set(seeds)
    changed = True
    while changed:
        changed = False
        for node in fn.nodes:
            for ir in node.irs:
                lval = getattr(ir, "lvalue", None)
                if lval is None or lval in tainted:
                    continue
                if any(read_var in tainted for read_var in ir.read):
                    tainted.add(lval)
                    changed = True
    return tainted


def _node_references_var_or_dependent(
    node: Node,
    target_vars: Iterable[Variable | SolidityVariableComposed],
    context: Function | Modifier | Contract,
) -> bool:
    """Return True if any variable read in node equals or depends on any var in target_vars."""
    targets = list(target_vars)
    if not targets:
        return False

    tainted: set[object] = (
        collect_derived_vars(context, targets)
        if isinstance(context, (Function, Modifier))
        else set(targets)
    )

    vars_read = list(node.variables_read) + list(node.solidity_variables_read)
    for var in vars_read:
        if var in tainted:
            return True
        for target in targets:
            if is_dependent(var, target, context):
                return True

    for ir in node.irs:
        for read_var in ir.read:
            if read_var in tainted:
                return True
            if isinstance(read_var, (Variable, SolidityVariableComposed)):
                for target in targets:
                    if is_dependent(read_var, target, context):
                        return True
    return False


def is_msg_sender_checked(func: Function) -> bool:
    """Return True if func (or its modifiers/internal helpers) validates msg.sender."""
    if func.is_protected():
        return True

    for fn_or_mod in iter_reachable_functions(func):
        for node in fn_or_mod.nodes:
            if is_guard_node(node) and _node_references_var_or_dependent(
                node, [MSG_SENDER_VAR], fn_or_mod
            ):
                return True
            # Recognize TeleporterRegistry pattern:
            # uint256 v = registry.getVersionFromAddress(msg.sender); require(v >= minVersion);
            for ir in node.irs:
                if (
                    isinstance(ir, HighLevelCall)
                    and ir.function_name
                    in (
                        "getVersionFromAddress",
                        "getLatestTeleporter",
                        "readAllowList",
                        "hasRole",
                    )
                    and MSG_SENDER_VAR in ir.read
                    and ir.lvalue is not None
                ):
                    for guard in fn_or_mod.nodes:
                        if is_guard_node(guard) and _node_references_var_or_dependent(
                            guard, [ir.lvalue], fn_or_mod
                        ):
                            return True
    return False


def is_parameter_validated(func: Function, param: Variable) -> bool:
    """Return True if `param` flows into a conditional check or require/assert/revert."""
    # Check directly in func and any internal helper that receives `param`
    for node in func.nodes:
        if is_guard_node(node) and _node_references_var_or_dependent(node, [param], func):
            return True
        # Also catch equality comparison feeding into revert or boolean check
        for ir in node.irs:
            if isinstance(ir, Binary) and ir.type_str in ("==", "!=", "<", "<=", ">", ">="):
                for read_var in ir.read:
                    if (
                        read_var == param
                        or (isinstance(read_var, Variable) and is_dependent(read_var, param, func))
                    ) and ir.lvalue is not None:
                        for guard in func.nodes:
                            if is_guard_node(guard) and _node_references_var_or_dependent(
                                guard, [ir.lvalue], func
                            ):
                                return True

    # Follow parameter passed into an internal helper function
    for node in func.nodes:
        for ir in node.irs:
            if isinstance(ir, InternalCall) and isinstance(ir.function, Function):
                helper = ir.function
                for idx, arg in enumerate(ir.arguments):
                    if (
                        idx < len(helper.parameters)
                        and (
                            arg == param
                            or (isinstance(arg, Variable) and is_dependent(arg, param, func))
                        )
                        and is_parameter_validated(helper, helper.parameters[idx])
                    ):
                        return True
    return False


def has_state_write_or_external_call(func: Function) -> bool:
    """Return True if func (or its reachable internal helpers) writes state or calls externally."""
    for fn_or_mod in iter_reachable_functions(func):
        if fn_or_mod.state_variables_written:
            return True
        for node in fn_or_mod.nodes:
            for ir in node.irs:
                if isinstance(ir, LowLevelCall):
                    return True
                if isinstance(ir, HighLevelCall):
                    # Ignore pure/view calls (e.g., TeleporterRegistry lookups)
                    target_fn = ir.function
                    if isinstance(target_fn, Function) and (target_fn.view or target_fn.pure):
                        continue
                    return True
    return False


def resolve_constant_address(var: object, func: Function, contract: Contract) -> str | None:
    """Best-effort resolution of a SlithIR variable to a constant 0x... address."""
    # Direct numeric/hex literal
    lit = extract_constant_int(var)
    if lit is not None:
        return normalize_address(lit)

    # Check TypeConversion(address(0x...)) inside the function
    for node in iter_reachable_nodes(func):
        for ir in node.irs:
            if isinstance(ir, TypeConversion) and ir.lvalue == var:
                inner = extract_constant_int(ir.variable)
                if inner is not None:
                    return normalize_address(inner)
                # Recurse if cast from another constant/state variable
                if ir.variable != var:
                    resolved = resolve_constant_address(ir.variable, func, contract)
                    if resolved:
                        return resolved

    # Check constant/immutable state variable initializer expression
    if isinstance(var, Variable) and hasattr(var, "expression") and var.expression is not None:
        expr_str = str(var.expression)
        for token in _extract_hex_tokens(expr_str):
            addr = normalize_address(token)
            if addr is not None:
                return addr

    # Check constructor assignments for immutable addresses
    if contract.constructor is not None and isinstance(var, Variable):
        for node in contract.constructor.nodes:
            if var in node.state_variables_written:
                for token in _extract_hex_tokens(str(node.expression)):
                    addr = normalize_address(token)
                    if addr is not None:
                        return addr

    return None


def _extract_hex_tokens(text: str) -> list[str]:
    """Extract 0x-prefixed hex tokens from a Solidity expression string."""
    tokens: list[str] = []
    idx = 0
    while True:
        pos = text.find("0x", idx)
        if pos == -1:
            pos = text.find("0X", idx)
        if pos == -1:
            break
        end = pos + 2
        while end < len(text) and text[end] in "0123456789abcdefABCDEF":
            end += 1
        if end > pos + 2:
            tokens.append(text[pos:end])
        idx = end
    return tokens
