use brush_parser::ast::{
    ArithmeticExpr, ArithmeticTarget, BinaryOperator, UnaryAssignmentOperator, UnaryOperator,
};

use crate::shell::state::{ShellState, VarValue};

/// Evaluate a parsed [`ArithmeticExpr`] against [`ShellState`].
pub fn eval_arith_expr(state: &mut ShellState, expr: &ArithmeticExpr) -> Result<i64, String> {
    eval_arith_inner(state, expr, 0)
}

fn eval_arith_inner(
    state: &mut ShellState,
    expr: &ArithmeticExpr,
    depth: usize,
) -> Result<i64, String> {
    if depth > 64 {
        return Err("arithmetic recursion limit exceeded".to_owned());
    }
    match expr {
        ArithmeticExpr::Literal(n) => Ok(*n),
        ArithmeticExpr::Reference(target) => read_target(state, target, depth + 1),
        ArithmeticExpr::UnaryOp(op, inner) => {
            let val = eval_arith_inner(state, inner, depth + 1)?;
            Ok(match op {
                UnaryOperator::UnaryPlus => val,
                UnaryOperator::UnaryMinus => val.wrapping_neg(),
                UnaryOperator::BitwiseNot => !val,
                UnaryOperator::LogicalNot => i64::from(val == 0),
            })
        }
        ArithmeticExpr::BinaryOp(op, lhs, rhs) => match op {
            BinaryOperator::LogicalAnd => {
                let l = eval_arith_inner(state, lhs, depth + 1)?;
                if l == 0 {
                    Ok(0)
                } else {
                    let r = eval_arith_inner(state, rhs, depth + 1)?;
                    Ok(i64::from(r != 0))
                }
            }
            BinaryOperator::LogicalOr => {
                let l = eval_arith_inner(state, lhs, depth + 1)?;
                if l != 0 {
                    Ok(1)
                } else {
                    let r = eval_arith_inner(state, rhs, depth + 1)?;
                    Ok(i64::from(r != 0))
                }
            }
            BinaryOperator::Comma => {
                let _ = eval_arith_inner(state, lhs, depth + 1)?;
                eval_arith_inner(state, rhs, depth + 1)
            }
            _ => {
                let l = eval_arith_inner(state, lhs, depth + 1)?;
                let r = eval_arith_inner(state, rhs, depth + 1)?;
                apply_binary_op(*op, l, r)
            }
        },
        ArithmeticExpr::Conditional(cond, then_e, else_e) => {
            let c = eval_arith_inner(state, cond, depth + 1)?;
            if c != 0 {
                eval_arith_inner(state, then_e, depth + 1)
            } else {
                eval_arith_inner(state, else_e, depth + 1)
            }
        }
        ArithmeticExpr::Assignment(target, rhs) => {
            let val = eval_arith_inner(state, rhs, depth + 1)?;
            write_target(state, target, val, depth + 1)?;
            Ok(val)
        }
        ArithmeticExpr::BinaryAssignment(op, target, rhs) => {
            let cur = read_target(state, target, depth + 1)?;
            let r = eval_arith_inner(state, rhs, depth + 1)?;
            let new_val = apply_binary_op(*op, cur, r)?;
            write_target(state, target, new_val, depth + 1)?;
            Ok(new_val)
        }
        ArithmeticExpr::UnaryAssignment(op, target) => {
            let cur = read_target(state, target, depth + 1)?;
            let new_val = match op {
                UnaryAssignmentOperator::PrefixIncrement
                | UnaryAssignmentOperator::PostfixIncrement => cur.wrapping_add(1),
                UnaryAssignmentOperator::PrefixDecrement
                | UnaryAssignmentOperator::PostfixDecrement => cur.wrapping_sub(1),
            };
            write_target(state, target, new_val, depth + 1)?;
            Ok(match op {
                UnaryAssignmentOperator::PrefixIncrement
                | UnaryAssignmentOperator::PrefixDecrement => new_val,
                UnaryAssignmentOperator::PostfixIncrement
                | UnaryAssignmentOperator::PostfixDecrement => cur,
            })
        }
    }
}

fn apply_binary_op(op: BinaryOperator, l: i64, r: i64) -> Result<i64, String> {
    match op {
        BinaryOperator::Power => {
            if r < 0 {
                return Err("exponent less than 0".to_owned());
            }
            let mut result: i64 = 1;
            let mut base = l;
            let mut exp = r as u64;
            while exp > 0 {
                if exp & 1 == 1 {
                    result = result.wrapping_mul(base);
                }
                exp >>= 1;
                if exp > 0 {
                    base = base.wrapping_mul(base);
                }
            }
            Ok(result)
        }
        BinaryOperator::Multiply => Ok(l.wrapping_mul(r)),
        BinaryOperator::Divide => {
            if r == 0 {
                Err("division by 0".to_owned())
            } else {
                Ok(l.wrapping_div(r))
            }
        }
        BinaryOperator::Modulo => {
            if r == 0 {
                Err("division by 0".to_owned())
            } else {
                Ok(l.wrapping_rem(r))
            }
        }
        BinaryOperator::Add => Ok(l.wrapping_add(r)),
        BinaryOperator::Subtract => Ok(l.wrapping_sub(r)),
        BinaryOperator::ShiftLeft => Ok(l.wrapping_shl((r as u64 & 63) as u32)),
        BinaryOperator::ShiftRight => Ok(l.wrapping_shr((r as u64 & 63) as u32)),
        BinaryOperator::LessThan => Ok(i64::from(l < r)),
        BinaryOperator::LessThanOrEqualTo => Ok(i64::from(l <= r)),
        BinaryOperator::GreaterThan => Ok(i64::from(l > r)),
        BinaryOperator::GreaterThanOrEqualTo => Ok(i64::from(l >= r)),
        BinaryOperator::Equals => Ok(i64::from(l == r)),
        BinaryOperator::NotEquals => Ok(i64::from(l != r)),
        BinaryOperator::BitwiseAnd => Ok(l & r),
        BinaryOperator::BitwiseXor => Ok(l ^ r),
        BinaryOperator::BitwiseOr => Ok(l | r),
        BinaryOperator::LogicalAnd => Ok(i64::from(l != 0 && r != 0)),
        BinaryOperator::LogicalOr => Ok(i64::from(l != 0 || r != 0)),
        BinaryOperator::Comma => Ok(r),
    }
}

fn read_target(
    state: &mut ShellState,
    target: &ArithmeticTarget,
    depth: usize,
) -> Result<i64, String> {
    if depth > 64 {
        return Err("arithmetic recursion limit exceeded".to_owned());
    }
    let raw = match target {
        ArithmeticTarget::Variable(name) => state.get_var(name).unwrap_or_default(),
        ArithmeticTarget::ArrayElement(name, idx_expr) => {
            let idx = eval_arith_inner(state, idx_expr, depth + 1)?;
            let resolved = state.resolve_nameref(name);
            match state.vars.get(&resolved).map(|v| &v.value) {
                Some(VarValue::IndexedArray(map)) => {
                    if idx < 0 {
                        let max_key = map.keys().max().copied().unwrap_or(0);
                        let pos = (max_key as i64 + 1 + idx).max(0) as usize;
                        map.get(&pos).cloned().unwrap_or_default()
                    } else {
                        map.get(&(idx as usize)).cloned().unwrap_or_default()
                    }
                }
                Some(VarValue::AssocArray(map)) => {
                    map.get(&idx.to_string()).cloned().unwrap_or_default()
                }
                Some(VarValue::Scalar(s)) => {
                    if idx == 0 {
                        s.clone()
                    } else {
                        String::new()
                    }
                }
                None => String::new(),
            }
        }
    };
    eval_scalar_as_arith(state, &raw, depth + 1)
}

pub fn eval_scalar_as_arith(
    state: &mut ShellState,
    raw: &str,
    depth: usize,
) -> Result<i64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Ok(0);
    }
    if let Ok(n) = trimmed.parse::<i64>() {
        return Ok(n);
    }
    let expr = brush_parser::arithmetic::parse(trimmed).map_err(|e| e.to_string())?;
    eval_arith_inner(state, &expr, depth)
}

fn write_target(
    state: &mut ShellState,
    target: &ArithmeticTarget,
    value: i64,
    depth: usize,
) -> Result<(), String> {
    match target {
        ArithmeticTarget::Variable(name) => state.set_scalar(name, value.to_string()),
        ArithmeticTarget::ArrayElement(name, idx_expr) => {
            let idx = eval_arith_inner(state, idx_expr, depth + 1)?;
            let resolved = state.resolve_nameref(name);
            if let Some(existing) = state.vars.get(&resolved)
                && existing.readonly
            {
                return Err(format!("{resolved}: readonly variable"));
            }
            let allexport = state.options.allexport;
            let entry =
                state
                    .vars
                    .entry(resolved)
                    .or_insert_with(|| crate::shell::state::ShellVar {
                        value: VarValue::IndexedArray(std::collections::BTreeMap::new()),
                        exported: allexport,
                        readonly: false,
                        integer: false,
                        nameref: false,
                    });
            match &mut entry.value {
                VarValue::IndexedArray(map) => {
                    let pos = idx.max(0) as usize;
                    map.insert(pos, value.to_string());
                }
                VarValue::AssocArray(map) => {
                    map.insert(idx.to_string(), value.to_string());
                }
                VarValue::Scalar(prev) => {
                    let mut map = std::collections::BTreeMap::new();
                    if !prev.is_empty() {
                        map.insert(0, prev.clone());
                    }
                    map.insert(idx.max(0) as usize, value.to_string());
                    entry.value = VarValue::IndexedArray(map);
                }
            }
            Ok(())
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
mod tests {
    use super::*;
    use crate::proc::{FdTable, VirtualProcessTable};
    use crate::registry::CommandRegistry;
    use crate::{CancellationToken, ExecLimits, ProcessContext};
    use potemkin_net::DefaultDenyPolicy;
    use potemkin_vault::SandboxVault;
    use potemkin_vfs::{MemoryMount, VfsPath, VirtualRoot};
    use std::collections::BTreeMap;
    use std::sync::Arc;

    fn test_state() -> ShellState {
        let root = Arc::new(VirtualRoot::new());
        let _ = root.mount(VfsPath::root(), Arc::new(MemoryMount::new()));
        let ctx = ProcessContext {
            pid: 1,
            ppid: 0,
            uid: 1000,
            gid: 1000,
            umask: 0o022,
            cwd: VfsPath::root(),
            env: BTreeMap::new(),
            argv0: "/bin/bash".to_owned(),
            args: Vec::new(),
            fd_table: FdTable::new(),
            vfs: root,
            net: Arc::new(DefaultDenyPolicy),
            vault: Arc::new(SandboxVault::new()),
            events: None,
            limits: ExecLimits::default(),
            cancel: CancellationToken::new(),
        };
        ShellState::from_context(
            &ctx,
            Arc::new(VirtualProcessTable::default()),
            Arc::new(CommandRegistry::new()),
            1,
        )
    }

    #[test]
    fn evaluates_arithmetic_ops_and_assignments() {
        let mut st = test_state();
        let e1 = brush_parser::arithmetic::parse("x = 2 + 3 * 4, x++").expect("parse");
        assert_eq!(eval_arith_expr(&mut st, &e1).expect("eval"), 14);
        assert_eq!(st.get_var("x").as_deref(), Some("15"));

        let e2 = brush_parser::arithmetic::parse("2 ** 10").expect("parse");
        assert_eq!(eval_arith_expr(&mut st, &e2).expect("eval"), 1024);

        let e3 = brush_parser::arithmetic::parse("1 / 0").expect("parse");
        assert!(eval_arith_expr(&mut st, &e3).is_err());
    }
}
