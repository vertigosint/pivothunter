"""Athar `condition`: Sigma's grammar as the pinned CLI reads it (spec §6,
`cli/internal/condition/condition.go` at v0.5.0), with TIA's depth and token caps.

Grammar (keywords are case-insensitive, selection names are exact):
    or      := and ("or" and)*
    and     := unary ("and" unary)*
    unary   := "not" unary | primary
    primary := "(" or ")" | ("1" | "all") "of" (pattern | "them") | name

A pattern's only wildcard is `*`; `them` is every selection whose name does not start with `_`.
A pattern that matches no selection, an unknown name or a stray keyword is refused.

`to_dnf` puts the condition in negation normal form and expands it into a disjunction of
conjunctions of (selection, positive) literals: Shodan has no OR across filters, so each
conjunction becomes one query (ADR-0016 §1).
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Final

from tia.athar.profile import MAX_CONDITION_DEPTH, MAX_CONDITION_TOKENS

# A hard stop for the DNF expansion itself, far above MAX_BRANCHES: past it the caller is told
# how many branches there would be is "too many", without building them.
DNF_HARD_CAP: Final = 4096


class ConditionError(ValueError):
    pass


@dataclass(frozen=True)
class Ident:
    name: str


@dataclass(frozen=True)
class Not:
    x: Node


@dataclass(frozen=True)
class And:
    xs: tuple[Node, ...]


@dataclass(frozen=True)
class Or:
    xs: tuple[Node, ...]


Node = Ident | Not | And | Or
Literal = tuple[str, bool]  # (selection name, positive)
Conjunction = tuple[Literal, ...]


def _tokenize(text: str) -> list[str]:
    return text.replace("(", " ( ").replace(")", " ) ").split()


class _Parser:
    def __init__(self, tokens: list[str], names: list[str]) -> None:
        self.tokens = tokens
        self.pos = 0
        self.names = sorted(names)
        self.depth = 0

    def peek(self) -> str:
        return self.tokens[self.pos].lower() if self.pos < len(self.tokens) else ""

    def next(self) -> str:
        token = self.tokens[self.pos]
        self.pos += 1
        return token

    def _enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_CONDITION_DEPTH:
            raise ConditionError(f"condition nested deeper than {MAX_CONDITION_DEPTH}")

    def parse_or(self) -> Node:
        self._enter()
        items = [self.parse_and()]
        while self.peek() == "or":
            self.next()
            items.append(self.parse_and())
        self.depth -= 1
        return items[0] if len(items) == 1 else Or(tuple(items))

    def parse_and(self) -> Node:
        items = [self.parse_unary()]
        while self.peek() == "and":
            self.next()
            items.append(self.parse_unary())
        return items[0] if len(items) == 1 else And(tuple(items))

    def parse_unary(self) -> Node:
        if self.peek() == "not":
            self.next()
            self._enter()
            inner = self.parse_unary()
            self.depth -= 1
            return Not(inner)
        return self.parse_primary()

    def parse_primary(self) -> Node:
        token = self.peek()
        if token == "":
            raise ConditionError("unexpected end of condition")
        if token == "(":
            self.next()
            inner = self.parse_or()
            if self.peek() != ")":
                raise ConditionError("missing closing parenthesis")
            self.next()
            return inner
        if token in (")", "and", "or", "of", "them"):
            raise ConditionError(f"unexpected {self.tokens[self.pos]!r}")
        if token in ("1", "all"):
            self.next()
            if self.peek() != "of":
                raise ConditionError(f'expected "of" after {token!r}')
            self.next()
            if self.peek() == "":
                raise ConditionError(f'expected a pattern or "them" after "{token} of"')
            matched = self._expand(self.next())
            nodes = tuple(Ident(m) for m in matched)
            if len(nodes) == 1:
                return nodes[0]
            return Or(nodes) if token == "1" else And(nodes)
        name = self.next()
        if name not in self.names:
            raise ConditionError(f"unknown selection {name!r}")
        return Ident(name)

    def _expand(self, pattern: str) -> list[str]:
        if pattern.lower() == "them":
            out = [n for n in self.names if not n.startswith("_")]
        else:
            regex = re.compile("^" + re.escape(pattern).replace(r"\*", ".*") + "$")
            out = [n for n in self.names if regex.match(n)]
        if not out:
            raise ConditionError(f"{pattern!r} matches no selection")
        return out


def parse(text: str, names: list[str]) -> Node:
    """`condition` -> AST over the rule's selection names."""
    if not isinstance(text, str):
        raise ConditionError("condition must be a single string")
    tokens = _tokenize(text)
    if not tokens:
        raise ConditionError("empty condition")
    if len(tokens) > MAX_CONDITION_TOKENS:
        raise ConditionError(f"condition longer than {MAX_CONDITION_TOKENS} tokens")
    parser = _Parser(tokens, names)
    node = parser.parse_or()
    if parser.pos < len(tokens):
        raise ConditionError(f"unexpected {tokens[parser.pos]!r}")
    return node


def evaluate(node: Node, truth: dict[str, bool]) -> bool:
    if isinstance(node, Ident):
        return truth.get(node.name, False)
    if isinstance(node, Not):
        return not evaluate(node.x, truth)
    if isinstance(node, And):
        return all(evaluate(x, truth) for x in node.xs)
    return any(evaluate(x, truth) for x in node.xs)


def names(node: Node) -> set[str]:
    if isinstance(node, Ident):
        return {node.name}
    if isinstance(node, Not):
        return names(node.x)
    return set().union(*(names(x) for x in node.xs))


def to_nnf(node: Node, negate: bool = False) -> Node:
    """Negation normal form: `not` only on selection names (De Morgan)."""
    if isinstance(node, Ident):
        return Not(node) if negate else node
    if isinstance(node, Not):
        return to_nnf(node.x, not negate)
    parts = tuple(to_nnf(x, negate) for x in node.xs)
    if isinstance(node, And):
        return Or(parts) if negate else And(parts)
    return And(parts) if negate else Or(parts)


def to_dnf(node: Node) -> list[Conjunction]:
    """Disjunction of conjunctions of literals; contradictory branches (`a and not a`) dropped,
    duplicates merged. Raises `ConditionError` past `DNF_HARD_CAP` branches."""
    branches = _dnf(to_nnf(node))
    out: list[Conjunction] = []
    seen: set[frozenset[Literal]] = set()
    for branch in branches:
        literals = frozenset(branch)
        if any((name, not positive) in literals for name, positive in literals):
            continue
        if literals not in seen:
            seen.add(literals)
            out.append(tuple(sorted(literals)))
    return out


def _dnf(node: Node) -> list[frozenset[Literal]]:
    if isinstance(node, Ident):
        return [frozenset({(node.name, True)})]
    if isinstance(node, Not):
        if not isinstance(node.x, Ident):  # to_nnf leaves `not` on names only
            raise ConditionError("condition is not in negation normal form")
        return [frozenset({(node.x.name, False)})]
    if isinstance(node, Or):
        out: list[frozenset[Literal]] = []
        for x in node.xs:
            out.extend(_dnf(x))
            if len(out) > DNF_HARD_CAP:
                raise ConditionError(f"condition expands to more than {DNF_HARD_CAP} branches")
        return out
    product: list[frozenset[Literal]] = [frozenset()]
    for x in node.xs:
        right = _dnf(x)
        if len(product) * len(right) > DNF_HARD_CAP:
            raise ConditionError(f"condition expands to more than {DNF_HARD_CAP} branches")
        product = [a | b for a in product for b in right]
    return product
