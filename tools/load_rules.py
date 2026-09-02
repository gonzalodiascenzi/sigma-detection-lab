"""Utilidades para cargar todas las reglas del repo como un SigmaCollection.

Se cargan todas juntas (no archivo por archivo) porque las reglas de
correlación referencian por `id` a reglas base que pueden estar en otro
archivo, y SigmaCollection resuelve esas referencias automáticamente.
"""
from __future__ import annotations

import pathlib

from sigma.collection import SigmaCollection

RULES_DIR = pathlib.Path(__file__).resolve().parent.parent / "rules"


def load_all_rules(rules_dir: pathlib.Path = RULES_DIR) -> SigmaCollection:
    paths = sorted(rules_dir.rglob("*.yml"))
    if not paths:
        raise FileNotFoundError(f"No se encontraron reglas .yml en {rules_dir}")
    return SigmaCollection.load_ruleset(paths)


def iter_rule_paths(rules_dir: pathlib.Path = RULES_DIR) -> list[pathlib.Path]:
    return sorted(rules_dir.rglob("*.yml"))
