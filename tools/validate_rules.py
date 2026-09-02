#!/usr/bin/env python3
"""Valida todas las reglas del repo: sintaxis Sigma + algunos chequeos de
higiene (ids únicos, campos obligatorios). Pensado para correr en CI.

Uso: python tools/validate_rules.py
"""
from __future__ import annotations

import pathlib
import sys

import yaml

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
from load_rules import RULES_DIR, iter_rule_paths, load_all_rules  # noqa: E402

REQUIRED_FIELDS = {"title", "id", "status", "description", "author", "date", "level"}


def lint_raw_yaml() -> list[str]:
    """Chequeos rápidos sobre el YAML crudo, antes de meter a pysigma."""
    errors: list[str] = []
    seen_ids: dict[str, str] = {}

    for path in iter_rule_paths():
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        missing = REQUIRED_FIELDS - raw.keys()
        if missing:
            errors.append(f"{path}: faltan campos obligatorios: {sorted(missing)}")

        rule_id = raw.get("id")
        if rule_id:
            if rule_id in seen_ids:
                errors.append(f"{path}: id duplicado {rule_id!r} (ya usado en {seen_ids[rule_id]})")
            else:
                seen_ids[rule_id] = str(path)

        is_correlation = "correlation" in raw
        if not is_correlation and "logsource" not in raw:
            errors.append(f"{path}: falta 'logsource' (regla no es de correlación)")
        if not is_correlation and "tags" not in raw:
            errors.append(f"{path}: falta 'tags' (mapeo a MITRE ATT&CK)")

    return errors


def main() -> int:
    errors = lint_raw_yaml()
    if errors:
        print(f"Lint falló con {len(errors)} error(es):")
        for e in errors:
            print(f"  - {e}")
        return 1

    try:
        collection = load_all_rules()
    except Exception as exc:  # noqa: BLE001
        print(f"pySigma no pudo parsear el set de reglas: {exc}")
        return 1

    n_files = len(iter_rule_paths())
    n_rules = len(collection.rules)
    print(f"OK: {n_files} archivos .yml -> {n_rules} reglas cargadas correctamente por pySigma.")
    print(f"Directorio: {RULES_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
