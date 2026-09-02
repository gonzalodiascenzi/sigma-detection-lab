"""Valida que todas las reglas del repo sean Sigma válido y cumplan las
convenciones mínimas del proyecto (ids únicos, campos obligatorios)."""
import re

from sigma.correlations import SigmaCorrelationRule
from sigma.rule import SigmaRule

from tools.load_rules import iter_rule_paths, load_all_rules
from tools.validate_rules import REQUIRED_FIELDS, lint_raw_yaml

UUID_RE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.IGNORECASE)


def test_at_least_one_rule_file_exists():
    assert len(iter_rule_paths()) >= 5


def test_no_raw_yaml_lint_errors():
    errors = lint_raw_yaml()
    assert errors == [], "\n".join(errors)


def test_all_rules_parse_with_pysigma():
    collection = load_all_rules()
    assert len(collection.rules) == len(iter_rule_paths())


def test_all_rule_ids_are_valid_uuids():
    collection = load_all_rules()
    for rule in collection.rules:
        assert UUID_RE.match(str(rule.id)), f"id inválido en {rule.title!r}: {rule.id}"


def test_all_rule_ids_are_unique():
    collection = load_all_rules()
    ids = [str(rule.id) for rule in collection.rules]
    assert len(ids) == len(set(ids)), "hay ids de regla repetidos"


def test_base_rules_have_attack_tags():
    collection = load_all_rules()
    base_rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
    assert base_rules, "no se cargó ninguna regla base (SigmaRule)"
    for rule in base_rules:
        tag_names = [str(t) for t in (rule.tags or [])]
        assert any(t.startswith("attack.t") for t in tag_names), f"{rule.title!r} no tiene tag attack.tXXXX"


def test_correlation_rules_reference_existing_base_rules():
    collection = load_all_rules()
    base_ids = {str(r.id) for r in collection.rules if isinstance(r, SigmaRule)}
    correlation_rules = [r for r in collection.rules if isinstance(r, SigmaCorrelationRule)]
    assert correlation_rules, "no se cargó ninguna regla de correlación"
    for rule in correlation_rules:
        for ref in rule.rules or []:
            assert str(ref.reference) in base_ids, f"{rule.title!r} referencia un id inexistente: {ref.reference}"
