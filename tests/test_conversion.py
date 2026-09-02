"""Convierte las reglas base (no correlación) a queries de Elasticsearch
Lucene como prueba de humo: si esto funciona, las reglas son utilizables
por un backend real, no sólo YAML sintácticamente válido."""
from sigma.backends.elasticsearch import LuceneBackend
from sigma.collection import SigmaCollection
from sigma.rule import SigmaRule

from tools.load_rules import load_all_rules


def _convert_base_rules() -> list[str]:
    collection = load_all_rules()
    base_rules = [r for r in collection.rules if isinstance(r, SigmaRule)]
    base_collection = SigmaCollection(base_rules)
    backend = LuceneBackend()
    return backend.convert(base_collection)


def test_base_rules_convert_without_error():
    queries = _convert_base_rules()
    assert len(queries) > 0


def test_telnet_default_creds_query_contains_expected_terms():
    queries = _convert_base_rules()
    joined = "\n".join(queries)
    assert "event_type:auth_attempt" in joined
    assert "username:" in joined and "admin" in joined


def test_http_sensitive_path_query_contains_expected_terms():
    queries = _convert_base_rules()
    joined = "\n".join(queries)
    assert "event_type:http_request" in joined
    assert ".env" in joined
