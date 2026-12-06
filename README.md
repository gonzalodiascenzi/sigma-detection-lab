# sigma-detection-lab

![tests](https://github.com/gonzalodiascenzi/sigma-detection-lab/actions/workflows/tests.yml/badge.svg)
![python](https://img.shields.io/badge/python-3.10%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

Reglas [Sigma](https://sigmahq.io/) de detección, mapeadas a
[MITRE ATT&CK](https://attack.mitre.org/), escritas específicamente
contra el esquema de eventos que emite
[`honeytrap-multiservice`](../honeytrap-multiservice) — pero reutilizables
contra cualquier fuente que loguee campos similares (`event_type`,
`src_ip`, `dst_port`, `username`, `password`, `path`, `command`).

Tercer proyecto de una serie de 4. Ver
[el mapa completo de la serie](#cómo-se-integra-con-el-resto-de-los-proyectos)
más abajo.

Incluye un harness de tests con [pySigma](https://github.com/SigmaHQ/pySigma)
que valida la sintaxis de cada regla y convierte las reglas base a queries
reales de Elasticsearch/Lucene, así que esto no es sólo YAML de ejemplo:
son reglas que efectivamente parsean y compilan.

## Stack técnico

| Componente | Tecnología |
|---|---|
| Lenguaje | Python 3.10+ |
| Motor de reglas | [pySigma](https://github.com/SigmaHQ/pySigma) |
| Backend de conversión | [pysigma-backend-elasticsearch](https://github.com/SigmaHQ/pySigma-backend-elasticsearch) |
| Formato de reglas | YAML ([Sigma](https://sigmahq.io/) + [Sigma Correlations](https://github.com/SigmaHQ/sigma-specification)) |
| Tests | pytest |
| CI | GitHub Actions (`.github/workflows/tests.yml`) |

### Arquitectura interna

```mermaid
flowchart TD
    RULES["rules/**/*.yml"] --> LOADER["tools/load_rules.py"]
    LOADER --> PYSIGMA["pySigma<br/>SigmaCollection"]
    PYSIGMA --> VALIDATE["tools/validate_rules.py<br/>lint + ids únicos"]
    PYSIGMA --> BACKEND["LuceneBackend<br/>(Elasticsearch)"]
    BACKEND --> QUERIES["Queries Elasticsearch/Lucene"]
```

## Reglas incluidas

| Regla | Técnica ATT&CK | Nivel |
|---|---|---|
| `credential_access/ssh_auth_attempt.yml` | T1110 | low (base de correlación) |
| `credential_access/ssh_bruteforce_correlation.yml` | T1110.001 | high |
| `credential_access/http_auth_attempt.yml` | T1110 | low (base de correlación) |
| `credential_access/http_bruteforce_correlation.yml` | T1110 | high |
| `credential_access/telnet_default_credentials.yml` | T1078.001 | medium |
| `reconnaissance/connection_event.yml` | T1595 | informational (base de correlación) |
| `reconnaissance/multiservice_recon_correlation.yml` | T1595.001 / T1046 | medium |
| `reconnaissance/http_sensitive_path_scan.yml` | T1595.002 | medium |
| `execution/ssh_fake_shell_suspicious_command.yml` | T1059.004 / T1105 | critical |
| `cloud/aws/cloudtrail/aws_s3_lectura_anonima.yml` | T1530 | high |
| `cloud/aws/cloudtrail/aws_s3_bloqueo_acceso_publico_debilitado.yml` | T1686.001 | medium |
| `cloud/aws/cloudtrail/aws_ec2_ingreso_autorizado.yml` | T1190 | medium |

Las reglas `*_correlation.yml` usan el soporte de
[Sigma Correlations](https://github.com/SigmaHQ/sigma-specification/blob/main/specification/sigma-correlation-rules-specification.md)
(`type: event_count` / `value_count`) para detectar patrones que un único
evento no muestra: fuerza bruta (muchos intentos, mismo origen, ventana
corta) y reconocimiento multi-servicio (mismo origen tocando ≥2 puertos
distintos del honeypot).

## logsource "honeytrap"

Estas reglas usan un `logsource` custom (`product: honeytrap`, opcionalmente
`service: ssh|http|telnet`) que matchea 1:1 contra los campos que ya
produce `honeytrap-multiservice`. Si indexás esos JSON Lines tal cual en
Elasticsearch, las queries generadas funcionan sin necesidad de un
pipeline de mapeo de campos adicional. Si tu SIEM usa otros nombres de
campo, escribí un
[processing pipeline](https://sigmahq.io/docs/digging-deeper/pipelines) de
pySigma para traducirlos — no hace falta tocar las reglas.

## logsource "aws / cloudtrail"

Las reglas de `rules/cloud/aws/cloudtrail/` usan el logsource estándar de
SigmaHQ (`product: aws`, `service: cloudtrail`) y los nombres de campo de
CloudTrail tal cual (`eventSource`, `eventName`, `userIdentity.accountId`,
`requestParameters.*`, `errorCode`). Sirven para convertir eventos de
CloudTrail en señales sobre recursos y cruzarlas con hallazgos de postura
(por ejemplo, los de Prowler). Hay herramientas que las leen sin pySigma,
con un lector chico que solo entiende selecciones por campo, listas,
`null`, los modificadores `contains`/`startswith`/`endswith` y condiciones
con `and`/`or`/`not`/`1 of`/`all of`: conviene que las reglas de esta
carpeta no salgan de ese subconjunto.

## Instalación

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Validar las reglas

```bash
python tools/validate_rules.py
```

Chequea: campos obligatorios presentes, ids únicos y con formato UUID
válido, que pySigma pueda parsear todo el set, y que las reglas de
correlación referencien ids que realmente existen.

## Convertir a un backend real

```bash
python3 -c "
from tools.load_rules import load_all_rules
from sigma.rule import SigmaRule
from sigma.collection import SigmaCollection
from sigma.backends.elasticsearch import LuceneBackend

coll = load_all_rules()
base = SigmaCollection([r for r in coll.rules if isinstance(r, SigmaRule)])
for q in LuceneBackend().convert(base):
    print(q)
"
```

> Nota: las reglas base que sólo alimentan una correlación (ej.
> `ssh_auth_attempt.yml`) no se emiten como query independiente al
> convertir — es el comportamiento esperado de Sigma: existen para ser
> referenciadas, no para alertar por sí solas. La conversión de las
> reglas de *correlación* en sí depende de que tu backend las soporte
> (no todos los backends de pySigma implementan correlaciones todavía);
> para Elasticsearch, evaluá el
> [motor EQL/ES|QL](https://www.elastic.co/guide/en/elasticsearch/reference/current/eql.html)
> o corré la lógica de ventana/conteo directamente en `threat-correlator`.

## Tests

```bash
pip install -r requirements-dev.txt
pytest
```

Corren automáticamente en cada push/PR vía GitHub Actions (ver badge
arriba).

## Estructura

```
rules/
  credential_access/
  reconnaissance/
  execution/
  cloud/aws/cloudtrail/
tools/
  load_rules.py       # carga todo rules/ como un SigmaCollection
  validate_rules.py    # lint + validación (usable en CI)
tests/
.github/workflows/tests.yml
```

## Roadmap

Ideas concretas para seguir sumando funcionalidad de a un commit por vez:
ver [`ROADMAP.md`](ROADMAP.md).

## Cómo se integra con el resto de los proyectos

```mermaid
flowchart LR
    subgraph HT["honeytrap-multiservice"]
        LOG[("events.jsonl")]
    end

    subgraph IOC["ioc-aggregator"]
        DB[("iocs.db")]
    end

    subgraph SDL["sigma-detection-lab (acá)"]
        RULES["reglas Sigma<br/>+ MITRE ATT&CK"]
    end

    subgraph TC["threat-correlator"]
        DET["detección + cruce con IOCs"]
        ALERTS[("alerts.jsonl + report.md")]
        DET --> ALERTS
    end

    LOG --> DET
    DB -- "iocs.db" --> DET
    RULES -. "misma lógica de detección" .-> DET
```

- [`honeytrap-multiservice`](../honeytrap-multiservice): es la fuente de
  eventos que estas reglas esperan (mismo esquema de campos).
- [`threat-correlator`](../threat-correlator): puede usar la misma lógica
  de ventana/conteo que las reglas de correlación de acá como referencia
  para su motor de alertas, y enriquecer con lo que ve
  [`ioc-aggregator`](../ioc-aggregator).
