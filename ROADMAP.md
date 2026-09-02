# Roadmap

Mejoras concretas para seguir sumando de a un commit por vez.

- [ ] **Backend Splunk** (`pysigma-backend-splunk`): convertir las reglas
      base a SPL además de a Lucene/Elasticsearch.
- [ ] **Backend Suricata/Snort**: reglas de red para lo que sí se puede
      ver a nivel de paquete (ej. patrones de escaneo).
- [ ] **Fixtures de "true positive"** por regla: un evento de ejemplo en
      `examples/` que efectivamente dispara cada regla, más un test que
      lo verifique (hoy se valida sintaxis, no que la lógica matchee).
- [ ] **Pipeline de field-mapping** (`sigma.processing.pipeline`) para
      que las reglas no dependan de que tu SIEM use exactamente los
      mismos nombres de campo que `honeytrap-multiservice`.
- [ ] **Documentar cada regla con un log real** que la dispara, en
      `examples/<regla>.jsonl`.
- [ ] **Integrar `sigma-cli`** (`sigma check`) además del harness propio,
      para aprovechar el linter oficial de SigmaHQ.
- [ ] **Reglas nuevas si se suma interacción al honeypot**: por ejemplo,
      si `honeytrap-multiservice` suma un servicio FTP/MySQL (ver su
      propio roadmap), agregar la detección correspondiente acá.
- [ ] **Paquete de reglas versionado**: exportar `rules/` como un
      artefacto (zip/tar) versionado por release, listo para importar en
      un SIEM.
