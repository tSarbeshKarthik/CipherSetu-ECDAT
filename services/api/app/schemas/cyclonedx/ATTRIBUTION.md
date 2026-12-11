# Vendored CycloneDX 1.6 JSON Schema

Files in this directory (`bom-1.6.schema.json`, `spdx.schema.json`, `jsf-0.82.schema.json`)
are the **official CycloneDX 1.6 JSON Schema** definitions, published by OWASP CycloneDX
under the Apache License 2.0.

Source: extracted from the `cyclonedx-python-lib` PyPI package (a maintained CycloneDX
Foundation project), version 11.12.0, path `cyclonedx/schema/_res/bom-1.6.SNAPSHOT.schema.json`
(renamed here without the `.SNAPSHOT` infix; `$ref` targets to the sibling SPDX and JSF
schema files were updated to match the renamed filenames — no other content was modified).

Upstream canonical location: https://github.com/CycloneDX/specification (schema/bom-1.6.schema.json)

CipherSetu uses this schema only to **validate** generated CBOM documents
(`app/cbom_validate.py`); it does not modify or redistribute the schema for any other purpose.

License: Apache License 2.0, (c) OWASP CycloneDX.
