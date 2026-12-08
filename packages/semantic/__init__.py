"""Semantic layer: ontology registry, deterministic RDF mapping of tenant records, and SHACL validation.

PostgreSQL stays the system of record and Neo4j the graph projection. RDF is a third, derived view
that is computed on request and stored nowhere. Nothing here parses RDF supplied by a caller.
"""
