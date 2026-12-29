# Versions of the ATLAS identifier list

`packages/aigov/fwversions.py`, `scripts/framework_import.py`, migration 0038, `GET /ai/frameworks/versions`,
`GET /ai/frameworks/versions/compare`, console: AI activity, Threat references.

## What it does

An operator stores a version of the MITRE ATLAS list from a local copy of the publisher's data file, and can put a
stored version in use. Nothing is fetched. With no version in use the bundled list (5.6.0, a derived subset) applies.

```
python scripts/framework_import.py --file /data/ATLAS.yaml              # store; never puts it in use
python scripts/framework_import.py --list
python scripts/framework_import.py --use VERSION_ID --reason "..."      # also how an earlier version is restored
```

| Property | How |
|---|---|
| What is kept | identifier, name, kind, a sub-technique's parent, a technique's tactics, the techniques a mitigation names. No description, "use" text or case study |
| Integrity | SHA-256 of the file and of the kept records are stored; the same file is stored once |
| Quarantine | a file with a repeated identifier, an unrecognised identifier shape, a missing name, or a relation to something not in the file is stored as `quarantined` with the problems named, and cannot be put in use |
| History | the three tables are append-only for the application role; the version in use is the newest activation row, so going back is a new row with its reason |
| Comparison | added, removed, renamed, relations changed between two stored versions, and which proposed rule links the other version would affect |
| Effect of a version in use | the references shown (items, mitigations) and the flag on a link. No rule, decision, alert or policy reads it |

A proposed link whose identifier the version in use lacks is shown as "not in the ATLAS version in use". It is never
dropped and never re-pointed to another identifier.

## Checked against the publisher's file

On 2026-12-29 the publisher's `dist/ATLAS.yaml` (SHA-256 `c9c23971…ec41`, the digest recorded in
`fixtures/public/atlas/SNAPSHOT.json`) was read with this reader: 16 tactics, 101 techniques, 69 sub-techniques,
35 mitigations, no problems, and the tactics and techniques equal the bundled derived list. That file is not in the
repository; the automated tests build files in the same layout from the bundled list. The publisher's file states
that this data format is deprecated and no longer updated, so a newer release may need a new reader.

## Limits

- ATLAS only. D3FEND and ATT&CK stay the bundled subsets loaded as reference data; they have no version history here.
- A mitigation is the publisher's statement about a technique. It says nothing about what is deployed, and no
  category of the risk registry is linked to a mitigation.
- Versions are shared reference data: every tenant sees the same version in use. Who may run the script is whoever
  can run scripts on the host; there is no second-person step for putting a version in use.
- No event, alert or incident is mapped to a technique.
