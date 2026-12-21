# 5. Where version ranges come from, and what an unlisted branch means

**Date**: 2026-12-21. **Status**: accepted.

## Context

A match result is only as good as the advisory's version ranges, and FMON must not guess
(constitution VII). The live test on 2026-12-20 and later checks found three gaps: about 350
older Fortinet advisories have no CSAF file, pre-2023 Palo Alto CSAF files have an empty product
tree, and many Fortinet files give a whole branch as "FortiOS 7.2 all versions".

## Decision

- The vendor's CSAF file is the first source of ranges. When it has none, FMON takes NVD's CPE
  version ranges for the advisory's CVEs. The advisory page, the device page and the device
  export say the ranges came from NVD (`fmon/advisories/nvd_ranges.py`).
- "X.Y all versions" means X.Y.0 up to, not including, X.(Y+1).0, ending earlier at a fix named
  for that branch.
- A branch the advisory does not list: an older branch than every listed one gives
  `older_branch` ("older branch, not listed"), never not affected; a newer one is not affected.
  Both vendors' CVE records say `defaultStatus: unaffected`, which is the basis for the newer
  case. FortiOS-6K7K chassis stay unknown unless an advisory names their build.
- `fmon feeds reparse` reads stored vendor files again, so a parser fix also reaches advisories
  the vendor has not revised.

## Consequences

- NVD-based results can be wrong where NVD is; the label lets a person judge them.
- A parser change needs `fmon feeds reparse` (or a vendor revision) before old advisories
  change. Release notes must say when to run it.
- Unknown and older-branch results never count as not affected, in counts, filters or exports.
