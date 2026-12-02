"""Case exports (T2.08): STIX 2.1 bundle (validated with the official OASIS validator) + CSV.

The STIX mapping is a reviewable artifact: `mapping.py` holds the entity/relationship/TLP tables
with HUMAN-REVIEW(HR-21) markers, and the export is validated with `stix2-validator` (official
OASIS validator) on every export — fail closed on any validation error. Closing T2.08/T2.09 also
needs a live OpenCTI import test of a real case: HUMAN-REVIEW(HR-23).
"""

from tia.export.service import ExportError, export_case

__all__ = ["ExportError", "export_case"]
