"""Compatibility import for the Core module now located under alt.core."""

import sys

from .core import cve_enrichment

sys.modules[__name__] = cve_enrichment
