"""Compatibility import for the Core module now located under alt.core."""

import sys

from .core import cve_sources

sys.modules[__name__] = cve_sources
