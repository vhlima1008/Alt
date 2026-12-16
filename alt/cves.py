"""Compatibility import for the Core module now located under alt.core."""

import sys

from .core import cves

sys.modules[__name__] = cves
