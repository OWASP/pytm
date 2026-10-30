"""meteocontrol customizations.

Kept apart from the upstream modules so that merging OWASP/pytm stays easy.
The upstream modules only call the hooks defined here (see `colormap_color`
and `element_color`); the logic itself lives in this file.
"""

from typing import Any

OUT_OF_SCOPE_COLOR = 'grey69; fillcolor="grey93"; style=filled'


def sev_to_color(sev: int) -> str:
    """Return a Graphviz color declaration based on severity.

    Same as upstream, except medium severities are drawn orange instead of gold.
    """
    if sev == 5:
        return 'firebrick3; fillcolor="#b2222222"; style=filled '
    if 2 <= sev <= 4:
        return 'orange; fillcolor="#ffd80022"; style=filled'
    if 0 <= sev < 2:
        return 'darkgreen; fillcolor="#00630022"; style=filled'
    return "black"


def element_color(element: Any) -> str:
    """Base color of an element: black if in scope, greyed out otherwise."""
    return "black" if element.inScope is True else OUT_OF_SCOPE_COLOR


def colormap_color(element: Any, **kwargs: Any) -> str:
    """Color used in the DFD.

    Severity colors (--colormap) are only applied to in-scope elements.
    """
    if kwargs.get("colormap", False) and element.inScope is True:
        return sev_to_color(element.severity)
    return element._color()
