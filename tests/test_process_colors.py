"""Различимость цветов категорий и контраст текста без запуска диспетчера."""
import math
from itertools import combinations
from types import SimpleNamespace

import pytest

from processmanager.colors import CATEGORIES, classify, text_color


def luminance(rgb):
    def linear(value):
        channel = value / 255
        return channel / 12.92 if channel <= 0.04045 else ((channel + 0.055) / 1.055) ** 2.4
    return sum(weight * linear(value) for weight, value in zip((0.2126, 0.7152, 0.0722), rgb))


def test_palette_has_no_near_duplicate_rgb_colors():
    for first, second in combinations(CATEGORIES, 2):
        assert math.dist(first.rgb, second.rgb) >= 90, (first.id, second.id)


@pytest.mark.parametrize("category", CATEGORIES, ids=lambda category: category.id)
def test_text_has_wcag_aa_contrast(category):
    text = text_color(category.rgb)
    foreground = luminance((text.red(), text.green(), text.blue()))
    background = luminance(category.rgb)
    contrast = (max(foreground, background) + 0.05) / (min(foreground, background) + 0.05)
    assert contrast >= 4.5


def test_category_order_and_classification_unchanged():
    assert [category.id for category in CATEGORIES] == [
        "yara", "masq", "untrusted", "packed", "suspended", "service",
        "system", "elevated", "dotnet", "wow64", "own", "unknown"]
    process = SimpleNamespace(masq=False, sig_status="", packed=False, status="running",
                              service=False, sys_account=False, core=False, elevated=False,
                              dotnet=False, wow64=False, own=False)
    assert classify(process, False) is None
    process.own = True
    assert classify(process, False) == "own"
    process.service = True
    assert classify(process, False) == "service"
    assert classify(process, True) == "yara"


def test_unknown_origin_has_explicit_color_without_overriding_other_categories():
    process = SimpleNamespace(masq=False, sig_status="", packed=False, status="running",
                              service=False, sys_account=False, core=False, elevated=False,
                              dotnet=False, wow64=False, own=False, origin="unknown")
    assert classify(process, False) == "unknown"
    assert classify(process, True) == "yara"
    process.service = True
    assert classify(process, False) == "service"
    process.service = False
    process.origin = "child"
    assert classify(process, False) is None
