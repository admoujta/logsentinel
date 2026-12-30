import pytest
from pydantic import TypeAdapter, ValidationError

from logsentinel.events import Label


@pytest.mark.parametrize("template", ["{}", "prefix{}suffix", " {} ", "alias{}"])
def test_control_cannot_supply_the_required_non_whitespace_character(template):
    label = TypeAdapter(Label)
    for code in (*range(32), *range(127, 160)):
        with pytest.raises(ValidationError):
            label.validate_python(template.format(chr(code)))
    assert label.validate_python(" équipe ") == " équipe "
