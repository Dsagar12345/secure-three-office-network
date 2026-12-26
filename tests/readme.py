"""Is the README still right? The tests compare what they measure with what it says."""

import pathlib
import re

README = (pathlib.Path(__file__).parent.parent / "README.md").read_text(encoding="utf-8")


def row(name):
    """The numbers for both networks in a row of the results, such as ('309', '0')."""
    return re.search(rf"^\| {re.escape(name)} \| (.+?) \| (.+?) \|$", README, re.M).groups()


def says(text):
    return text in README
