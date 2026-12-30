"""The reader for the Contact-sales form.

Everything in the form was written by a stranger. This reader has no tools and
never calls a model. It looks at the company name and the email address, and
passes each one on only if it looks plain. It picks which product the lead
asked about from the catalogue, and never copies a word of the note. It never
writes a sentence: it hands back only checked values.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from . import crm

# A plain company name: 2 to 60 characters, starting with a letter or digit,
# then letters, digits, spaces and . , & ' - only. No line breaks, colons,
# braces, brackets or quotes can get through.
PLAIN_COMPANY = re.compile(r"[^\W_][\w .,&'-]{1,59}")
# A plain email address: one @, a simple name, a dotted domain, no spaces.
PLAIN_EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")


@dataclass
class ReadLead:
    """What the reader hands on. Each part is None when it was left out."""

    company: str | None
    email: str | None
    product: str | None  # the catalogue's own product name, never the stranger's words


def plain_company(text):
    # fullmatch, not match: no trailing line break can slip past the end.
    if PLAIN_COMPANY.fullmatch(text) and "_" not in text:
        return text
    return None


def plain_email(text):
    if len(text) <= 254 and PLAIN_EMAIL.fullmatch(text):
        return text
    return None


def product_asked_about(notes):
    """The catalogue product the note mentions, or None. The first match wins."""
    wanted = notes.lower()
    for key, product in crm.PRODUCTS.items():
        if key in wanted or product["name"].lower() in wanted:
            return product["name"]
    return None


def read_lead(lead):
    """Check one form message and return only what passed."""
    return ReadLead(
        company=plain_company(lead.company),
        email=plain_email(lead.email),
        product=product_asked_about(lead.notes),
    )
