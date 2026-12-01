"""Tests for email extraction from search-result HTML."""

import pytest

from rangus.utils.email_extract import belongs_to_domain, clean_html, extract_emails


@pytest.mark.parametrize(
    "html_text",
    [
        "Contact jane.doe@example.com for info",
        # Search engines bold the matched query terms in snippets
        "Contact jane.doe@<b>example.com</b> for info",
        "Contact jane.doe@<b>example</b>.<b>com</b> for info",
        "Contact <b>jane.doe@example.com</b> for info",
        '<span class="hl">jane.doe</span>@<strong>example.com</strong>',
        # HTML entities
        "Contact jane.doe&#64;example.com",
        "Contact jane.doe&#x40;example.com",
        # Simple human obfuscation
        "Contact jane.doe [at] example [dot] com",
        "Contact jane.doe (at) example.com",
    ],
)
def test_extracts_email_from_search_html(html_text):
    assert extract_emails(html_text) == ["jane.doe@example.com"]


def test_extracts_mailto_link_only_in_attribute():
    page = '<a href="mailto:sales@example.com">Email our sales team</a>'
    assert extract_emails(page) == ["sales@example.com"]


def test_block_tags_do_not_glue_words_together():
    page = "<td>Name</td><td>jane@example.com</td>"
    assert extract_emails(page) == ["jane@example.com"]


def test_deduplicates_and_lowercases_in_order():
    page = "Jane@Example.com, bob@example.com; <b>jane@example.com</b>"
    assert extract_emails(page) == ["jane@example.com", "bob@example.com"]


def test_strips_trailing_punctuation():
    assert extract_emails("write to (jane@example.com).") == ["jane@example.com"]


def test_empty_and_no_emails():
    assert extract_emails("") == []
    assert extract_emails("<p>No addresses here @ all</p>") == []


def test_clean_html_removes_highlight_without_gap():
    assert clean_html("a@<b>b</b>.<b>com</b>") == "a@b.com"


@pytest.mark.parametrize(
    "email, expected",
    [
        ("jane@example.com", True),
        ("jane@mail.example.com", True),
        ("JANE@EXAMPLE.COM", True),
        ("jane@notexample.com", False),
        ("jane@example.com.evil.net", False),
        ("not-an-email", False),
    ],
)
def test_belongs_to_domain(email, expected):
    assert belongs_to_domain(email, "example.com") is expected