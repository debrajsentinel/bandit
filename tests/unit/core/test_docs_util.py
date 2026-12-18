# Copyright 2019 Victor Torre
#
# SPDX-License-Identifier: Apache-2.0
import glob
import os

import testtools

import bandit
from bandit.core import extension_loader
from bandit.core.docs_utils import get_url


class DocsUtilTests(testtools.TestCase):
    """This set of tests exercises bandit.core.docs_util functions."""

    BASE_URL = f"https://bandit.readthedocs.io/en/{bandit.__version__}/"

    def test_overwrite_bib_info(self):
        expected_url = self.BASE_URL + (
            "blacklists/blacklist_calls.html" "#b304-b305-ciphers-and-modes"
        )
        self.assertEqual(get_url("B304"), get_url("B305"))
        self.assertEqual(expected_url, get_url("B304"))

    def test_plugin_call_bib(self):
        expected_url = self.BASE_URL + "plugins/b101_assert_used.html"
        self.assertEqual(expected_url, get_url("B101"))

    def test_import_call_bib(self):
        expected_url = self.BASE_URL + (
            "blacklists/blacklist_imports.html" "#b413-import-pycrypto"
        )
        self.assertEqual(expected_url, get_url("B413"))

    def test_xml_blacklist_urls_and_immutability(self):
        orig_name = extension_loader.MANAGER.blacklist_by_id["B306"]["name"]
        _ = get_url("B306")
        self.assertEqual(
            orig_name,
            extension_loader.MANAGER.blacklist_by_id["B306"]["name"],
        )
        expected_xml = self.BASE_URL + (
            "blacklists/blacklist_calls.html#b313-b319-xml"
        )
        for bid in ("B313", "B314", "B315", "B316", "B317", "B318", "B319"):
            self.assertEqual(expected_xml, get_url(bid))

    def test_all_plugin_urls_match_doc_pages(self):
        doc_dir = os.path.abspath(
            os.path.join(
                os.path.dirname(bandit.__file__),
                "..",
                "doc",
                "source",
                "plugins",
            )
        )
        if not os.path.isdir(doc_dir):
            self.skipTest("doc/source/plugins directory not available")
        doc_pages = {
            os.path.basename(p).replace(".rst", "")
            for p in glob.glob(os.path.join(doc_dir, "*.rst"))
            if not p.endswith("index.rst")
        }
        for bid in extension_loader.MANAGER.plugins_by_id:
            page = get_url(bid).rsplit("/", 1)[-1].replace(".html", "")
            self.assertIn(page, doc_pages)
