#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

import testtools

from bandit.blacklists import imports as blacklist_imports
from bandit.core import blacklisting


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_import_from_uses_matched_qualname_and_dot_boundary(self):
        class _Ctx:
            def __init__(self, node):
                self.node = node

        config = blacklist_imports.gen_blacklist()

        from_node = ast.parse("from pickle import loads").body[0]
        from_issue = blacklisting.blacklist(_Ctx(from_node), config)
        self.assertIsNotNone(from_issue)
        self.assertIn("pickle module", from_issue.text)
        self.assertNotIn("loads module", from_issue.text)

        xml_node = ast.parse(
            "from xml.etree.ElementTree import parse"
        ).body[0]
        xml_issue = blacklisting.blacklist(_Ctx(xml_node), config)
        self.assertIsNotNone(xml_issue)
        self.assertIn("xml.etree.ElementTree", xml_issue.text)

        prefix_node = ast.parse("import pickle_utils").body[0]
        self.assertIsNone(blacklisting.blacklist(_Ctx(prefix_node), config))

        star_node = ast.parse("from pickle import *").body[0]
        star_issue = blacklisting.blacklist(_Ctx(star_node), config)
        self.assertIsNotNone(star_issue)
        self.assertIn("pickle module", star_issue.text)

        rel_node = ast.parse("from . import pickle").body[0]
        rel_issue = blacklisting.blacklist(_Ctx(rel_node), config)
        self.assertIsNotNone(rel_issue)
        self.assertIn("pickle module", rel_issue.text)

        crypto_node = ast.parse("from Crypto import Cipher").body[0]
        crypto_issue = blacklisting.blacklist(_Ctx(crypto_node), config)
        self.assertIsNotNone(crypto_issue)
        self.assertIn("Crypto.Cipher", crypto_issue.text)
