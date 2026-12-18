# SPDX-License-Identifier: Apache-2.0
import collections
import json
import tempfile
from unittest import mock

import testtools

import bandit
from bandit.core import config
from bandit.core import constants
from bandit.core import issue
from bandit.core import manager
from bandit.core import metrics
from bandit.formatters import sarif


class SarifFormatterTests(testtools.TestCase):
    def setUp(self):
        super().setUp()
        conf = config.BanditConfig()
        self.manager = manager.BanditManager(conf, "file")
        (tmp_fd, self.tmp_fname) = tempfile.mkstemp()
        self.context = {
            "filename": self.tmp_fname,
            "lineno": 4,
            "linerange": [4],
            "code": (
                "import socket\n\n"
                "s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)\n"
                "s.bind(('0.0.0.0', 31137))"
            ),
        }
        self.check_name = "hardcoded_bind_all_interfaces"
        self.issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.MULTIPLE_BINDS,
            confidence=bandit.MEDIUM,
            text="Possible binding to all interfaces.",
            test_id="B104",
        )

        self.candidates = [
            issue.Issue(
                issue.Cwe.MULTIPLE_BINDS,
                bandit.LOW,
                bandit.LOW,
                "Candidate A",
                lineno=1,
            ),
            issue.Issue(
                bandit.HIGH,
                issue.Cwe.MULTIPLE_BINDS,
                bandit.HIGH,
                "Candiate B",
                lineno=2,
            ),
        ]

        self.manager.out_file = self.tmp_fname

        self.issue.fname = self.context["filename"]
        self.issue.lineno = self.context["lineno"]
        self.issue.linerange = self.context["linerange"]
        self.issue.code = self.context["code"]
        self.issue.test = self.check_name

        self.manager.results.append(self.issue)
        self.manager.metrics = metrics.Metrics()

        # mock up the metrics
        for key in ["_totals", "binding.py"]:
            self.manager.metrics.data[key] = {"loc": 4, "nosec": 2}
            for criteria, default in constants.CRITERIA:
                for rank in constants.RANKING:
                    self.manager.metrics.data[key][f"{criteria}.{rank}"] = 0

    @mock.patch("bandit.core.manager.BanditManager.get_issue_list")
    def test_report(self, get_issue_list):
        self.manager.files_list = ["binding.py"]
        self.manager.scores = [
            {
                "SEVERITY": [0] * len(constants.RANKING),
                "CONFIDENCE": [0] * len(constants.RANKING),
            }
        ]

        get_issue_list.return_value = collections.OrderedDict(
            [(self.issue, self.candidates)]
        )

        with open(self.tmp_fname, "w") as tmp_file:
            sarif.report(
                self.manager,
                tmp_file,
                self.issue.severity,
                self.issue.confidence,
            )

        with open(self.tmp_fname) as f:
            data = json.loads(f.read())
            run = data["runs"][0]
            self.assertEqual(sarif.SCHEMA_URI, data["$schema"])
            self.assertEqual(sarif.SCHEMA_VER, data["version"])
            driver = run["tool"]["driver"]
            self.assertEqual("Bandit", driver["name"])
            self.assertEqual(bandit.__author__, driver["organization"])
            self.assertEqual(bandit.__version__, driver["semanticVersion"])
            self.assertEqual("B104", driver["rules"][0]["id"])
            self.assertEqual(self.check_name, driver["rules"][0]["name"])
            self.assertIn("security", driver["rules"][0]["properties"]["tags"])
            self.assertIn(
                "external/cwe/cwe-605",
                driver["rules"][0]["properties"]["tags"],
            )
            self.assertEqual(
                "medium", driver["rules"][0]["properties"]["precision"]
            )
            invocation = run["invocations"][0]
            self.assertTrue(invocation["executionSuccessful"])
            self.assertIsNotNone(invocation["endTimeUtc"])
            result = run["results"][0]
            # If the level is "warning" like in this case, SARIF will remove
            # from output, as "warning" is the default value.
            self.assertIsNone(result.get("level"))
            self.assertEqual(self.issue.text, result["message"]["text"])
            physicalLocation = result["locations"][0]["physicalLocation"]
            self.assertEqual(
                self.context["linerange"][0],
                physicalLocation["region"]["startLine"],
            )
            self.assertEqual(
                self.context["linerange"][0],
                physicalLocation["region"]["endLine"],
            )
            self.assertIn(
                self.tmp_fname,
                physicalLocation["artifactLocation"]["uri"],
            )

    def test_context_region_respects_lines(self):
        with open(self.tmp_fname, "w") as f:
            f.write(
                "line1 = 1\n"
                "line2 = 2\n"
                "line3 = 3\n"
                "assert True\n"
                "line5 = 5\n"
                "line6 = 6\n"
            )
        self.issue.lineno = 4
        self.issue.linerange = [4]
        self.issue.col_offset = 0
        self.issue.end_col_offset = 11
        self.manager.results = [self.issue]

        with open(self.tmp_fname + ".sarif", "w") as out_f:
            sarif.report(
                self.manager, out_f, bandit.LOW, bandit.LOW, lines=5
            )
        with open(self.tmp_fname + ".sarif") as f:
            data = json.load(f)
        loc = data["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]
        self.assertEqual(2, loc["contextRegion"]["startLine"])
        self.assertEqual(6, loc["contextRegion"]["endLine"])

    def test_region_handles_missing_end_col_and_multiline_range(self):
        b613 = issue.Issue(
            severity=bandit.HIGH,
            cwe=issue.Cwe.INAPPROPRIATE_ENCODING_FOR_OUTPUT_CONTEXT,
            confidence=bandit.MEDIUM,
            text="TrojanSource",
            test_id="B613",
            lineno=2,
            col_offset=10,
            end_col_offset=0,
        )
        b613.fname = self.tmp_fname
        b613.linerange = [2, 3, 4]
        b613.test = "trojansource"
        self.manager.results = [b613]

        with open(self.tmp_fname + ".b613.sarif", "w") as out_f:
            sarif.report(self.manager, out_f, bandit.LOW, bandit.LOW)
        with open(self.tmp_fname + ".b613.sarif") as f:
            data = json.load(f)
        reg = data["runs"][0]["results"][0]["locations"][0][
            "physicalLocation"
        ]["region"]
        self.assertEqual(2, reg["startLine"])
        self.assertEqual(4, reg["endLine"])
        self.assertEqual(11, reg["startColumn"])
        self.assertNotIn("endColumn", reg)

    def test_rule_precision_order_independent(self):
        high_issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.OS_COMMAND_INJECTION,
            confidence=bandit.HIGH,
            text="High conf",
            test_id="B602",
            lineno=1,
        )
        high_issue.fname = "a.py"
        high_issue.linerange = [1]
        high_issue.test = "subprocess_popen_with_shell_equals_true"

        low_issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.OS_COMMAND_INJECTION,
            confidence=bandit.LOW,
            text="Low conf",
            test_id="B602",
            lineno=1,
        )
        low_issue.fname = "b.py"
        low_issue.linerange = [1]
        low_issue.test = "subprocess_popen_with_shell_equals_true"

        precisions = []
        for order in ([high_issue, low_issue], [low_issue, high_issue]):
            self.manager.results = order
            out_path = self.tmp_fname + ".order.sarif"
            with open(out_path, "w") as out_f:
                sarif.report(self.manager, out_f, bandit.LOW, bandit.LOW)
            with open(out_path) as f:
                data = json.load(f)
            precisions.append(
                data["runs"][0]["tool"]["driver"]["rules"][0]["properties"][
                    "precision"
                ]
            )
        self.assertEqual(["low", "low"], precisions)

    def test_region_handles_empty_and_zero_linerange(self):
        empty_lr = issue.Issue(
            severity=bandit.HIGH,
            cwe=issue.Cwe.SQL_INJECTION,
            confidence=bandit.HIGH,
            text="Empty linerange",
            test_id="B608",
            lineno=5,
        )
        empty_lr.fname = self.tmp_fname
        empty_lr.linerange = []
        empty_lr.test = "hardcoded_sql_expressions"

        zero_lr = issue.Issue(
            severity=bandit.HIGH,
            cwe=issue.Cwe.SQL_INJECTION,
            confidence=bandit.HIGH,
            text="Zero linerange",
            test_id="B608",
            lineno=0,
        )
        zero_lr.fname = self.tmp_fname
        zero_lr.linerange = [0, 1]
        zero_lr.test = "hardcoded_sql_expressions"

        neg_lr = issue.Issue(
            severity=bandit.HIGH,
            cwe=issue.Cwe.SQL_INJECTION,
            confidence=bandit.HIGH,
            text="Negative linerange",
            test_id="B608",
            lineno=-2,
            col_offset=-1,
            end_col_offset=0,
        )
        neg_lr.fname = self.tmp_fname
        neg_lr.linerange = [-3, -1]
        neg_lr.test = "hardcoded_sql_expressions"

        self.manager.results = [empty_lr, zero_lr, neg_lr]
        out_path = self.tmp_fname + ".bounds.sarif"
        with open(out_path, "w") as out_f:
            sarif.report(self.manager, out_f, bandit.LOW, bandit.LOW)
        with open(out_path) as f:
            data = json.load(f)
        results = data["runs"][0]["results"]
        r0 = results[0]["locations"][0]["physicalLocation"]["region"]
        r1 = results[1]["locations"][0]["physicalLocation"]["region"]
        r2 = results[2]["locations"][0]["physicalLocation"]["region"]
        self.assertEqual(5, r0["startLine"])
        self.assertEqual(5, r0["endLine"])
        self.assertEqual(1, r1["startLine"])
        self.assertEqual(1, r1["endLine"])
        self.assertEqual(1, r2["startLine"])
        self.assertEqual(1, r2["endLine"])
        self.assertNotIn("startColumn", r2)
        self.assertNotIn("endColumn", r2)

    def test_rule_precision_ignores_undefined_when_defined_exists(self):
        undef_issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.OS_COMMAND_INJECTION,
            confidence=bandit.UNDEFINED,
            text="Undef conf",
            test_id="B602",
            lineno=1,
        )
        undef_issue.fname = "a.py"
        undef_issue.linerange = [1]
        undef_issue.test = "subprocess_popen_with_shell_equals_true"

        high_issue = issue.Issue(
            severity=bandit.MEDIUM,
            cwe=issue.Cwe.OS_COMMAND_INJECTION,
            confidence=bandit.HIGH,
            text="High conf",
            test_id="B602",
            lineno=2,
        )
        high_issue.fname = "b.py"
        high_issue.linerange = [2]
        high_issue.test = "subprocess_popen_with_shell_equals_true"

        self.manager.results = [undef_issue, high_issue]
        out_path = self.tmp_fname + ".undef.sarif"
        with open(out_path, "w") as out_f:
            sarif.report(
                self.manager, out_f, bandit.UNDEFINED, bandit.UNDEFINED
            )
        with open(out_path) as f:
            data = json.load(f)
        props = data["runs"][0]["tool"]["driver"]["rules"][0]["properties"]
        self.assertEqual("high", props["precision"])

        self.manager.results = [undef_issue]
        with open(out_path, "w") as out_f:
            sarif.report(
                self.manager, out_f, bandit.UNDEFINED, bandit.UNDEFINED
            )
        with open(out_path) as f:
            data_only_undef = json.load(f)
        props_only_undef = data_only_undef["runs"][0]["tool"]["driver"][
            "rules"
        ][0]["properties"]
        self.assertNotIn("precision", props_only_undef)
