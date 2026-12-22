import unittest
from xml.etree.ElementTree import Element

from scripts.emulator import test_safe_clearsign as safe

MODULE = "tests." + safe.SAFE_MODULE


def case(cls, name):
    return Element("testcase", classname=MODULE + "." + cls, name=name)


class SafeIncidentGate(unittest.TestCase):
    def setUp(self):
        self.incident = [case(safe.INCIDENT_CLASS, n) for n in sorted(safe.INCIDENT_TESTS)]
        self.others = [case("TestMsgEthereumErc7730SafeExecBatch", "test_%d" % i)
                       for i in range(31)]

    def test_accepts_the_incident_cases_among_the_module(self):
        safe.check_cases(self.incident + self.others[:11])

    def test_refuses_a_report_without_every_incident_case(self):
        for reason, cases in (
                ("no incident case", self.others),
                ("one incident case missing", self.incident[1:] + self.others),
                ("incident name under another class",
                 [case("TestMsgEthereumErc7730Safe", c.get("name")) for c in self.incident] +
                 self.others)):
            with self.subTest(reason=reason), self.assertRaises(RuntimeError):
                safe.check_cases(cases)


if __name__ == "__main__":
    unittest.main()
