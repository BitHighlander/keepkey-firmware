import unittest
from xml.etree.ElementTree import Element

from scripts.emulator import test_contacts_clearsign as contacts


class FixtureChecks(unittest.TestCase):
    def test_contact_evidence(self):
        cases = [Element("testcase", classname="a.Test", name=str(i)) for i in range(27)]
        with self.assertRaises(RuntimeError):
            contacts.check_cases(cases, ["a.py", "b.py"], 27, False)
        cases[-1].set("classname", "b.Test")
        contacts.check_cases(cases, ["a.py", "b.py"], 27, False)
        with self.assertRaises(RuntimeError):
            contacts.check_cases(cases + cases, ["a.py", "b.py"], 27, False)

    def test_bad_tron_id(self):
        from unittest.mock import patch
        from scripts import tron_vectors
        bad = {"name": "bad", "raw_data_hex": "00", "txID": "wrong"}
        with patch("json.load", return_value={"vectors": [bad]}), self.assertRaises(ValueError):
            tron_vectors.header()
