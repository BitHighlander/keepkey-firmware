import runpy
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


class RouterCompiler(unittest.TestCase):
    def test_compilation_error_fails_cli(self):
        lib = Mock()
        lib.keccak256.return_value = bytes(32)
        lib.erc7730_compiler.compile_calldata.side_effect = ValueError
        with patch.dict("sys.modules", {"keepkeylib": lib, "keepkeylib.signed_metadata": lib}), patch("builtins.print"):
            with self.assertRaises(SystemExit) as error:
                runpy.run_path(str(Path(__file__).with_name("evm_routers_programs.py")), run_name="__main__")
            self.assertNotEqual(error.exception.code, 0)
