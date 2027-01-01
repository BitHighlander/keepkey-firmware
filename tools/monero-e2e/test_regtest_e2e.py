"""Offline checks of the regtest driver. No daemon, wallet RPC or device.

    cd tools/monero-e2e && python3 -B -m unittest test_regtest_e2e -v

Needs the python-keepkey test environment (protobuf, pycryptodome). Not run by
CI; run it after changing regtest_e2e.py.
"""
import io
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, call, patch

import regtest_e2e as driver


def check(name, ok, **detail):
    if not ok:
        raise RuntimeError(name, detail)


class RegtestDriver(unittest.TestCase):
    def test_fixtures_cannot_replace_report_even_through_alias(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            out = root / 'run'
            out.mkdir()
            alias = root / 'alias'
            alias.symlink_to(out, target_is_directory=True)
            for path in (out / 'result.json', alias / 'result.json', out / 'RESULT.JSON'):
                argv = ['regtest', '--bin-dir', tmp, '--kkemu', 'missing', '--adapter', 'missing',
                        '--output', str(out), '--fixtures', str(path)]
                with self.subTest(path=path), patch('sys.argv', argv), \
                        patch('sys.stderr', new_callable=io.StringIO) as err:
                    with self.assertRaises(SystemExit) as caught:
                        driver.main()
                    self.assertEqual(caught.exception.code, 2)
                    self.assertIn('result.json', err.getvalue())
                    self.assertFalse(list(out.iterdir()))

    def test_malformed_rpc_reply_reports_the_endpoint(self):
        rpc = driver.Rpc('daemon', 1)
        for body, message in [(b'[]', 'daemon/json_rpc'), (b'{}', 'daemon.get_info'),
                              (b'{"result":null}', 'daemon.get_info')]:
            with self.subTest(body=body), patch.object(rpc.opener, 'open',
                                                       return_value=io.BytesIO(body)), \
                    self.assertRaisesRegex(RuntimeError, message):
                rpc.call('get_info')

    def test_startup_timeout_records_last_rpc_error(self):
        child = Mock()
        child.poll.return_value = None
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('monerod', 'monero-wallet-rpc', 'kkemu', 'adapter'):
                (root / name).touch()
            argv = ['regtest', '--bin-dir', tmp, '--kkemu', str(root / 'kkemu'),
                    '--adapter', str(root / 'adapter'), '--output', str(root / 'out')]
            with patch('sys.argv', argv), patch.object(driver, 'free_ports', return_value=range(5)), \
                    patch('subprocess.Popen', return_value=child), patch('time.sleep'), \
                    patch('time.monotonic', side_effect=[0, 0, 65]), \
                    patch.object(driver.Rpc, 'call', side_effect=OSError('connection refused')), \
                    self.assertRaisesRegex(RuntimeError, 'daemon.*connection refused'):
                driver.main()
            report = json.loads((root / 'out' / 'result.json').read_text())
            self.assertEqual(report['status'], 'error')
            self.assertIn('connection refused', report['error'])
            child.wait.assert_called_once()

    def test_generate_blocks_requires_success_and_full_count(self):
        daemon = Mock()
        for reply in ({'status': 'BUSY', 'blocks': ['x', 'y']}, {'status': 'OK'},
                      {'status': 'OK', 'blocks': ['x']}, {'status': 'OK', 'blocks': 'xy'}):
            daemon.call.return_value = reply
            with self.subTest(reply=reply), self.assertRaisesRegex(RuntimeError, 'generateblocks'):
                driver.generate_blocks(daemon, 'faucet', 2)
        daemon.call.return_value = {'status': 'OK', 'blocks': ['x', 'y']}
        driver.generate_blocks(daemon, 'faucet', 2)
        daemon.call.assert_called_with('generateblocks', {'wallet_address': 'faucet',
                                                          'amount_of_blocks': 2})

    def test_adapter_requires_successful_exit_and_reply(self):
        done = subprocess.CompletedProcess(['adapter'], 3, b'{"status":"pass"}')
        with self.assertRaises(subprocess.CalledProcessError):
            driver.adapter_reply(done)
        done.returncode = 0
        self.assertEqual(driver.adapter_reply(done), {'status': 'pass'})
        done.stdout = b'{"status":"error","error":"bad plan"}'
        with self.assertRaisesRegex(RuntimeError, 'bad plan'):
            driver.adapter_reply(done)

    def test_empty_mining_response_records_failure(self):
        daemon = Mock()
        signed = SimpleNamespace(tx_hash=b'hash', blob=b'tx')
        for reply in ({'status': 'OK', 'txs': []}, {'status': 'BUSY'}, {},
                      {'status': 'OK', 'txs': [None]}, {'status': 'OK', 'txs': [{}]},
                      {'status': 'OK', 'txs': [{'block_height': 4, 'as_hex': 'bad', 'in_pool': False}]},
                      {'status': 'OK', 'txs': [{'block_height': 4, 'as_hex': b'tx'.hex(), 'in_pool': True}]}):
            daemon.post.return_value = reply
            with self.subTest(reply=reply):
                with self.assertRaisesRegex(RuntimeError, 'exact signed bytes mined') as error:
                    driver.check_mined(check, daemon, 'send', {}, signed)
                self.assertEqual(error.exception.args[1]['status'], reply.get('status'))

    def test_spent_reply_must_confirm_the_exact_input_on_chain(self):
        signed = SimpleNamespace(tx_hash=b'hash', blob=b'tx', key_images=[bytes(32)])
        mined = {'status': 'OK', 'txs': [{'as_hex': signed.blob.hex(), 'in_pool': False,
                                         'block_height': 42}]}
        for reply in ({'status': 'BUSY', 'spent_status': [1]}, {'status': 'OK'},
                      {'status': 'OK', 'spent_status': [True]}, {'status': 'OK', 'spent_status': [2]},
                      {'status': 'OK', 'spent_status': [1, 1]}):
            daemon = Mock()
            daemon.post.side_effect = [mined, reply]
            with self.subTest(reply=reply), self.assertRaisesRegex(RuntimeError, 'spent on chain'):
                driver.check_mined(check, daemon, 'send', {'inputs': [{}]}, signed)

    def test_one_distinct_spent_image_per_input(self):
        a, b = bytes(32), b'b' * 32
        for inputs, images in [(0, []), (2, []), (2, [a]), (1, [a, b]),
                               (2, [a, a]), (2, [a, b])]:
            with self.subTest(inputs=inputs, images=images):
                daemon = Mock()
                daemon.post.side_effect = [
                    {'status': 'OK', 'txs': [{'as_hex': 'abcd', 'in_pool': False, 'block_height': 42}]},
                    {'status': 'OK', 'spent_status': [1] * len(images)}]
                plan = {'inputs': [{}] * inputs}
                signed = SimpleNamespace(tx_hash=b'hash', blob=bytes.fromhex('abcd'),
                                         key_images=images)
                if (inputs, images) == (2, [a, b]):
                    self.assertEqual(42, driver.check_mined(check, daemon, 'send', plan, signed))
                    daemon.post.assert_called_with('/is_key_image_spent',
                                                   {'key_images': [a.hex(), b.hex()]})
                else:
                    with self.assertRaisesRegex(RuntimeError, 'one distinct key image'):
                        driver.check_mined(check, daemon, 'send', plan, signed)
                    daemon.post.assert_called_once()

    def test_sweep_credits_balance_less_fee_and_empties_source(self):
        driver.check_sweep_balances(check, 100, 3, 50, 147, 0)
        for credited, remaining in [(146, 0), (150, 0), (147, 1)]:
            with self.subTest(credited=credited, remaining=remaining), self.assertRaises(RuntimeError):
                driver.check_sweep_balances(check, 100, 3, 50, credited, remaining)

    def test_timeout_kills_and_reaps_child_and_closes_parent_log(self):
        child = Mock()
        child.poll.return_value = 1
        child.wait.side_effect = [subprocess.TimeoutExpired('daemon', 20), -9]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ('monerod', 'monero-wallet-rpc', 'kkemu', 'adapter'):
                (root / name).touch()
            argv = ['regtest', '--bin-dir', tmp, '--kkemu', str(root / 'kkemu'),
                    '--adapter', str(root / 'adapter'), '--output', str(root / 'out')]
            with patch('sys.argv', argv), patch.object(driver, 'free_ports', return_value=range(5)), \
                    patch('subprocess.Popen', return_value=child) as launch, \
                    self.assertRaisesRegex(RuntimeError, 'daemon stopped'):
                driver.main()
            self.assertTrue(launch.call_args.kwargs['stdout'].closed)
            self.assertEqual(child.method_calls[-3:], [call.wait(timeout=20), call.kill(), call.wait()])


if __name__ == '__main__':
    unittest.main()
