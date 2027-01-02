"""Checks for the dataset-4 streaming JSON reader."""
import io
from pathlib import Path
import unittest
from unittest.mock import patch
from normalize_ariel_api4 import stream_records


class FakeProcess:
    def __init__(self, text, status=0):
        self.stdout = io.StringIO(text)
        self.status = status

    def wait(self):
        return self.status


class Api4StreamTests(unittest.TestCase):
    def test_streams_multiple_records_and_large_record(self):
        large = 'a' * (1048576 + 42)
        import json
        with patch('normalize_ariel_api4.subprocess.Popen', return_value=FakeProcess(json.dumps([{'x': large}, {'x': 'ok'}]))):
            self.assertEqual(list(stream_records(Path('unused'))), [{'x': large}, {'x': 'ok'}])

    def test_rejects_truncated_and_trailing_input(self):
        for text in ('[{"x": 1}', '[{"x": 1}] trailing'):
            with self.subTest(text=text), patch('normalize_ariel_api4.subprocess.Popen', return_value=FakeProcess(text)):
                with self.assertRaises(ValueError): list(stream_records(Path('unused')))


if __name__ == '__main__': unittest.main()
