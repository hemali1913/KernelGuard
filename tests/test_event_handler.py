import unittest

from controller.event_handler import EventHandler


class TestEventHandler(unittest.TestCase):
    def setUp(self):
        self.handler = EventHandler()

    def test_process_execution_event(self):
        result = self.handler.handle_event({"event_type": "process_exec"})
        self.assertEqual(result["status"], "processed")
        self.assertEqual(result["category"], "process")

    def test_network_connection_event(self):
        result = self.handler.handle_event({"event_type": "network_connect"})
        self.assertEqual(result["category"], "network")

    def test_file_write_event(self):
        result = self.handler.handle_event({"event_type": "file_write"})
        self.assertEqual(result["category"], "file")

    def test_unknown_event_is_unclassified(self):
        result = self.handler.handle_event({"event_type": "custom_event"})
        self.assertEqual(result["status"], "processed")
        self.assertEqual(result["category"], "unclassified")

    def test_non_dictionary_event_is_rejected(self):
        with self.assertRaises(TypeError):
            self.handler.handle_event("invalid")

    def test_missing_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({})

    def test_empty_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": "   "})

    def test_non_string_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": 123})



    def test_event_type_with_null_byte_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": "custom\x00event"})

    def test_event_type_with_newline_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": "custom\nevent"})

    def test_event_type_with_tab_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": "custom\tevent"})

if __name__ == "__main__":
    unittest.main()