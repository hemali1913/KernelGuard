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

    def test_event_type_at_maximum_length_is_accepted(self):
        event_type = "a" * self.handler.MAX_EVENT_TYPE_LENGTH
        result = self.handler.handle_event({"event_type": event_type})
        self.assertEqual(len(result["event_type"]), self.handler.MAX_EVENT_TYPE_LENGTH)

    def test_event_type_over_maximum_length_is_rejected(self):
        event_type = "a" * (self.handler.MAX_EVENT_TYPE_LENGTH + 1)
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": event_type})

    def test_event_type_with_spaces_is_rejected(self):
        with self.assertRaises(ValueError):
            self.handler.handle_event({"event_type": "process exec"})

    def test_event_type_with_special_characters_is_rejected(self):
        for event_type in ["network@connect", "file!write"]:
            with self.subTest(event_type=event_type):
                with self.assertRaises(ValueError):
                    self.handler.handle_event({"event_type": event_type})

    def test_hyphenated_event_type_is_accepted(self):
        result = self.handler.handle_event({"event_type": "custom-event"})
        self.assertEqual(result["event_type"], "custom-event")
        self.assertEqual(result["category"], "unclassified")
if __name__ == "__main__":
    unittest.main()
