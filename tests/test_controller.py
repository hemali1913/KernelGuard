
import unittest

from controller.main import Controller


class TestController(unittest.TestCase):

    def setUp(self):
        self.controller = Controller()

    def test_process_event_through_controller(self):
        event = {"event_type": "process_exec"}

        result = self.controller.receive_event(event)

        self.assertEqual(result["status"], "processed")
        self.assertEqual(result["event_type"], "process_exec")
        self.assertEqual(result["category"], "process")

    def test_network_event_through_controller(self):
        event = {"event_type": "network_connect"}

        result = self.controller.receive_event(event)

        self.assertEqual(result["category"], "network")

    def test_file_event_through_controller(self):
        event = {"event_type": "file_write"}

        result = self.controller.receive_event(event)

        self.assertEqual(result["category"], "file")

    def test_unknown_event_through_controller(self):
        event = {"event_type": "unknown_event"}

        result = self.controller.receive_event(event)

        self.assertEqual(result["category"], "unclassified")

    def test_invalid_event_through_controller(self):
        with self.assertRaises(TypeError):
            self.controller.receive_event("invalid event")


if __name__ == "__main__":
    unittest.main()
