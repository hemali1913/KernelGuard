

import unittest

from controller.main import Controller
from controller.pid_filter import PIDFilter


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

    def test_process_registration_through_controller(self):
        event = {
            "event_type": "process_exec",
            "pid": 101,
            "name": "python"
        }

        result = self.controller.receive_event(event)

        self.assertTrue(result["registered"])
        self.assertEqual(
            self.controller.process_manager.get_process(101),
            {"pid": 101, "name": "python"}
        )

    def test_invalid_pid_through_controller(self):
        event = {
            "event_type": "process_exec",
            "pid": -10,
            "name": "python"
        }

        with self.assertRaises(ValueError):
            self.controller.receive_event(event)

    def test_filtered_pid_through_controller(self):
        controller = Controller(pid_filter=PIDFilter([101]))

        event = {
            "event_type": "process_exec",
            "pid": 102,
            "name": "chrome"
        }

        result = controller.receive_event(event)

        self.assertFalse(result["registered"])
        self.assertEqual(
            controller.process_manager.list_processes(), []
        )

    def test_event_source_is_normalized_by_controller(self):
        result = self.controller.receive_event({
            "event_type": "PROCESS_EXEC",
            "source": "BCC"
        })

        self.assertEqual(result["event_type"], "process_exec")
        self.assertEqual(result["category"], "process")

    def test_controller_preserves_event_metadata(self):
        result = self.controller.receive_event({
            "event_type": "process_exec",
            "pid": 1234,
            "name": "python",
            "source": "bcc"
        })

        self.assertEqual(result["category"], "process")
        self.assertTrue(result["registered"])


if __name__ == "__main__":
    unittest.main()
