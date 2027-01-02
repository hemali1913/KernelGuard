import unittest

from controller.main import Controller


class TestControllerLogging(unittest.TestCase):

    def setUp(self):
        self.controller = Controller()

    def test_process_event_is_logged(self):
        event = {
            "event_type": "process_exec",
            "pid": 101,
            "name": "python"
        }

        self.controller.receive_event(event)

        self.assertEqual(
            self.controller.event_logger.count_events(), 1
        )

    def test_network_event_is_logged(self):
        self.controller.receive_event({
            "event_type": "network_connect"
        })

        events = self.controller.event_logger.get_events()

        self.assertEqual(len(events), 1)
        self.assertEqual(events[0]["category"], "network")

    def test_file_event_is_logged(self):
        self.controller.receive_event({
            "event_type": "file_write"
        })

        events = self.controller.event_logger.get_events()

        self.assertEqual(events[0]["category"], "file")

    def test_multiple_events_are_logged(self):
        self.controller.receive_event({
            "event_type": "process_exec"
        })

        self.controller.receive_event({
            "event_type": "network_connect"
        })

        self.assertEqual(
            self.controller.event_logger.count_events(), 2
        )

    def test_invalid_event_is_not_logged(self):
        with self.assertRaises(TypeError):
            self.controller.receive_event("invalid")

        self.assertEqual(
            self.controller.event_logger.count_events(), 0
        )

    def test_event_metadata_is_logged(self):
        event = {
            "event_type": "process_exec",
            "pid": 1234,
            "name": "python",
            "source": "bcc"
        }

        self.controller.receive_event(event)

        events = self.controller.event_logger.get_events()

        self.assertEqual(events[0]["metadata"]["pid"], 1234)
        self.assertEqual(events[0]["metadata"]["name"], "python")
        self.assertEqual(events[0]["metadata"]["source"], "bcc")

    def test_missing_event_type_is_not_logged(self):
        with self.assertRaises(ValueError):
            self.controller.receive_event({})

        self.assertEqual(
            self.controller.event_logger.count_events(), 0
        )

    def test_invalid_source_is_not_logged(self):
        with self.assertRaises(ValueError):
            self.controller.receive_event({
                "event_type": "process_exec",
                "source": "   "
            })

        self.assertEqual(
            self.controller.event_logger.count_events(), 0
        )

    def test_invalid_pid_is_not_logged(self):
        with self.assertRaises(ValueError):
            self.controller.receive_event({
                "event_type": "process_exec",
                "pid": -10,
                "name": "python"
            })

        self.assertEqual(
            self.controller.event_logger.count_events(), 0
        )


if __name__ == "__main__":
    unittest.main()