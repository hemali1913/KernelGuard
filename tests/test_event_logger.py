
import unittest

from controller.event_logger import EventLogger


class TestEventLogger(unittest.TestCase):

    def setUp(self):
        self.logger = EventLogger()

    def test_initial_history_empty(self):
        self.assertEqual(self.logger.get_events(), [])

    def test_log_event(self):
        self.logger.log_event({"category": "process"})
        self.assertEqual(self.logger.count_events(), 1)

    def test_invalid_event(self):
        with self.assertRaises(TypeError):
            self.logger.log_event("invalid")

    def test_clear_events(self):
        self.logger.log_event({"category": "network"})
        self.logger.clear_events()
        self.assertEqual(self.logger.count_events(), 0)

    def test_event_copy(self):
        event = {"category": "file"}
        self.logger.log_event(event)
        event["category"] = "changed"

        self.assertEqual(
            self.logger.get_events()[0]["category"],
            "file"
        )


if __name__ == "__main__":
    unittest.main()
