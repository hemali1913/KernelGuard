
import unittest

from controller.event_schema import EventSchema


class TestEventSchema(unittest.TestCase):

    def test_normalize_process_event(self):
        event = {"event_type": "PROCESS_EXEC"}

        result = EventSchema.normalize_event(event)

        self.assertEqual(result["event_type"], "process_exec")
        self.assertEqual(result["source"], "unknown")

    def test_normalize_event_source(self):
        event = {
            "event_type": "network_connect",
            "source": "BCC"
        }

        result = EventSchema.normalize_event(event)

        self.assertEqual(result["source"], "bcc")

    def test_preserve_event_metadata(self):
        event = {
            "event_type": "process_exec",
            "pid": 1234,
            "name": "python",
            "source": "bcc"
        }

        result = EventSchema.normalize_event(event)

        self.assertEqual(result["pid"], 1234)
        self.assertEqual(result["name"], "python")

    def test_invalid_event(self):
        with self.assertRaises(TypeError):
            EventSchema.normalize_event("invalid")

    def test_missing_event_type(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({})

    def test_invalid_source(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({
                "event_type": "process_exec",
                "source": ""
            })

    def test_whitespace_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({
                "event_type": "   "
            })

    def test_non_string_event_type_is_rejected(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({
                "event_type": 123
            })

    def test_whitespace_source_is_rejected(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({
                "event_type": "process_exec",
                "source": "   "
            })

    def test_non_string_source_is_rejected(self):
        with self.assertRaises(ValueError):
            EventSchema.normalize_event({
                "event_type": "process_exec",
                "source": None
            })

    def test_normalization_does_not_change_original_event(self):
        event = {
            "event_type": " PROCESS_EXEC ",
            "source": " BCC "
        }

        result = EventSchema.normalize_event(event)

        self.assertEqual(result["event_type"], "process_exec")
        self.assertEqual(result["source"], "bcc")
        self.assertEqual(event["event_type"], " PROCESS_EXEC ")
        self.assertEqual(event["source"], " BCC ")


if __name__ == "__main__":
    unittest.main()
