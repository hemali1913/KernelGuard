import re


class EventHandler:
    """
    Validates and processes runtime events received from the BCC layer.

    The event contract stays flexible until the BCC integration is finalized.
    """

    MAX_EVENT_TYPE_LENGTH = 128

    EVENT_CATEGORIES = {
        "process_exec": "process",
        "process_execution": "process",
        "network_connect": "network",
        "network_connection": "network",
        "file_write": "file",
        "file_write_attempt": "file",
    }

    def handle_event(self, event):
        """Validate an event and return a structured processing result."""
        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        event_type = event.get("event_type")
        if not isinstance(event_type, str):
            raise ValueError("Event type must be a non-empty string")

        event_type = event_type.strip().lower()
        if (
            not event_type
            or not event_type.isprintable()
            or len(event_type) > self.MAX_EVENT_TYPE_LENGTH
            or not re.fullmatch(r"[a-z0-9_-]+", event_type)
        ):
            raise ValueError("Event type must be a non-empty string")

        category = self.EVENT_CATEGORIES.get(event_type, "unclassified")

        return {
            "status": "processed",
            "event_type": event_type,
            "category": category,
            "message": "Event handled successfully",
        }
