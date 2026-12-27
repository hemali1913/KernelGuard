
class EventLogger:
    """Maintain a history of processed runtime events."""

    def __init__(self):
        self.events = []

    def log_event(self, event):
        """Store a copy of a processed event."""

        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        self.events.append(event.copy())

    def get_events(self):
        """Return all stored events safely."""

        return [event.copy() for event in self.events]

    def clear_events(self):
        """Clear all stored events."""

        self.events.clear()

    def count_events(self):
        """Return total number of stored events."""

        return len(self.events)
