class EventSchema:
    """Define and normalize the standard KernelGuard event format."""

    REQUIRED_FIELDS = ("event_type",)

    @staticmethod
    def normalize_event(event):
        """Validate and normalize an incoming runtime event."""

        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        normalized = event.copy()

        event_type = normalized.get("event_type")

        if not isinstance(event_type, str):
            raise ValueError("Event type must be a non-empty string")

        event_type = event_type.strip().lower()

        if not event_type:
            raise ValueError("Event type must be a non-empty string")

        normalized["event_type"] = event_type

        source = normalized.get("source", "unknown")

        if not isinstance(source, str) or not source.strip():
            raise ValueError("Event source must be a non-empty string")

        normalized["source"] = source.strip().lower()

        return normalized