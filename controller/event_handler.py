
class EventHandler:
    """
    Handles events received from BCC.
    """

    def handle_event(self, event):
        if not isinstance(event, dict):
            raise TypeError("Event must be a dictionary")

        event_type = event.get("event_type")

        if not event_type:
            raise ValueError("Event type is missing")

        print(f"[KernelGuard] Received event: {event_type}")

        return {
            "status": "processed",
            "event_type": event_type,
            "message": "Event handled successfully"
        }
