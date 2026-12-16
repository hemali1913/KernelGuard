# KernelGuard - System Architecture

## 1. Overview

KernelGuard is an eBPF-powered runtime security sandbox. It is designed to monitor selected system activities, including process execution, network connections and file writes.

The Python controller provides the application-side event handling layer. The BCC/eBPF integration supplies kernel-level events when that layer is connected.

## 2. Components

### Controller
File: `controller/main.py`

Initializes the event handler and provides the `receive_event()` interface for incoming events.

### Event Handler
File: `controller/event_handler.py`

Validates incoming event dictionaries, normalizes event type names and classifies known event categories.

### Application Entry Point
File: `run.py`

Starts the KernelGuard controller.

## 3. Event Processing Flow

BCC/eBPF Event Source
       |
       v
Controller.receive_event()
       |
       v
EventHandler.handle_event()
       |
       v
Input Validation
       |
       v
Event Classification
       |
       v
Structured Processing Result

## 4. Initial Event Contract

The current Python interface expects an event dictionary containing a non-empty string field named `event_type`.

Recognized event types include:
- `process_exec` and `process_execution`
- `network_connect` and `network_connection`
- `file_write` and `file_write_attempt`

Other non-empty event types are retained as `unclassified` rather than rejected. This keeps the interface extensible while the team finalizes the BCC event schema.

Invalid input types, missing event types and empty event types raise validation errors.

## 5. Testing

Unit tests are located in `tests/test_event_handler.py`. They cover recognized categories, unknown event types and invalid input.

Run the tests from the repository root:

```bash
python -m unittest discover -s tests -v
```

## 6. BCC Integration Status

The Python event handling interface is a foundation for BCC integration. The final event fields and payload format will be coordinated with the BCC integration member before kernel events are connected.

## 7. Current Development Status

- Controller foundation: Implemented
- Event validation and classification: Implemented
- Event handler unit tests: Added
- Live BCC/eBPF integration: Pending
