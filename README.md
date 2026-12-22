
# KernelGuard

## Project Overview

KernelGuard is a Python-based runtime security monitoring project designed to process and classify system events received from a BCC (BPF Compiler Collection) integration layer.

The project aims to support monitoring of process execution, network connections, and file write activities.

## Week 1 – Development and Implementation

The following development tasks have been completed:

- Initial project structure setup.
- Python controller implementation.
- Event handler development.
- Event validation and classification.
- Controller and event handler integration.
- Unit testing of event processing.
- System architecture documentation.

## Project Structure

```text
KernelGuard/
├── controller/
│   ├── __init__.py
│   ├── main.py
│   └── event_handler.py
├── docs/
│   └── architecture.md
├── tests/
│   ├── test_controller.py
│   └── test_event_handler.py
├── run.py
├── README.md
└── .gitignore
```

## Technologies Used

- Python
- BCC (integration pending)
- Git
- GitHub
- Python unittest framework

## How to Run

Run the controller:

```bash
python run.py
```

Run the unit tests:

```bash
python -m unittest discover -s tests -v
```

## Testing Results

Week 1 unit testing was completed successfully.

- Total test cases: 13
- Passed: 13
- Failed: 0

The tests cover:

- Process execution events.
- Network connection events.
- File write events.
- Unknown event classification.
- Invalid event handling.
- Controller and event handler integration.

## Team Members

- Hemali Kachhad – Team Lead
- Babu Reddy
- Stuti
- Priyanka

## Current Project Status

**Week 1 – Core Python Development Completed**

- Initial project structure created.
- Controller foundation implemented.
- Event handler implemented.
- Event validation and classification completed.
- Controller integration tests completed.
- All 13 unit tests passed.
- Architecture documentation prepared.
- BCC integration and live kernel-level event monitoring remain pending.

## Next Development Phase

The next phase will focus on extending the project functionality, coordinating event formats, and progressing toward BCC integration and further testing.