
# KernelGuard - System Architecture

## 1. Overview

KernelGuard follows a modular architecture
with a Python-based controller and event handler.

## 2. Components

### Controller

File: controller/main.py

Responsible for initializing the controller
and receiving events.

### Event Handler

File: controller/event_handler.py

Responsible for validating and processing
incoming event dictionaries.

### Application Entry Point

File: run.py

Starts the KernelGuard controller.

## 3. Event Processing Flow

BCC Event Source
       |
       v
Controller
       |
       v
Event Handler
       |
       v
Event Validation
       |
       v
Event Processing

## 4. BCC Integration

The actual BCC communication mechanism,
event schema and data format will be finalized
after coordination with the BCC integration member.

## 5. Current Development Status

- Controller foundation: Implemented
- Event handler foundation: Implemented
- BCC integration: Pending
