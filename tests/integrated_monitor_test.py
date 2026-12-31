import os
import socket
import subprocess
import tempfile
import threading
import time

from bcc import BPF

captured = {
    "process": 0,
    "network": 0,
    "file": 0
}

def process_callback(cpu, data, size):
    event = process_bpf["events"].event(data)
    filename = event.filename.decode("utf-8", "replace").split("\0")[0]
    print(f"[PROCESS] PID={event.pid} File={filename}", flush=True)
    captured["process"] += 1

def network_callback(cpu, data, size):
    event = network_bpf["events"].event(data)
    print(f"[NETWORK] PID={event.pid} FD={event.fd}", flush=True)
    captured["network"] += 1

def file_callback(cpu, data, size):
    event = file_bpf["events"].event(data)
    comm = event.comm.decode("utf-8", "replace").split("\0")[0]
    if comm == "python3":
        print(
            f"[FILE WRITE] PID={event.pid} Process={comm} "
            f"FD={event.fd} Bytes={event.bytes_requested}",
            flush=True
        )
        captured["file"] += 1

print("Loading KernelGuard monitoring programs...", flush=True)

process_bpf = BPF(src_file="ebpf/programs/process_monitor.c")
network_bpf = BPF(src_file="ebpf/programs/network_monitor.c")
file_bpf = BPF(src_file="ebpf/programs/file_monitor.c")

process_bpf["events"].open_perf_buffer(process_callback)
network_bpf["events"].open_perf_buffer(network_callback)
file_bpf["events"].open_perf_buffer(file_callback)

def server():
    with socket.socket() as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind(("127.0.0.1", 0))
        sock.listen(1)
        port[0] = sock.getsockname()[1]
        ready.set()
        connection, _ = sock.accept()
        connection.close()

port = [0]
ready = threading.Event()
server_thread = threading.Thread(target=server, daemon=True)
server_thread.start()
ready.wait()

print("Running process test...", flush=True)
subprocess.run(["/bin/echo", "KernelGuard test"], check=True)

print("Running network test...", flush=True)
with socket.create_connection(("127.0.0.1", port[0])):
    pass

print("Running file-write test...", flush=True)
with tempfile.NamedTemporaryFile(dir="/tmp") as temp:
    temp.write(b"KernelGuard test data")
    temp.flush()

print("Collecting monitoring events for 3 seconds...", flush=True)
end_time = time.time() + 3

while time.time() < end_time:
    process_bpf.perf_buffer_poll(timeout=100)
    network_bpf.perf_buffer_poll(timeout=100)
    file_bpf.perf_buffer_poll(timeout=100)

print("\nIntegrated Test Results")
for name, count in captured.items():
    print(f"{name.upper()}: {count} event(s)")

process_bpf.cleanup()
network_bpf.cleanup()
file_bpf.cleanup()
