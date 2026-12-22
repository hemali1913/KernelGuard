from bcc import BPF


def process_callback(cpu, data, size):
    event = process_bpf["events"].event(data)
    comm = event.comm.decode("utf-8", "replace")
    filename = event.filename.decode("utf-8", "replace")
    print(f"[PROCESS] PID: {event.pid} | Name: {comm} | File: {filename}")

from bcc import BPF


def process_callback(cpu, data, size):
    event = process_bpf["events"].event(data)
    comm = event.comm.decode("utf-8", "replace")
    filename = event.filename.decode("utf-8", "replace")
    print(f"[PROCESS] PID: {event.pid} | Name: {comm} | File: {filename}")


def network_callback(cpu, data, size):
    event = network_bpf["events"].event(data)
    print(f"[NETWORK] PID: {event.pid} | Packet Length: {event.packet_length}")


def file_callback(cpu, data, size):
    event = file_bpf["events"].event(data)
    comm = event.comm.decode("utf-8", "replace")
    print(f"[FILE] PID: {event.pid} | Process: {comm}")


print("Starting KernelGuard BCC Loader...")

process_bpf = BPF(src_file="ebpf/programs/process_monitor.c")
network_bpf = BPF(src_file="ebpf/programs/network_monitor.c")
file_bpf = BPF(src_file="ebpf/programs/file_monitor.c")

process_bpf["events"].open_perf_buffer(process_callback)
network_bpf["events"].open_perf_buffer(network_callback)
file_bpf["events"].open_perf_buffer(file_callback)

print("All monitoring programs loaded successfully.")
print("Monitoring events... Press Ctrl+C to stop.")

try:
    while True:
        process_bpf.perf_buffer_poll(timeout=100)
        network_bpf.perf_buffer_poll(timeout=100)
        file_bpf.perf_buffer_poll(timeout=100)

except KeyboardInterrupt:
    print("\nKernelGuard monitoring stopped.")
