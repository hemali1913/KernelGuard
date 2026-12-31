#include <uapi/linux/ptrace.h>

struct file_event {
    u32 pid;
    s32 fd;
    u64 bytes_requested;
    char comm[16];
};

BPF_PERF_OUTPUT(events);

TRACEPOINT_PROBE(syscalls, sys_enter_write)
{
    if (args->fd <= 2)
        return 0;

    struct file_event event = {};

    event.pid = bpf_get_current_pid_tgid() >> 32;
    event.fd = args->fd;
    event.bytes_requested = args->count;

    bpf_get_current_comm(&event.comm, sizeof(event.comm));

    events.perf_submit(args, &event, sizeof(event));

    return 0;
}
