#pragma once

typedef unsigned long long __u64;
typedef unsigned int __u32;

static void *(*bpf_map_lookup_elem)(void *map, const void *key) = (void *) 1;
static int (*bpf_map_update_elem)(void *map, const void *key, const void *value, __u64 flags) = (void *) 2;
static int (*bpf_map_delete_elem)(void *map, const void *key) = (void *) 3;
static int (*bpf_perf_event_output)(void *ctx, void *map, __u64 flags, const void *data, __u64 size) = (void *) 25;
static __u64 (*bpf_get_current_pid_tgid)(void) = (void *) 14;
static __u64 (*bpf_get_current_task)(void) = (void *) 35;
static __u64 (*bpf_ktime_get_ns)(void) = (void *) 5;
static int (*bpf_probe_read_kernel)(void *dst, __u32 size, const void *src) = (void *) 113;
static int (*bpf_probe_read_user)(void *dst, __u32 size, const void *src) = (void *) 114;
static int (*__bpf_trace_printk)(const char *fmt, __u32 size, ...) = (void *) 6;
#define bpf_trace_printk(fmt, args...) __bpf_trace_printk(fmt, sizeof(fmt), ##args)
