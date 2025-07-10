#include "vmlinux.h"
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_endian.h>
#include "common.h"

struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(value, struct target_key);
    __type(key, __u32);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} kla_target_map SEC(".maps");


struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} kla_result_ringbuff SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u16);
	__type(value, __u16);
    __uint(pinning, LIBBPF_PIN_BY_NAME);
} kla_nodeports SEC(".maps");

SEC("tracepoint/syscalls/sys_enter_connect")
int sys_enter_connect(struct trace_event_raw_sys_enter *ctx) {
    struct sockaddr *addr = (struct sockaddr *)ctx->args[1];
    if (!addr) {
        bpf_printk("the address is Null");
    }
    __u16 sa_family;
    bpf_probe_read_user(&sa_family, sizeof(sa_family), &addr->sa_family); 
    switch (sa_family)
    {
    case AF_INET:;
        struct sockaddr_in address4;
        __u32 dstAddr4;
        __u16 portv4; 
        bpf_probe_read_user(&address4, sizeof(address4), addr);
        dstAddr4 = address4.sin_addr.s_addr;
        portv4 = bpf_htons(address4.sin_port);
//        bpf_printk("connect to %x:%d", dstAddr4, portv4);

        struct target_key *value;
		value = bpf_map_lookup_elem(&kla_target_map, &dstAddr4);
		if (value) {
			bpf_printk("lib found %x", value->ip4);
            struct  result_t *result;
            result = bpf_ringbuf_reserve(&kla_result_ringbuff, sizeof(struct result_t), 0);
            if(!result){
                bpf_printk("ringbuf_reserve failed\n");
                return 0;
            }
            result->timestamp = bpf_ktime_get_ns();
            result->key.ip4 = dstAddr4;
            result->key.port = portv4;
            bpf_ringbuf_submit(result, 0);
            bpf_printk("event submit %x", value->ip4);
            bpf_map_delete_elem(&kla_target_map, &dstAddr4);
		}

        break;
    case AF_INET6:;
        struct sockaddr_in6 addr6;
        __u8 dstAddr6[16];
        __u16 portv6;
        bpf_probe_read_user(&addr6, sizeof(addr6), addr);
        __builtin_memcpy(dstAddr6, &addr6.sin6_addr.in6_u.u6_addr8, 16);
        portv6 = bpf_ntohs(addr6.sin6_port);
        // TODO: add v6 support
        break;
    default:
        return 0;
    }

    return 0;
}

char __license[] SEC("license") = "GPL";