
// #include <linux/types.h>
// #include <linux/bpf.h>
#include "vmlinux.h"
#include "common.h"
#include "bpf_endian.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_tracing.h>
#include <bpf/bpf_core_read.h>

// #include <bpf/bpf_core_read.h>
struct {
    __uint(type, BPF_MAP_TYPE_HASH);
    __uint(max_entries, 4096);
    __type(value, struct target_key);
    __type(key, __u32);
} kla_target_map SEC(".maps");

struct {
    __uint(type, BPF_MAP_TYPE_RINGBUF);
    __uint(max_entries, 4096);
} kla_result_ringbuff SEC(".maps");

struct {
	__uint(type, BPF_MAP_TYPE_HASH);
	__uint(max_entries, 4096);
	__type(key, __u16);
	__type(value, __u16);
} kla_nodeports SEC(".maps");

static __always_inline int parse_udp(struct xdp_md *ctx, struct ethhdr *eth_addr, struct iphdr *ip_addr, struct udphdr **udp_addr) {
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	struct udphdr *udp = (void *)((char *)ip_addr + (ip_addr->ihl << 2));
	if ((void *)(udp + 1) > data_end) {
		bpf_printk("UDP header is too short");
		return 0;
	}
	*udp_addr = udp;
	return 1;
}

static __always_inline int parse_v4_tcp(struct xdp_md *ctx, struct ethhdr *eth_addr, struct iphdr *ip_addr, struct tcphdr **tcp_addr) {
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	struct tcphdr *tcp = (void *)((char *)ip_addr + (ip_addr->ihl << 2));
	//struct tcphdr *tcp = (void *)(data + sizeof(struct ethhdr) + + (ip_addr->ihl << 2));
	if ((void *)(tcp + 1) > data_end) {
		bpf_printk("TCP header is too short");
		return 0;
	}
	*tcp_addr = tcp;
	return 1;
}

/*
Attempt to parse the IPv4 source address from the packet.
Returns 0 if there is no IPv4 header field; otherwise returns non-zero.
*/
static __always_inline int parse_ip4_dst_addr(struct xdp_md *ctx, struct ethhdr *eth_addr, struct iphdr **ip_addr) {
	void *data_end = (void *)(long)ctx->data_end;

	// Then parse the IP header.
	struct iphdr *ip = (void *)(eth_addr + 1); 
	if ((void *)(ip + 1) > data_end) {
		return 0;
	}

	// Return the source IP address in network byte order.
	*ip_addr = ip;
	return 1;
}

/**
 * Parses the IP header from a network packet.
 * 
 * This function attempts to parse the ethernet header from the packet data provided by the XDP context.
 * It ensures that the packet data is sufficient to contain at least the entire ethernet header before parsing.
 * 
 * @param ctx Pointer to the XDP metadata structure, containing the packet data and its end pointer.
 * @param eth_addr Pointer to a pointer to a structure for storing the parsed ethernet header.
 * @return Returns 1 if the parsing is successful, indicating that the packet data contains a complete ethernet header; otherwise returns 0.
 */
static __always_inline int parse_ip(struct  xdp_md *ctx, struct ethhdr **eth_addr) {
	void *data_end = (void *)(long)ctx->data_end;
	void *data     = (void *)(long)ctx->data;

	// First, parse the ethernet header.
	struct ethhdr *eth = data;
	if ((void *)(eth + 1) > data_end) {
		return 0;
	}
	*eth_addr = eth;
	return 1; 
}

SEC("xdp")
int xdp_prog(struct xdp_md *ctx){
	struct ethhdr *eth_addr;
	if (!parse_ip(ctx, &eth_addr)) {
		// Not an IPv4 packet, so don't count it.
		goto done;
	}
 	int eth_protocol = eth_addr->h_proto;
	if (eth_protocol == bpf_htons(ETH_P_IP)) {
 		__u32 dst_ip;
		__u32 src_ip;
		struct iphdr *ip_addr;
		if (!parse_ip4_dst_addr(ctx, eth_addr, &ip_addr)) {
			// Not an IPv4 packet, so don't count it.
			goto done;
		}
		int ip_protocol = ip_addr->protocol;
		if (ip_protocol == IPPROTO_TCP) {
			// get TCP header and check if it is SYN
			struct tcphdr *tcp_addr;
			if (!parse_v4_tcp(ctx, eth_addr, ip_addr, &tcp_addr)){
				goto done;
			}
			if (tcp_addr->syn == 1 && tcp_addr->ack == 0) {
//				bpf_printk("TCP port: %d, port2: %d", bpf_ntohs(tcp_addr->dest), bpf_ntohs(tcp_addr->source));
//				bpf_printk("TCP dst address: %x", ip_addr->daddr);
				struct target_key *value;
				value = bpf_map_lookup_elem(&kla_target_map, &ip_addr->daddr);
				if (value) {
					bpf_printk("xdp found %x", value->ip4);
					struct  result_t *result;
					result = bpf_ringbuf_reserve(&kla_result_ringbuff, sizeof(struct result_t), 0);
					if(!result){
						bpf_printk("ringbuf_reserve failed\n");
						goto done;
					}
					result->timestamp = bpf_ktime_get_ns();
					result->key = *value;
					bpf_ringbuf_submit(result, 0);
					bpf_map_delete_elem(&kla_target_map, &ip_addr->daddr);
				}
			}
		}
		else if (ip_protocol == IPPROTO_UDP) {
			struct udphdr *udp_addr;
			if (!parse_udp(ctx, eth_addr, ip_addr, &udp_addr)){
				goto done;
			}
			// TODO: get UDP header and check if its dst address is svc
		}			
	} 
	// else if (ip_protocol == IPPROTO_ICMP) {}
	// ping could not awake the service

	// else if (ip_protocol == ETH_P_IPV6) {}
	// TODO: support ipv6 autoscaling

	// else if (ip_protocol == ETH_P_ARP) {}
	// arp should not awake the service

done:
	// Try changing this to XDP_DROP and see what happens!
	return XDP_PASS;
}

char __license[] SEC("license") = "GPL";