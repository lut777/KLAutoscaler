package ebpfManager

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -output-dir ./scaffold/  -go-package scaffold  -tags linux xdp ../../ebpf/sync.c
//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -output-dir ./scaffold/  -go-package scaffold  -tags linux sysenterconn  ../../ebpf/lib.c
