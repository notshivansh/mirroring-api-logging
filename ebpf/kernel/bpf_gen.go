package kernel

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -target bpfel -cflags "-O2 -g -D__TARGET_ARCH_x86" -strip=false Module module.bpf.c -- -I.
