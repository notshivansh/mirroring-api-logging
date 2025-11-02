package bpfwrapper

import (
    "fmt"
    "log/slog"
    "runtime"

    "github.com/akto-api-security/mirroring-api-logging/trafficUtil/utils"
    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
)

// ProbeType represents whether the probe is an entry or a return.
type ProbeType int

const (
	EntryType ProbeType = iota
	ReturnType
	EntryType_Matching_Suf
	ReturnType_Matching_Suf_Addr
	EntryType_Matching_Pre
	ReturnType_Matching_Pre
)

// Kprobe represents a single Kprobe hook.
type Kprobe struct {
	// The name of the function to hook.
	FunctionToHook string
	// The name of the hook function.
	HookName string
	// Whether a Kprobe or ret-Kprobe.
	Type ProbeType
	// Whether the function to hook is syscall or not.
	IsSyscall bool
}

func PlatformPrefix() string {
	switch runtime.GOARCH {
	case "386":
		return "__ia32_"
	case "amd64", "amd64p32":
		return "__x64_"

	case "arm", "armbe":
		return "__arm_"
	case "arm64", "arm64be":
		return "__arm64_"

	case "mips", "mipsle", "mips64", "mips64le", "mips64p32", "mips64p32le":
		return "__mips_"

	case "s390":
		return "__s390_"
	case "s390x":
		return "__s390x_"

	case "riscv", "riscv64":
		return "__riscv_"

	case "ppc":
		return "__powerpc_"
	case "ppc64", "ppc64le":
		return "__powerpc64_"

	default:
		return ""
	}
}

// AttachKprobes attaches the given Kprobe list and returns the active links.
func AttachKprobes(programs map[string]*ebpf.Program, kprobeList []Kprobe) ([]link.Link, error) {
    var links []link.Link

    for _, probe := range kprobeList {
        functionToHook := probe.FunctionToHook
        if probe.IsSyscall {
            functionToHook = PlatformPrefix() + "sys_" + probe.FunctionToHook
        }

        prog, ok := programs[probe.HookName]
        if !ok {
            return nil, fmt.Errorf("program %q not found", probe.HookName)
        }

        switch probe.Type {
        case EntryType:
            utils.PrintLog("Loading kprobe", "hook", probe.HookName, "as kprobe", functionToHook)
            l, err := link.Kprobe(functionToHook, prog, nil)
            if err != nil {
                return nil, fmt.Errorf("attach kprobe %q to %q: %w", probe.HookName, functionToHook, err)
            }
            links = append(links, l)
        case ReturnType:
            utils.PrintLog("Loading kretprobe", "hook", probe.HookName, "as kretprobe", functionToHook)
            l, err := link.Kretprobe(functionToHook, prog, nil)
            if err != nil {
                return nil, fmt.Errorf("attach kretprobe %q to %q: %w", probe.HookName, functionToHook, err)
            }
            links = append(links, l)
        default:
            slog.Error("unknown Kprobe type given for hook", "type", probe.Type, "hook", probe.HookName)
            continue
        }
    }
    return links, nil
}
