package ssl

import (
    "fmt"
    "github.com/akto-api-security/mirroring-api-logging/ebpf/bpfwrapper"
    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
    "log/slog"
)

type NodeTLSSymbolAddress struct {
	TLSWrapStreamListenerOffset     uint32
	StreamListenerStreamOffset      uint32
	StreamBaseStreamResourceOffset  uint32
	LibuvStreamWrapStreamBaseOffset uint32
	LibuvStreamWrapStreamOffset     uint32
	UVStreamSIOWatcherOffset        uint32
	UVIOSFDOffset                   uint32
}

func TryNodeProbes(pid int32, m map[string]bool, programs map[string]*ebpf.Program) (bool, []link.Link, error) {

	symLinkHostPath, err := GetExeSymLinkHostPath(pid)
	if err != nil {
        return false, nil, err
	}
	isNode := checkNodeProcess(symLinkHostPath)
	if !isNode {
        return false, nil, fmt.Errorf("Not a node process")
	}

	v, err := getNodeVersion(symLinkHostPath)
	if err != nil {
        return false, nil, err
	}
	slog.Debug("read the nodejs version", "pid", pid, "version", v)

	config, err := findNodeTLSAddrConfig(v)
	if err != nil {
        return false, nil, err
	}
	slog.Debug("Found node config", "pid", pid, "config", config)

	if err := updateBpfMap(Node, pid, nil, config); err != nil {
        return false, nil, fmt.Errorf("setting the Node TLS argument location failure, pid: %d, error: %v", pid, err)
	}

	slog.Debug("Attaching on", "pid", pid, "path", symLinkHostPath)
    var allLinks []link.Link

    links, err := bpfwrapper.AttachUprobes(symLinkHostPath, -1, programs, bpfwrapper.SslHooks)
    if err != nil {
        return false, nil, fmt.Errorf("attach SSL uprobes: %w", err)
    }
    allLinks = append(allLinks, links...)

    links, err = bpfwrapper.AttachUprobes(symLinkHostPath, -1, programs, bpfwrapper.NodeSSLHooks)
    if err != nil {
        return false, nil, fmt.Errorf("attach Node SSL uprobes: %w", err)
    }
    allLinks = append(allLinks, links...)

    nodeTlsProbes := getNodeTlsHooks(v)
    links, err = bpfwrapper.AttachUprobes(symLinkHostPath, -1, programs, nodeTlsProbes)
    if err != nil {
        return false, nil, fmt.Errorf("attach Node TLS uprobes: %w", err)
    }
    allLinks = append(allLinks, links...)

    return len(allLinks) > 0, allLinks, nil
}
