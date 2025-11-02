package ssl

import (
    "fmt"
    "log/slog"
    "os"
    "strings"
    "unsafe"

    "github.com/akto-api-security/mirroring-api-logging/ebpf/uprobeBuilder/host"
    "github.com/cilium/ebpf"
)

func FindModules(modules map[string]bool, names ...string) (map[string]string, error) {
	result := make(map[string]string)
	for mod := range modules {
		for _, modName := range names {
			if strings.Contains(mod, modName) {
				result[modName] = mod
			}
		}
	}
	return result, nil
}

func GetExeSymLinkHostPath(pid int32) (string, error) {
	pidAbsPath := fmt.Sprintf("/proc/%d/exe", pid)
	pidExeFile := host.GetFileInHost(pidAbsPath)
	symLink, err := os.Readlink(pidExeFile)
	if err != nil {
		return "", fmt.Errorf("exe symlink not found: %v", err)
	}
	if symLink == "/" || symLink == "" {
		return "", fmt.Errorf("Empty symlink")
	}
	symLinkAbsPath := fmt.Sprintf("/proc/%d/root%v", pid, symLink)
	symLinkHostPath := host.GetFileInHost(symLinkAbsPath)

	return symLinkHostPath, nil
}

type ProbeType int

const (
	OpenSSL ProbeType = iota
	Envoy
	GoTLS
	Node
)

const (
	szGoTls   = int(unsafe.Sizeof(GoTLSSymbolAddress{}))
	szNodeTls = int(unsafe.Sizeof(NodeTLSSymbolAddress{}))
)

var (
    goSymAddrsMap   *ebpf.Map
    nodeSymAddrsMap *ebpf.Map
)

func InitMaps(mapIndex map[string]*ebpf.Map) {
    goSymAddrsMap = mapIndex["go_symaddrs_table"]
    nodeSymAddrsMap = mapIndex["node_tlswrap_symaddrs_map"]
}

func getSymbolMap(addrType ProbeType) (*ebpf.Map, error) {
	switch addrType {
	case GoTLS:
        if goSymAddrsMap == nil {
            return nil, fmt.Errorf("go symaddrs map not initialized")
        }
        return goSymAddrsMap, nil
	case Node:
        if nodeSymAddrsMap == nil {
            return nil, fmt.Errorf("node symaddrs map not initialized")
        }
        return nodeSymAddrsMap, nil
	}
	return nil, fmt.Errorf("no table found")
}

func updateBpfMap(addrType ProbeType, pid int32, symAddrsGo *GoTLSSymbolAddress, symAddrsNode *NodeTLSSymbolAddress) error {
    key := uint32(pid)
    var value unsafe.Pointer
    var size uintptr
	switch addrType {
	case GoTLS:
        if symAddrsGo == nil {
            return fmt.Errorf("missing go tls symbol address for pid %d", pid)
        }
        value = unsafe.Pointer(symAddrsGo)
        size = unsafe.Sizeof(*symAddrsGo)
	case Node:
        if symAddrsNode == nil {
            return fmt.Errorf("missing node tls symbol address for pid %d", pid)
        }
        value = unsafe.Pointer(symAddrsNode)
        size = unsafe.Sizeof(*symAddrsNode)
	}
    table, err := getSymbolMap(addrType)
	if err != nil {
		return fmt.Errorf("updateBpfMap table error key %v failed: %v", pid, err)
	}

    valueSlice := unsafe.Slice((*byte)(value), size)
    if err := table.Update(&key, valueSlice, ebpf.UpdateAny); err != nil {
        return fmt.Errorf("map update key %v failed: %v", pid, err)
	}
	return nil
}

func DeletePidFromBPFMap(addrType ProbeType, pid int32) error {
    table, err := getSymbolMap(addrType)
	if err != nil {
		return fmt.Errorf("DeletePidFromBPFMap table error key %v failed: %v", pid, err)
	}
    key := uint32(pid)
    if err := table.Delete(&key); err != nil {
        return fmt.Errorf("DeletePidFromBPFMap delete key %v failed: %v", pid, err)
	}
	return nil
}
