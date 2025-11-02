package bpfwrapper

import (
    "debug/elf"
    "errors"
    "fmt"
    "log/slog"
    "regexp"
    "strings"

    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/link"
)

// Uprobe represents a single uprobe hook.
type Uprobe struct {
	// The name of the function to hook.
	FunctionToHook string
	// The name of the hook function.
	HookName string
	// Whether an uprobe or ret-uprobe.
	Type ProbeType
	// Whether the function to hook is syscall or not.
	BinaryPath string
	Addresses  []uint64
}

var uprobeRegexp = regexp.MustCompile("[^a-zA-Z0-9_]")

// AttachUprobes attaches the given uprobe list and returns the active links.
func AttachUprobes(soPath string, pid int, programs map[string]*ebpf.Program, uprobeList []Uprobe) ([]link.Link, error) {
    if len(uprobeList) == 0 {
        return nil, nil
    }

    ex, err := link.OpenExecutable(soPath)
    if err != nil {
        return nil, fmt.Errorf("open executable %s: %w", soPath, err)
    }

    symbolNames, err := loadFunctionSymbols(soPath)
    if err != nil {
        return nil, err
    }

    var links []link.Link

    for _, probe := range uprobeList {
        prog, ok := programs[probe.HookName]
        if !ok {
            return nil, fmt.Errorf("program %q not found", probe.HookName)
        }

        matches, err := resolveProbeTargets(symbolNames, probe)
        if err != nil {
            return nil, fmt.Errorf("resolve targets for %s: %w", probe.HookName, err)
        }

        if len(matches) == 0 {
            slog.Warn("no matching symbols for probe", "hook", probe.HookName, "function", probe.FunctionToHook)
            continue
        }

        for _, target := range matches {
            var opts link.UprobeOptions
            opts.PID = pid
            opts.Offset = target.offset

            switch probe.Type {
            case EntryType, EntryType_Matching_Suf, EntryType_Matching_Pre:
                l, err := ex.Uprobe(target.symbol, prog, &opts)
                if err != nil {
                    return nil, fmt.Errorf("attach uprobe %q to %q: %w", probe.HookName, target.symbol, err)
                }
                links = append(links, l)
            case ReturnType, ReturnType_Matching_Pre, ReturnType_Matching_Suf_Addr:
                l, err := ex.Uretprobe(target.symbol, prog, &opts)
                if err != nil {
                    return nil, fmt.Errorf("attach uretprobe %q to %q: %w", probe.HookName, target.symbol, err)
                }
                links = append(links, l)
            default:
                return nil, fmt.Errorf("unknown uprobe type %d given for %q", probe.Type, probe.HookName)
            }
        }
    }

    return links, nil
}

func getSuffixRegex(input string) string {
	return ".*" + escapeRegexChars(input) + "$"
}

func getPrefixRegex(input string) string {
	return "^" + escapeRegexChars(input) + ".*"
}

func escapeRegexChars(input string) string {
	// List of regex special characters that need to be escaped,
	// with the backslash itself included properly.
	specialChars := []string{`\`, `.`, `^`, `$`, `*`, `+`, `?`, `(`, `)`, `[`, `]`, `{`, `}`, `|`}

	// Escape each special character found in the input.
	// Start with the backslash to avoid double escaping issues.
	for _, char := range specialChars {
		if char == `\` {
			input = strings.ReplaceAll(input, char, `\\`)
		} else {
			escapedChar := `\` + char
			input = strings.ReplaceAll(input, char, escapedChar)
		}
	}

	return input
}

type probeTarget struct {
    symbol string
    offset uint64
}

func loadFunctionSymbols(path string) ([]string, error) {
    f, err := elf.Open(path)
    if err != nil {
        return nil, fmt.Errorf("open elf %s: %w", path, err)
    }
    defer f.Close()

    symbols, err := f.Symbols()
    if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
        return nil, err
    }

    dynSymbols, err := f.DynamicSymbols()
    if err != nil && !errors.Is(err, elf.ErrNoSymbols) {
        return nil, err
    }

    all := append(symbols, dynSymbols...)
    names := make([]string, 0, len(all))
    for _, sym := range all {
        if sym.Name == "" {
            continue
        }
        if elf.ST_TYPE(sym.Info) != elf.STT_FUNC {
            continue
        }
        names = append(names, sym.Name)
    }

    return names, nil
}

func resolveProbeTargets(symbols []string, probe Uprobe) ([]probeTarget, error) {
    switch probe.Type {
    case EntryType, ReturnType:
        return []probeTarget{{symbol: probe.FunctionToHook}}, nil
    case EntryType_Matching_Suf:
        return matchSymbols(symbols, probe.FunctionToHook, false)
    case EntryType_Matching_Pre, ReturnType_Matching_Pre:
        return matchSymbols(symbols, probe.FunctionToHook, true)
    case ReturnType_Matching_Suf_Addr:
        targets := make([]probeTarget, 0, len(probe.Addresses))
        for _, off := range probe.Addresses {
            targets = append(targets, probeTarget{symbol: probe.FunctionToHook, offset: off})
        }
        return targets, nil
    default:
        return nil, fmt.Errorf("unsupported probe type %d", probe.Type)
    }
}

func matchSymbols(symbols []string, pattern string, prefix bool) ([]probeTarget, error) {
    regexPattern := pattern
    matches := make([]probeTarget, 0)
    for _, name := range symbols {
        if prefix {
            if strings.HasPrefix(name, pattern) {
                matches = append(matches, probeTarget{symbol: name})
            }
        } else {
            if strings.HasSuffix(name, pattern) {
                matches = append(matches, probeTarget{symbol: name})
            }
        }
    }
    if len(matches) == 0 {
        return nil, fmt.Errorf("no symbols match %q", regexPattern)
    }
    return matches, nil
}
