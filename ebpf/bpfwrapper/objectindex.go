package bpfwrapper

import (
    "fmt"
    "reflect"

    "github.com/akto-api-security/mirroring-api-logging/ebpf/kernel"
    "github.com/cilium/ebpf"
)

func BuildProgramIndex(programs *kernel.ModulePrograms) (map[string]*ebpf.Program, error) {
    if programs == nil {
        return nil, fmt.Errorf("programs nil")
    }

    result := make(map[string]*ebpf.Program)
    val := reflect.ValueOf(programs).Elem()
    typ := val.Type()

    for i := 0; i < val.NumField(); i++ {
        field := val.Field(i)
        if field.IsNil() {
            continue
        }
        prog, ok := field.Interface().(*ebpf.Program)
        if !ok {
            continue
        }
        name := typ.Field(i).Tag.Get("ebpf")
        if name == "" {
            name = typ.Field(i).Name
        }
        result[name] = prog
    }

    return result, nil
}

func BuildMapIndex(maps *kernel.ModuleMaps) (map[string]*ebpf.Map, error) {
    if maps == nil {
        return nil, fmt.Errorf("maps nil")
    }

    result := make(map[string]*ebpf.Map)
    val := reflect.ValueOf(maps).Elem()
    typ := val.Type()

    for i := 0; i < val.NumField(); i++ {
        field := val.Field(i)
        if field.IsNil() {
            continue
        }
        mp, ok := field.Interface().(*ebpf.Map)
        if !ok {
            continue
        }
        name := typ.Field(i).Tag.Get("ebpf")
        if name == "" {
            name = typ.Field(i).Name
        }
        result[name] = mp
    }

    return result, nil
}
