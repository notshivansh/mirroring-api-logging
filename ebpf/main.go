package main

import (
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"runtime/pprof"
	"sync"
	"syscall"
	"time"

	"github.com/akto-api-security/mirroring-api-logging/ebpf/bpfwrapper"
	"github.com/akto-api-security/mirroring-api-logging/ebpf/connections"
	"github.com/akto-api-security/mirroring-api-logging/ebpf/kernel"
	"github.com/akto-api-security/mirroring-api-logging/ebpf/uprobeBuilder/process"
	"github.com/akto-api-security/mirroring-api-logging/ebpf/uprobeBuilder/ssl"
	"github.com/akto-api-security/mirroring-api-logging/trafficUtil/apiProcessor"
	"github.com/akto-api-security/mirroring-api-logging/trafficUtil/db"
	"github.com/akto-api-security/mirroring-api-logging/trafficUtil/kafkaUtil"
	"github.com/akto-api-security/mirroring-api-logging/trafficUtil/trafficMetrics"
	trafficUtils "github.com/akto-api-security/mirroring-api-logging/trafficUtil/utils"
	"github.com/cilium/ebpf"
)

func main() {
	// Setting GC percent as 50, uses less memory overhead.
	// More testing needed for final release.
	// debug.SetGCPercent(50)
	run()
}

func loadPrintBpfLogs() bool {
	printLogs := false
	trafficUtils.InitVar("PRINT_BPF_LOGS", &printLogs)
	return printLogs
}

func loadChunkSizeLimit() uint32 {
	limit := 4
	trafficUtils.InitVar("BPF_CHUNK_SIZE_LIMIT", &limit)
	return uint32(limit)
}

func loadMaxConnectionMapSize() uint32 {
	size := 131072
	trafficUtils.InitVar("TRAFFIC_MAX_CONNECTION_MAP_SIZE", &size)
	return uint32(size)
}

func run() {
	bpfwrapper.DeleteExistingAktoKernelProbes()

	printBpfLogs := loadPrintBpfLogs()
	chunkSizeLimit := loadChunkSizeLimit()
	maxConnMapSize := loadMaxConnectionMapSize()

	spec, err := kernel.LoadModule()
	if err != nil {
		slog.Error("failed to load BPF spec", "error", err)
		panic(err)
	}
	defer spec.Close()

	constants := map[string]interface{}{
		"print_bpf_logs":                     printBpfLogs,
		"chunk_size_limit":                    chunkSizeLimit,
		"traffic_max_connection_map_size":     maxConnMapSize,
	}
	if err := spec.RewriteConstants(constants); err != nil {
		slog.Error("failed to rewrite BPF constants", "error", err)
		panic(err)
	}

	var objs kernel.ModuleObjects
	if err := spec.LoadAndAssign(&objs, nil); err != nil {
		slog.Error("failed to load BPF objects", "error", err)
		panic(err)
	}
	defer objs.Close()

	programIndex, err := bpfwrapper.BuildProgramIndex(&objs.ModulePrograms)
	if err != nil {
		slog.Error("failed to build program index", "error", err)
		panic(err)
	}
	mapIndex, err := bpfwrapper.BuildMapIndex(&objs.ModuleMaps)
	if err != nil {
		slog.Error("failed to build map index", "error", err)
		panic(err)
	}

	ssl.InitMaps(mapIndex)

	db.InitMongoClient()
	defer db.CloseMongoClient()

	// this needs to be called before InitKafka
	apiProcessor.InitCloudTrafficProcessor()
	kafkaUtil.InitKafka()

	stopCh, err := kafkaUtil.SetupPodInformer()
	if err != nil {
		slog.Error("Failed to setup pod watcher", "error", err)
	}

	connectionFactory := connections.NewFactory()

	trafficMetrics.InitTrafficMaps()
	trafficMetrics.StartMetricsTicker()

	captureSsl := os.Getenv("CAPTURE_SSL")
	captureEgress := os.Getenv("CAPTURE_EGRESS")
	captureAll := "true"
	if val := os.Getenv("CAPTURE_ALL"); val != "" {
		captureAll = val
	}

	channels := map[string]*bpfwrapper.ProbeChannel{
		"socket_open_events":  bpfwrapper.NewProbeChannel("socket_open_events", bpfwrapper.SocketOpenEventCallback),
		"socket_data_events":  bpfwrapper.NewProbeChannel("socket_data_events", bpfwrapper.SocketDataEventCallback),
		"socket_close_events": bpfwrapper.NewProbeChannel("socket_close_events", bpfwrapper.SocketCloseEventCallback),
	}

	perfMaps := map[string]*ebpf.Map{
		"socket_open_events":  mapIndex["socket_open_events"],
		"socket_data_events":  mapIndex["socket_data_events"],
		"socket_close_events": mapIndex["socket_close_events"],
	}

	if err := bpfwrapper.LaunchPerfBufferConsumers(connectionFactory, channels, perfMaps); err != nil {
		slog.Error("failed to launch perf buffer consumers", "error", err)
		panic(err)
	}
	defer func() {
		for name, ch := range channels {
			if err := ch.Close(); err != nil {
				slog.Warn("failed to close perf channel", "channel", name, "error", err)
			}
		}
	}()

	hooks := make([]bpfwrapper.Kprobe, 0)
	hooks = append(hooks, bpfwrapper.Level1hooks...)
	hooks = append(hooks, bpfwrapper.Level1hooksType2...)

	if captureSsl == "true" && captureAll != "true" {
		// Skip data probes when SSL only is requested
	} else {
		if captureEgress == "true" {
			hooks = append(hooks, bpfwrapper.Level2hooksEgress...)
			hooks = append(hooks, bpfwrapper.Level3hooksEgress...)
		} else {
			hooks = append(hooks, bpfwrapper.Level2hooks...)
			hooks = append(hooks, bpfwrapper.Level3hooks...)
		}
	}
	hooks = append(hooks, bpfwrapper.Level4hooks...)

	kprobeLinks, err := bpfwrapper.AttachKprobes(programIndex, hooks)
	if err != nil {
		slog.Error("failed to attach kprobes", "error", err)
		panic(err)
	}
	defer func() {
		for _, l := range kprobeLinks {
			if l == nil {
				continue
			}
			if err := l.Close(); err != nil {
				slog.Warn("failed to close kprobe link", "error", err)
			}
		}
	}()

	processFactory := process.NewFactory()

	var isRunning bool
	var mu sync.Mutex

	pollInterval := 20 * time.Minute
	trafficUtils.InitVar("UPROBE_POLL_INTERVAL", &pollInterval)

	if captureSsl == "true" || captureAll == "true" {
		processFactory.AddNewProcessesToProbe(programIndex)
	}

	if captureSsl == "true" || captureAll == "true" {
		go func() {
			slog.Debug("Starting to attach to processes in ticker start")
			ticker := time.NewTicker(pollInterval)
			defer ticker.Stop()
			for range ticker.C {
				slog.Debug("Starting to attach to processes in ticker")
				if !isRunning {
					mu.Lock()
					if isRunning {
						mu.Unlock()
						continue
					}
					isRunning = true
					mu.Unlock()

					slog.Info("Starting to attach to processes")
					processFactory.AddNewProcessesToProbe(programIndex)
					slog.Debug("Ended attaching to processes")
					mu.Lock()
					isRunning = false
					mu.Unlock()
				}
				slog.Debug("Ended attaching to processes in ticker")
			}
			slog.Debug("Ended attaching to processes in ticker end")
		}()
	}

	doProfiling := false
	trafficUtils.InitVar("AKTO_DEBUG_MEM_PROFILING", &doProfiling)

	if doProfiling {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()

		for range ticker.C {
			captureMemoryProfile()
		}
	}

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGHUP, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM)

	slog.Info("sniffer is ready")
	<-sig
	if stopCh != nil {
		slog.Info("Stopping pod watcher")
		close(stopCh)
	}

	processFactory.CloseAll()

	slog.Info("signaled to terminate")
}

func captureMemoryProfile() {
	f, _ := os.Create("mem.prof") // Create memory profile file
	defer f.Close()

	pprof.WriteHeapProfile(f) // Write memory profile
}

func captureCpuProfile() {
	timestamp := time.Now().Format("20060102_150405")
	fileName := fmt.Sprintf("cpu_%s.prof", timestamp)
	f, err := os.Create(fileName)
	if err != nil {
		panic("could not create CPU profile: " + err.Error())
	}
	defer f.Close()

	if err := pprof.StartCPUProfile(f); err != nil {
		panic("could not start CPU profile: " + err.Error())
	}
	slog.Debug("CPU profiling started")

	// Allow profiling for a certain duration or simulate workload
	time.Sleep(12 * time.Second) // Sleep for 10 seconds to simulate CPU activity

	pprof.StopCPUProfile()
	slog.Debug("CPU profiling stopped")
}
