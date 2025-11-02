package bpfwrapper

import (
    "errors"
    "fmt"
    "log"
    "os"
    "sync"

    "github.com/akto-api-security/mirroring-api-logging/ebpf/connections"
    "github.com/akto-api-security/mirroring-api-logging/trafficUtil/kafkaUtil"
    "github.com/cilium/ebpf"
    "github.com/cilium/ebpf/perf"
)

// ProbeEventLoop is the signature for the callback functions to extract the events from the input channel.
type ProbeEventLoop func(inputChan chan []byte, connectionFactory *connections.Factory)

// ProbeChannel represents a single handler to a channel of events in the BPF.
type ProbeChannel struct {
	// Name of the BPF channel.
    name string
	// Event loop handler, a method which receive a channel for the input events from the implementation, and parse them.
	eventLoop ProbeEventLoop
	// A go channel which holds the messages from the BPF module.
	eventChannel chan []byte
    // The underlying perf reader streaming events.
    reader *perf.Reader
    // Synchronization to ensure goroutines exit before shutdown completes.
    wg sync.WaitGroup
}

// NewProbeChannel creates a new probe channel with the given handle for the given bpf channel name.
func NewProbeChannel(name string, handler ProbeEventLoop) *ProbeChannel {
	return &ProbeChannel{
		name:      name,
		eventLoop: handler,
	}
}

// Start initiate a goroutine for the event loop handler, for a lost events messages and the perf map.
func (probeChannel *ProbeChannel) Start(perfMap *ebpf.Map, connectionFactory *connections.Factory) error {
    probeChannel.eventChannel = make(chan []byte, kafkaUtil.EventChanBuffSize)

    pageCount := 8192
    reader, err := perf.NewReader(perfMap, os.Getpagesize()*pageCount)
    if err != nil {
        return fmt.Errorf("failed to init perf reader for %q: %w", probeChannel.name, err)
    }
    probeChannel.reader = reader

    probeChannel.wg.Add(2)
    go func() {
        defer probeChannel.wg.Done()
        probeChannel.eventLoop(probeChannel.eventChannel, connectionFactory)
    }()

    go func() {
        defer probeChannel.wg.Done()
        defer close(probeChannel.eventChannel)
        for {
            record, err := reader.Read()
            if err != nil {
                if errors.Is(err, perf.ErrClosed) {
                    return
                }
                log.Printf("⚠️ perf reader %s error: %v", probeChannel.name, err)
                continue
            }

            if record.LostSamples > 0 {
                log.Printf("⚠️ Lost %d samples on channel %s", record.LostSamples, probeChannel.name)
                continue
            }

            data := make([]byte, len(record.RawSample))
            copy(data, record.RawSample)

            select {
            case probeChannel.eventChannel <- data:
            default:
                log.Printf("⚠️ Dropping event from channel %s due to full buffer", probeChannel.name)
            }
        }
    }()

    return nil
}

// LaunchPerfBufferConsumers launches all probe channels.
func LaunchPerfBufferConsumers(connectionFactory *connections.Factory, channels map[string]*ProbeChannel, maps map[string]*ebpf.Map) error {
    for name, probeChannel := range channels {
        perfMap, ok := maps[name]
        if !ok {
            return fmt.Errorf("perf map %q not found", name)
        }
        if err := probeChannel.Start(perfMap, connectionFactory); err != nil {
            return err
        }
    }

    return nil
}

func (probeChannel *ProbeChannel) Close() error {
    if probeChannel.reader != nil {
        if err := probeChannel.reader.Close(); err != nil {
            return err
        }
    }
    probeChannel.wg.Wait()
    return nil
}
