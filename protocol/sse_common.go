package protocol

import (
	"bytes"
	"errors"
	"io"

	"github.com/yeagoo/opencode-go-dashboard/internal/stream"
)

// decodeSSEDataFrames reads complete SSE events from r without bufio.Scanner's
// 64 KiB token limit and invokes onData for each non-empty data payload.
func decodeSSEDataFrames(r io.Reader, onData func(eventName string, payload []byte) (stop bool, err error)) error {
	reader := stream.NewSSEReader(r, 0)
	for {
		ev, err := reader.Next()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		if ev.IsComment {
			continue
		}
		payload := bytes.TrimSpace(ev.Data)
		if len(payload) == 0 {
			continue
		}
		stop, cbErr := onData(ev.Event, payload)
		if cbErr != nil {
			return cbErr
		}
		if stop {
			return nil
		}
	}
}
