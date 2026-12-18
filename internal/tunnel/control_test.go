package tunnel

import (
	"encoding/json"
	"testing"
	"time"
)

func TestMessagesWithinTheirLimitPass(t *testing.T) {
	t.Parallel()
	e := newTEnv(t)
	c := e.dial(t, "vm1", 10)
	tn := e.waitTunnel(t, "vm1")
	if err := c.Send("small", json.RawMessage(`"012345"`)); err != nil {
		t.Fatal(err)
	}
	if err := c.Send("note", json.RawMessage(`1`)); err != nil {
		t.Fatal(err)
	}
	select {
	case <-e.messages:
	case <-time.After(5 * time.Second):
		t.Fatal("no message")
	}
	select {
	case <-tn.Done():
		t.Fatal("the tunnel closed")
	default:
	}
}
