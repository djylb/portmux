package httproute

import (
	"errors"
	"io"
	"sync"
	"testing"
)

// auditRetrySource makes a source read and its closure observable without
// depending on timers, socket buffers or goroutine scheduling.
type auditRetrySource struct {
	entered chan struct{}
	release chan struct{}
	closed  chan struct{}
	once    sync.Once
}

func newAuditRetrySource(t *testing.T) *auditRetrySource {
	t.Helper()
	s := &auditRetrySource{entered: make(chan struct{}), release: make(chan struct{}), closed: make(chan struct{})}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func (s *auditRetrySource) Read(p []byte) (int, error) {
	close(s.entered)
	select {
	case <-s.closed:
		return 0, io.ErrClosedPipe
	case <-s.release:
		return copy(p, "x"), io.EOF
	}
}

func (s *auditRetrySource) Close() error {
	s.once.Do(func() { close(s.closed) })
	return nil
}

func TestAuditRetryAttemptCloseUnblocksRead(t *testing.T) {
	src := newAuditRetrySource(t)
	body := &replayBody{src: src, limit: 8}
	attempt := &attemptBody{r: body}
	readDone := make(chan error, 1)
	go func() {
		_, err := attempt.Read(make([]byte, 1))
		readDone <- err
	}()
	<-src.entered
	if err := attempt.Close(); err != nil {
		t.Error(err)
	}
	select {
	case <-src.closed:
	default:
		t.Error("closing an attempt left its source Read blocked")
		// Let the failing baseline test clean up its own reader too.
		_ = src.Close()
	}
	if err := <-readDone; !errors.Is(err, io.ErrClosedPipe) {
		t.Errorf("Read error = %v, want closed source", err)
	}
	if body.replayable() {
		t.Error("an interrupted source read must not be replayed")
	}
}

func TestAuditRetryOldClosePreservesNewAttempt(t *testing.T) {
	src := newAuditRetrySource(t)
	body := &replayBody{src: src, limit: 8}
	old := &attemptBody{r: body}
	old.end() // retry ends a failed attempt before the transport closes it.
	current := &attemptBody{r: body}
	readDone := make(chan error, 1)
	go func() {
		_, err := current.Read(make([]byte, 1))
		readDone <- err
	}()
	<-src.entered
	// A transport may close an old body after RoundTrip returned. The
	// router has already ended that attempt and started the next one.
	if err := old.Close(); err != nil {
		t.Error(err)
	}
	close(src.release)
	if err := <-readDone; !errors.Is(err, io.EOF) {
		t.Errorf("Read error = %v, want EOF", err)
	}
	if !body.replayable() {
		t.Error("a repeated Close of the old attempt invalidated the new body")
	}
	next := &attemptBody{r: body}
	var got [1]byte
	if n, err := next.Read(got[:]); n != 1 || got[0] != 'x' || err != nil {
		t.Errorf("replay = %q, %d, %v; want x, 1, nil", got, n, err)
	}
}
