package main

import (
	"bytes"
	"io"
	"testing"
	"time"
)

func TestTryInputLosesNoByteWhenATryEnds(t *testing.T) {
	for i := 0; i < 3000; i++ {
		pr, pw := io.Pipe()
		in := &sharedInput{r: pr, ch: make(chan []byte)}
		first := &tryInput{in: in, end: make(chan struct{})}
		var got1 bytes.Buffer
		done := make(chan struct{})
		go func() {
			io.Copy(&got1, first)
			close(done)
		}()
		go func() {
			pw.Write([]byte("x"))
			pw.Close()
		}()
		if i%3 != 0 {
			time.Sleep(time.Duration(i%50) * time.Microsecond)
		}
		given := first.stop()
		<-done
		if given != (got1.Len() > 0) {
			t.Fatalf("run %d: the first try read %q but given is %v", i, got1.String(), given)
		}
		if given {
			continue
		}
		next := &tryInput{in: in, end: make(chan struct{})}
		got2, _ := io.ReadAll(next)
		if got1.String()+string(got2) != "x" {
			t.Fatalf("run %d: the first try read %q, the next %q", i, got1.String(), got2)
		}
	}
}
