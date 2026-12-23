package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/zkalinin41-png/pqc-scan/internal/ui"
)

// spinner shows progress on stderr while targets are scanned.
type spinner struct {
	on     bool
	mu     sync.Mutex
	active map[string]bool
	quit   chan struct{}
	wg     sync.WaitGroup
}

func newSpinner(on bool) *spinner {
	s := &spinner{on: on, active: map[string]bool{}, quit: make(chan struct{})}
	if fi, err := os.Stderr.Stat(); err != nil || fi.Mode()&os.ModeCharDevice == 0 {
		s.on = false
	}
	if !s.on {
		return s
	}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		frames := []string{"⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"}
		t := time.NewTicker(80 * time.Millisecond)
		defer t.Stop()
		for i := 0; ; i++ {
			select {
			case <-s.quit:
				fmt.Fprint(os.Stderr, "\r\x1b[2K")
				return
			case <-t.C:
				s.mu.Lock()
				var names []string
				for n := range s.active {
					names = append(names, n)
				}
				s.mu.Unlock()
				sort.Strings(names)
				msg := ui.SanitizeLine(strings.Join(names, ", "))
				if len(msg) > 60 {
					msg = msg[:59] + "…"
				}
				fmt.Fprintf(os.Stderr, "\r\x1b[2K  \x1b[38;5;177m%s\x1b[0m scanning %s", frames[i%len(frames)], msg)
			}
		}
	}()
	return s
}

func (s *spinner) add(n string)  { s.mu.Lock(); s.active[n] = true; s.mu.Unlock() }
func (s *spinner) done(n string) { s.mu.Lock(); delete(s.active, n); s.mu.Unlock() }
func (s *spinner) stop() {
	if s.on {
		close(s.quit)
		s.wg.Wait()
	}
}
