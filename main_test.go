package main

import (
	"bytes"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"
)

func TestRepeatLog(t *testing.T) {
	var b bytes.Buffer
	now := time.Unix(0, 0)
	r := repeatLog{log: slog.New(slog.NewTextHandler(&b, nil)), every: time.Hour, now: func() time.Time { return now }}
	lines := func() int {
		n := strings.Count(b.String(), "\n")
		b.Reset()
		return n
	}
	steps := []struct {
		err  error
		want int
	}{
		{nil, 0},
		{errors.New("a"), 1},
		{errors.New("a"), 0},
		{errors.New("b"), 1},
		{errors.New("b"), 0},
		{nil, 1},
		{nil, 0},
		{errors.New("b"), 1},
	}
	for i, s := range steps {
		r.report(s.err)
		if got := lines(); got != s.want {
			t.Errorf("step %d: %d lines, want %d", i, got, s.want)
		}
		now = now.Add(5 * time.Minute)
	}
	now = now.Add(time.Hour)
	r.report(errors.New("b"))
	if got := lines(); got != 1 {
		t.Errorf("after an hour: %d lines", got)
	}
}
