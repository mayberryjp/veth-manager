package main

import (
	"context"
	"crypto/rand"
	"fmt"
	"sync"
)

type dockerSession struct {
	mu         sync.RWMutex
	prefix     string
	generation uint64
	connected  bool
}

func newDockerSession() (*dockerSession, error) {
	var prefix [8]byte
	if _, err := rand.Read(prefix[:]); err != nil {
		return nil, fmt.Errorf("create Docker connection session: %w", err)
	}
	return &dockerSession{prefix: fmt.Sprintf("%x", prefix), generation: 1}, nil
}

func (s *dockerSession) current(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if !s.connected {
		return "", fmt.Errorf("Docker event API is not connected; startup sequence will wait")
	}
	return fmt.Sprintf("%s%016x", s.prefix, s.generation), nil
}

func (s *dockerSession) connect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = true
}

func (s *dockerSession) disconnect() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.connected = false
	s.generation++
}
