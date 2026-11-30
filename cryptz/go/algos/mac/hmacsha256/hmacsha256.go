// Copyright (c) Meta Platforms, Inc. and affiliates.
//
// This source code is dual-licensed under either the MIT license found in the
// LICENSE-MIT file in the root directory of this source tree or the Apache
// License, Version 2.0 found in the LICENSE-APACHE file in the root directory
// of this source tree. You may select, at your option, one of the above-listed licenses.

// Package hmacsha256 implements the fixed-key-size Cryptz HMAC-SHA256
// primitive.
package hmacsha256

import (
	"crypto/hmac"
	"crypto/sha256"
	"hash"
	"sync"

	macalgo "github.com/facebookincubator/optimism/cryptz/go/algos/mac"
)

const (
	keySize = 32
	tagSize = sha256.Size
)

type hmacSha256 struct {
	mu sync.Mutex
	h  hash.Hash
}

// New returns an HMAC-SHA256 instance keyed with key, or nil unless key is
// exactly 32 bytes.
func New(key []byte) macalgo.MAC {
	if len(key) != keySize {
		return nil
	}
	return &hmacSha256{h: hmac.New(sha256.New, key)}
}

func (h *hmacSha256) Mac(message, tag []byte) bool {
	if len(tag) != tagSize {
		return false
	}
	copy(tag, h.compute(message))
	return true
}

func (h *hmacSha256) IsValidMac(message, tag []byte) bool {
	if len(tag) != tagSize {
		return false
	}
	return hmac.Equal(h.compute(message), tag)
}

func (h *hmacSha256) TagSize() int {
	return tagSize
}

func (h *hmacSha256) compute(message []byte) []byte {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.h.Reset()
	_, _ = h.h.Write(message)
	return h.h.Sum(nil)
}
