package syncsession

import (
	"context"
	"crypto/sha256"
	"net/url"
	"strings"

	"password-saver/internal/replicastore"
	"password-saver/internal/syncrelay"
)

// ReconnectLog reads pages only. Reading never authorizes Push or normal exchange.
// The supported sources are a local *syncrelay.Log and a configured *syncrelay.Client.
type ReconnectLog interface {
	Pull(context.Context, uint64, int) ([]syncrelay.Entry, uint64, error)
}

type reconnectSourceID struct {
	local *syncrelay.Log
	https *syncrelay.Client
}

func normalizedBindingOrigin(raw string) string {
	trimmed := strings.TrimSuffix(raw, "/")
	parsed, err := url.Parse(trimmed)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil ||
		parsed.Path != "" || parsed.RawQuery != "" || parsed.ForceQuery || parsed.Fragment != "" {
		return trimmed
	}
	return parsed.Scheme + "://" + parsed.Host
}

func reconnectSource(source ReconnectLog, binding replicastore.ExchangeBinding) (reconnectSourceID, error) {
	switch source := source.(type) {
	case *syncrelay.Log:
		if source != nil {
			return reconnectSourceID{local: source}, nil
		}
	case *syncrelay.Client:
		if source != nil && source.Origin() == normalizedBindingOrigin(binding.RelayURL) {
			return reconnectSourceID{https: source}, nil
		}
	}
	return reconnectSourceID{}, ErrReconnectRelayLog
}

func reconnectList(ctx context.Context, source ReconnectLog, binding replicastore.ExchangeBinding) (func(uint64, int) ([]syncrelay.Entry, error), error) {
	if _, err := reconnectSource(source, binding); err != nil {
		return nil, err
	}
	return func(after uint64, limit int) ([]syncrelay.Entry, error) {
		entries, next, err := source.Pull(ctx, after, limit)
		if err == nil && next != after+uint64(len(entries)) {
			return nil, ErrInvalidPage
		}
		return entries, err
	}, nil
}

func readReconnectPrefix(ctx context.Context, source ReconnectLog, binding replicastore.ExchangeBinding, through uint64) ([][]byte, [32]byte, error) {
	list, err := reconnectList(ctx, source, binding)
	if err != nil {
		return nil, [32]byte{}, err
	}
	// An empty prefix still authenticates HTTPS access at confirmation time.
	// Entries returned after cursor zero are deliberately not consumed.
	if through == 0 {
		if _, ok := source.(*syncrelay.Client); ok {
			if _, err := list(0, 1); err != nil {
				return nil, [32]byte{}, err
			}
		}
	}
	return readReconnectPrefixList(ctx, list, through)
}

// At most 64 complete pages, 4096 positions and 4 MiB, including exact repeats.
// Hashing is identical for local and HTTPS sources: SHA256 of the ordered
// concatenation of each exact envelope's SHA256, as in ReconnectMergeReceipt v1.
func readReconnectPrefixList(ctx context.Context, list func(uint64, int) ([]syncrelay.Entry, error), through uint64) ([][]byte, [32]byte, error) {
	if through > replicastore.MaxExchangeEnvelopes {
		return nil, [32]byte{}, replicastore.ErrLimit
	}
	var wires [][]byte
	size, pages := 0, 0
	hash := sha256.New()
	for after := uint64(0); after < through; {
		pages++
		if pages > (replicastore.MaxExchangeEnvelopes+syncrelay.MaxPageSize-1)/syncrelay.MaxPageSize {
			return nil, [32]byte{}, replicastore.ErrLimit
		}
		page, err := readReconnectRelayPage(ctx, list, after, through)
		if err != nil {
			return nil, [32]byte{}, err
		}
		for _, entry := range page {
			if len(entry.Wire) == 0 || len(entry.Wire) > syncrelay.MaxEnvelopeSize {
				return nil, [32]byte{}, ErrInvalidPage
			}
			if len(entry.Wire) > replicastore.MaxExchangeWireBytes-size {
				return nil, [32]byte{}, replicastore.ErrLimit
			}
			size += len(entry.Wire)
			digest := sha256.Sum256(entry.Wire)
			hash.Write(digest[:])
			wires = append(wires, entry.Wire)
			after = entry.Cursor
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, [32]byte{}, err
	}
	var result [32]byte
	copy(result[:], hash.Sum(nil))
	return wires, result, nil
}
