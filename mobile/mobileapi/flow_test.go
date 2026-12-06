package mobileapi

import (
	"encoding/json"
	"testing"

	"password-saver/internal/qrtransfer"
)

func TestVerifiedCopySealOpenAndTamper(t *testing.T) {
	flow := &Flow{records: []qrtransfer.Record{{ID: "synthetic-id", Title: "Synthetic title", Login: "demo@example.test", Password: "not-visible-in-Java"}}, ready: true}
	key, err := NewCopyKey()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(key)
	sealed, err := flow.SealCopy(key)
	if err != nil {
		t.Fatal(err)
	}
	result, err := OpenCopy(sealed, key)
	if err != nil {
		t.Fatal(err)
	}
	var rows []map[string]string
	if json.Unmarshal([]byte(result), &rows) != nil || len(rows) != 1 || rows[0]["id"] != "synthetic-id" || rows[0]["password"] != "" {
		t.Fatal("copy exposed password or lost identity")
	}
	for _, damage := range []func([]byte, []byte){func(w, k []byte) { w[len(w)-1] ^= 1 }, func(w, k []byte) { k[0] ^= 1 }} {
		wire, badKey := append([]byte{}, sealed...), append([]byte{}, key...)
		damage(wire, badKey)
		if data, err := OpenCopy(wire, badKey); err == nil || data != "" {
			t.Fatal("unverified copy exposed records")
		}
		clear(badKey)
	}
	pending := &Flow{}
	if _, err := pending.SealCopy(key); err == nil {
		t.Fatal("unreceived copy saved")
	}
}
