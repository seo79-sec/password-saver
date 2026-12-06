package mobileapi

import (
	"bytes"
	"password-saver/internal/syncpair"
	"runtime"
	"time"
)

// Probe exercises the actual portable pairing implementation through JNI.
func Probe() (string, error) {
	initial, fp, owner, err := syncpair.NewSpace()
	if err != nil {
		return "", err
	}
	request, digest, phone, err := syncpair.NewRequest(fp, time.Now())
	if err != nil {
		return "", err
	}
	payload := syncpair.AnswerPayload{EpochKey: [32]byte{1}, Checkpoint: []byte("JNI probe")}
	answer, err := owner.IssueAnswer(initial, request, digest, payload, time.Now())
	if err != nil {
		return "", err
	}
	_, opened, err := phone.OpenAnswer(answer, request, fp, time.Now())
	if err != nil {
		return "", err
	}
	defer clear(opened.Checkpoint)
	defer clear(opened.EpochKey[:])
	if !bytes.Equal(opened.Checkpoint, payload.Checkpoint) {
		return "pairing mismatch", nil
	}
	return "Go/syncpair OK · " + runtime.GOARCH, nil
}
